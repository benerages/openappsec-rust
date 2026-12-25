//! Content that is recognised but not examined.
//!
//! These decoders look only at the end of the whole value and keep nothing else of it. If it has
//! the right form they report the event `skipped`, otherwise the input is malformed and the caller
//! examines it. After a limit was hit the end is not known, so nothing is reported.

use crate::limits::bytes;
use crate::{Budget, Decoder, FileType, LimitKind, Outcome, Sink, Skipped};

/// The end of a PDF.
const PDF_END: &[u8] = b"%%EOF";
/// So many bytes at the end of a PDF or another file are looked at.
const FILE_WINDOW: usize = 20;
/// So many bytes at the end of sensor data are looked at.
const SENSOR_WINDOW: usize = 5;

/// The last bytes of the input.
#[derive(Debug)]
struct Tail {
    window: Vec<u8>,
    /// The most bytes in `window`.
    size: usize,
    /// Number of input bytes so far.
    length: u64,
    hit: Option<LimitKind>,
}

impl Tail {
    fn new(size: usize) -> Self {
        Self {
            window: Vec::new(),
            size,
            length: 0,
            hit: None,
        }
    }

    fn push(&mut self, data: &[u8], budget: &mut Budget) -> Result<(), LimitKind> {
        if let Some(kind) = self.hit {
            return Err(kind);
        }
        let (data, accepted) = budget.accept(data);
        self.length = self.length.saturating_add(bytes(data.len()));
        let new = data
            .get(data.len().saturating_sub(self.size)..)
            .unwrap_or_default();
        let too_many = self
            .window
            .len()
            .saturating_add(new.len())
            .saturating_sub(self.size);
        self.window.drain(..too_many.min(self.window.len()));
        self.window.extend_from_slice(new);
        self.hit = accepted.err();
        accepted
    }

    /// `check` gets the last bytes. It gives the place of the error if they are not the end of
    /// `what`.
    fn finish(
        self,
        what: Skipped,
        sink: &mut dyn Sink,
        check: impl FnOnce(&[u8]) -> Result<(), usize>,
    ) -> Outcome {
        if let Some(kind) = self.hit {
            return Outcome::Incomplete(kind);
        }
        match check(&self.window) {
            Ok(()) => {
                sink.skipped(what, self.length);
                Outcome::Complete
            }
            Err(at) => {
                let after = self.window.len().saturating_sub(at);
                Outcome::Malformed {
                    offset: self.length.saturating_sub(bytes(after)),
                }
            }
        }
    }
}

/// Skips a PDF and checks its end.
///
/// The last 20 bytes must have `%%EOF`, and after it only CR, LF, space and NUL. If another byte
/// follows it, that is the offset of the error, otherwise it is the end of the input.
#[derive(Debug)]
pub struct PdfTail(Tail);

impl PdfTail {
    pub fn new() -> Self {
        Self(Tail::new(FILE_WINDOW))
    }
}

impl Default for PdfTail {
    fn default() -> Self {
        Self::new()
    }
}

impl Decoder for PdfTail {
    fn push(
        &mut self,
        data: &[u8],
        budget: &mut Budget,
        _sink: &mut dyn Sink,
    ) -> Result<(), LimitKind> {
        self.0.push(data, budget)
    }

    /// Only the end of the input tells whether it fits, so it never stops.
    fn stopped_at(&self) -> Option<u64> {
        None
    }

    fn finish(self, _budget: &mut Budget, sink: &mut dyn Sink) -> Outcome {
        self.0.finish(Skipped::Pdf, sink, check_pdf_end)
    }
}

fn check_pdf_end(window: &[u8]) -> Result<(), usize> {
    // What is still missing of the end.
    let mut missing = PDF_END;
    let mut wrong = None;
    for (at, byte) in window.iter().enumerate() {
        if missing.is_empty() {
            if matches!(byte, b'\r' | b'\n' | b' ' | 0) {
                continue;
            }
            wrong = Some(at);
            missing = PDF_END;
        }
        // A byte that does not fit is not compared with the first one again.
        missing = match missing.split_first() {
            Some((expected, rest)) if byte == expected => rest,
            _ => PDF_END,
        };
    }
    if missing.is_empty() {
        Ok(())
    } else {
        Err(wrong.unwrap_or(window.len()))
    }
}

/// Skips a file and checks its end.
///
/// The end of the type must be somewhere in the last 20 bytes. The offset of an error is the end of
/// the input.
#[derive(Debug)]
pub struct FileTail {
    kind: FileType,
    tail: Tail,
}

impl FileTail {
    pub fn new(kind: FileType) -> Self {
        Self {
            kind,
            tail: Tail::new(FILE_WINDOW),
        }
    }
}

impl Decoder for FileTail {
    fn push(
        &mut self,
        data: &[u8],
        budget: &mut Budget,
        _sink: &mut dyn Sink,
    ) -> Result<(), LimitKind> {
        self.tail.push(data, budget)
    }

    /// Only the end of the input tells whether it fits, so it never stops.
    fn stopped_at(&self) -> Option<u64> {
        None
    }

    fn finish(self, _budget: &mut Budget, sink: &mut dyn Sink) -> Outcome {
        let end: &[u8] = match self.kind {
            FileType::Png => b"IEND\xaeB`\x82",
            FileType::Jpeg => b"\xff\xd9",
            FileType::Pdf => PDF_END,
        };
        self.tail
            .finish(Skipped::File(self.kind), sink, |window| check(window, end))
    }
}

/// Skips the sensor data of a known script and checks its end.
///
/// The last 5 bytes must have `"}` before the first NUL among them. The offset of an error is the
/// end of the input.
#[derive(Debug)]
pub struct SensorData(Tail);

impl SensorData {
    pub fn new() -> Self {
        Self(Tail::new(SENSOR_WINDOW))
    }
}

impl Default for SensorData {
    fn default() -> Self {
        Self::new()
    }
}

impl Decoder for SensorData {
    fn push(
        &mut self,
        data: &[u8],
        budget: &mut Budget,
        _sink: &mut dyn Sink,
    ) -> Result<(), LimitKind> {
        self.0.push(data, budget)
    }

    /// Only the end of the input tells whether it fits, so it never stops.
    fn stopped_at(&self) -> Option<u64> {
        None
    }

    fn finish(self, _budget: &mut Budget, sink: &mut dyn Sink) -> Outcome {
        self.0.finish(Skipped::SensorData, sink, |window| {
            let before_nul = window.split(|byte| *byte == 0).next().unwrap_or_default();
            check(before_nul, b"\"}").map_err(|_| window.len())
        })
    }
}

/// Looks for `end` anywhere in `window`.
fn check(window: &[u8], end: &[u8]) -> Result<(), usize> {
    if window.windows(end.len()).any(|bytes| bytes == end) {
        Ok(())
    } else {
        Err(window.len())
    }
}
