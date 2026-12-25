//! Content that is recognised but not examined.

use crate::{Budget, Decoder, FileType, LimitKind, Outcome, Sink};

/// Skips a PDF and checks its end.
#[derive(Debug, Default)]
pub struct PdfTail {}

impl PdfTail {
    pub fn new() -> Self {
        Self {}
    }
}

// Stub: task 08
impl Decoder for PdfTail {
    fn push(
        &mut self,
        _data: &[u8],
        _budget: &mut Budget,
        _sink: &mut dyn Sink,
    ) -> Result<(), LimitKind> {
        Ok(())
    }

    fn stopped_at(&self) -> Option<u64> {
        Some(0)
    }

    fn finish(self, _budget: &mut Budget, _sink: &mut dyn Sink) -> Outcome {
        Outcome::Malformed { offset: 0 }
    }
}

/// Skips a file and checks its end.
#[derive(Debug)]
pub struct FileTail {}

impl FileTail {
    pub fn new(_kind: FileType) -> Self {
        Self {}
    }
}

// Stub: task 08
impl Decoder for FileTail {
    fn push(
        &mut self,
        _data: &[u8],
        _budget: &mut Budget,
        _sink: &mut dyn Sink,
    ) -> Result<(), LimitKind> {
        Ok(())
    }

    fn stopped_at(&self) -> Option<u64> {
        Some(0)
    }

    fn finish(self, _budget: &mut Budget, _sink: &mut dyn Sink) -> Outcome {
        Outcome::Malformed { offset: 0 }
    }
}

/// Skips the sensor data of a known script and checks its end.
#[derive(Debug, Default)]
pub struct SensorData {}

impl SensorData {
    pub fn new() -> Self {
        Self {}
    }
}

// Stub: task 08
impl Decoder for SensorData {
    fn push(
        &mut self,
        _data: &[u8],
        _budget: &mut Budget,
        _sink: &mut dyn Sink,
    ) -> Result<(), LimitKind> {
        Ok(())
    }

    fn stopped_at(&self) -> Option<u64> {
        Some(0)
    }

    fn finish(self, _budget: &mut Budget, _sink: &mut dyn Sink) -> Outcome {
        Outcome::Malformed { offset: 0 }
    }
}
