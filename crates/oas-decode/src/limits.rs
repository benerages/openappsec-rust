//! Limits that every decoder shares.

/// Up to this much output, `Limits::ratio` does not apply.
const RATIO_FREE_BYTES: u64 = 64 * 1024;

/// The most that decoding may use. A count equal to its limit is still allowed.
///
/// For the numbers of bytes, `u64::MAX` means one less.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Bytes given to the decoders of the first layer, for the head and for the body each.
    pub body_bytes: u64,
    /// Objects and arrays that are open at the same time.
    pub depth: u16,
    /// Fields reported to the sink.
    pub fields: u32,
    /// Encodings inside each other, also parts of a split value and Base64 pairs.
    pub layers: u8,
    /// Bytes the decoders produce.
    pub output_bytes: u64,
    /// Output bytes for each byte of its base, see `Budget::give`, once there are more than 64 KiB
    /// of output.
    pub ratio: u32,
    /// Bytes looked at, counted again each time.
    pub work_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            body_bytes: 1024 * 1024,
            depth: 40,
            fields: 16_384,
            layers: 8,
            output_bytes: 8 * 1024 * 1024,
            ratio: 32,
            work_bytes: 64 * 1024 * 1024,
        }
    }
}

/// Names the limit that was hit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitKind {
    Body,
    Depth,
    Fields,
    Layers,
    Output,
    Ratio,
    Work,
}

/// Counts what decoding uses. A limit that was hit stays hit; the others go on counting.
#[derive(Debug)]
pub struct Budget {
    limits: Limits,
    input: u64,
    /// Counted before `begin_body`.
    input_of_head: u64,
    /// Bytes counted by `give`.
    given: u64,
    output: u64,
    /// Bytes counted by `repeat`.
    repeated: u64,
    work: u64,
    fields: u64,
    depth: u16,
    depth_hit: bool,
    layers: u8,
    layers_hit: bool,
    /// `Output` or `Ratio`, whichever was hit first.
    output_hit: Option<LimitKind>,
    share: Option<Share>,
}

/// A part of the work that one task may use.
#[derive(Debug)]
struct Share {
    left: u64,
    used: u64,
    /// Something did not fit.
    is_hit: bool,
}

impl Budget {
    pub fn new(limits: Limits) -> Self {
        // The counters stay at `u64::MAX` when they are full. This must be over every limit.
        let below_full = |limit: u64| limit.min(u64::MAX.saturating_sub(1));
        Self {
            limits: Limits {
                body_bytes: below_full(limits.body_bytes),
                output_bytes: below_full(limits.output_bytes),
                work_bytes: below_full(limits.work_bytes),
                ..limits
            },
            input: 0,
            input_of_head: 0,
            given: 0,
            output: 0,
            repeated: 0,
            work: 0,
            fields: 0,
            depth: 0,
            depth_hit: false,
            layers: 0,
            layers_hit: false,
            output_hit: None,
            share: None,
        }
    }

    /// Counts input bytes. Call it before `output` for the same bytes, the ratio depends on it.
    ///
    /// With two or more open layers the bytes were counted as input before, in the value around
    /// them. They count only as work then.
    pub fn input(&mut self, n: usize) -> Result<(), LimitKind> {
        if self.is_inner() {
            return self.work(n);
        }
        add(
            &mut self.input,
            bytes(n),
            self.limits.body_bytes,
            LimitKind::Body,
        )
    }

    /// From here on the body is read. `body_bytes` holds for the head and for the body, each alone.
    /// All other counters go on, and the base of `ratio` is taken from both.
    pub fn begin_body(&mut self) {
        self.input_of_head = self.input_of_head.saturating_add(self.input);
        self.input = 0;
    }

    /// Counts the bytes of a value that `Deep` gets. A decoder counts them as input only if it gets
    /// them too, so they are the base of `ratio` where they are more. They are no input for
    /// `body_bytes`. Call it before `output` for the same bytes.
    pub(crate) fn give(&mut self, n: usize) {
        self.given = self.given.saturating_add(bytes(n));
    }

    /// Counts `data` as input and as work, in an inner layer only as work. Returns the part that
    /// fits the limits, and which limit cut the rest off.
    ///
    /// Of the rest only the first byte counts. So the counters are the same for every way to cut
    /// the input into pieces.
    pub(crate) fn accept<'a>(&mut self, data: &'a [u8]) -> (&'a [u8], Result<(), LimitKind>) {
        let work_left = self.limits.work_bytes.saturating_sub(self.work);
        let share_left = self.share.as_ref().map_or(u64::MAX, |share| share.left);
        let work_left = work_left.min(share_left);
        let body_left = if self.is_inner() {
            u64::MAX
        } else {
            self.limits.body_bytes.saturating_sub(self.input)
        };
        let data = prefix(data, work_left.min(body_left).saturating_add(1));
        let input = if self.is_inner() {
            Ok(())
        } else {
            self.input(data.len())
        };
        let data = prefix(data, body_left);
        let work = self.work(data.len());
        (prefix(data, work_left), work.and(input))
    }

    /// Counts output bytes, for both `output_bytes` and `ratio`.
    pub fn output(&mut self, n: usize) -> Result<(), LimitKind> {
        if let Some(kind) = self.output_hit {
            return Err(kind);
        }
        let limit = self.limits.output_bytes.saturating_sub(self.repeated);
        let result = add(&mut self.output, bytes(n), limit, LimitKind::Output).and_then(|()| {
            // Not the sum, because most bytes are in both.
            let input = self.input.saturating_add(self.input_of_head);
            let base = input.max(self.given);
            let allowed = base.saturating_mul(u64::from(self.limits.ratio));
            if self.output > RATIO_FREE_BYTES && self.output > allowed {
                Err(LimitKind::Ratio)
            } else {
                Ok(())
            }
        });
        self.output_hit = result.err();
        result
    }

    /// Counts bytes that are reported again, such as the path of a field. They count for
    /// `output_bytes` but not for `ratio`: a long path before many short values is normal.
    pub(crate) fn repeat(&mut self, n: usize) -> Result<(), LimitKind> {
        if let Some(kind) = self.output_hit {
            return Err(kind);
        }
        let limit = self.limits.output_bytes.saturating_sub(self.output);
        let result = add(&mut self.repeated, bytes(n), limit, LimitKind::Output);
        self.output_hit = result.err();
        result
    }

    /// Counts bytes that are looked at.
    ///
    /// What does not fit an open share must not be done, so it counts nothing.
    pub fn work(&mut self, n: usize) -> Result<(), LimitKind> {
        if let Some(share) = &mut self.share {
            let left = share.left.checked_sub(bytes(n));
            let Some(left) = left.filter(|_| !share.is_hit) else {
                share.is_hit = true;
                return Err(LimitKind::Work);
            };
            share.left = left;
            share.used = share.used.saturating_add(bytes(n));
        }
        add(
            &mut self.work,
            bytes(n),
            self.limits.work_bytes,
            LimitKind::Work,
        )
    }

    /// Bytes of work that were counted so far.
    pub fn work_used(&self) -> u64 {
        self.work
    }

    /// Until `end_share`, only so many more bytes of work fit. `work_bytes` still holds. If
    /// something did not fit, nothing more fits. A share that is still open ends.
    pub fn begin_share(&mut self, bytes: u64) {
        self.share = Some(Share {
            left: bytes,
            used: 0,
            is_hit: false,
        });
    }

    /// From here on only `work_bytes` holds. Returns the work that was counted in the share.
    pub fn end_share(&mut self) -> u64 {
        self.share.take().map_or(0, |share| share.used)
    }

    /// Counts one field.
    pub fn field(&mut self) -> Result<(), LimitKind> {
        add(
            &mut self.fields,
            1,
            u64::from(self.limits.fields),
            LimitKind::Fields,
        )
    }

    /// Opens a level. Each `Ok` needs one `leave`, also when the decoder stops early.
    pub fn enter(&mut self) -> Result<(), LimitKind> {
        if self.depth_hit || self.depth >= self.limits.depth {
            self.depth_hit = true;
            return Err(LimitKind::Depth);
        }
        self.depth = self.depth.saturating_add(1);
        Ok(())
    }

    /// Closes a level.
    pub fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    /// Whether `enter_layer` would be `Ok`. Asking does not hit the limit.
    pub fn has_layer_left(&self) -> bool {
        !self.layers_hit && self.layers < self.limits.layers
    }

    /// Opens a layer. Each `Ok` needs one `leave_layer`, also when the decoder stops early.
    pub fn enter_layer(&mut self) -> Result<(), LimitKind> {
        if !self.has_layer_left() {
            self.layers_hit = true;
            return Err(LimitKind::Layers);
        }
        self.layers = self.layers.saturating_add(1);
        Ok(())
    }

    /// Closes a layer.
    pub fn leave_layer(&mut self) {
        self.layers = self.layers.saturating_sub(1);
    }

    fn is_inner(&self) -> bool {
        self.layers >= 2
    }
}

pub(crate) fn bytes(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

fn prefix(data: &[u8], n: u64) -> &[u8] {
    usize::try_from(n)
        .ok()
        .and_then(|n| data.get(..n))
        .unwrap_or(data)
}

fn add(used: &mut u64, n: u64, limit: u64, kind: LimitKind) -> Result<(), LimitKind> {
    *used = used.saturating_add(n);
    if *used > limit { Err(kind) } else { Ok(()) }
}
