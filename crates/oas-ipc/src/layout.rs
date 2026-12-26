//! Where everything is in the shared memory.

/// Bytes of a segment. The table of the segments takes one of its own.
pub const SEGMENT: usize = 4096;

/// The longest message in bytes.
pub const MAX_MESSAGE: usize = 65_532;

/// The number of segments that the module asks for.
pub const SEGMENTS: u16 = 512;

/// The most segments whose values fit into the table.
const MAX_SEGMENTS: u16 = 2048;

// The fields before the table. Name and descriptors are never read.
pub(crate) const SIZE_OF_MEMORY: usize = 72;
pub(crate) const WRITE_POSITION: usize = 76;
pub(crate) const READ_POSITION: usize = 78;
pub(crate) const NUMBER_OF_SEGMENTS: usize = 80;
const TABLE: usize = 82;

/// In the table: a further segment of a message, or one that is left out at the end of the ring.
pub(crate) const SKIPPED: u16 = 0xFFFD;
/// In the table: an empty segment. No other value is above `SKIPPED`.
pub(crate) const EMPTY: u16 = 0xFFFE;

/// The size of a ring. Both sides take it from the handshake and never from the shared memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Geometry {
    segments: u16,
}

// No operation here can overflow: a ring has at most 2049 * 4096 + 82 bytes, and `usize` has at
// least 32 bits on both targets.
#[allow(clippy::arithmetic_side_effects)]
impl Geometry {
    /// `None` unless there are 2 to 2048 segments. A connection needs at least 32.
    pub const fn new(segments: u16) -> Option<Self> {
        if segments < 2 || segments > MAX_SEGMENTS {
            return None;
        }
        Some(Self { segments })
    }

    pub const fn segments(self) -> u16 {
        self.segments
    }

    /// The bytes of the ring, which the field `size_of_memory` holds. The file has one more.
    pub const fn bytes(self) -> usize {
        TABLE + (self.segments as usize + 1) * SEGMENT
    }

    /// A message with up to so many bytes always fits into an empty ring. A longer one can be
    /// refused, because a message never goes over the end of the ring.
    pub const fn always_fits(self) -> usize {
        let bytes = (self.segments / 2) as usize * SEGMENT;
        if bytes < MAX_MESSAGE {
            bytes
        } else {
            MAX_MESSAGE
        }
    }

    /// Where the value of a segment is in the table.
    pub(crate) const fn management(self, index: u16) -> Option<usize> {
        if index >= self.segments {
            return None;
        }
        Some(TABLE + 2 * index as usize)
    }

    /// Where the data of a segment begins.
    pub(crate) const fn data(self, index: u16) -> Option<usize> {
        if index >= self.segments {
            return None;
        }
        Some(TABLE + SEGMENT + index as usize * SEGMENT)
    }
}

// The numbers of `docs/behaviour/ring.md`, checked when this is built.
const _: () = {
    const fn is(found: Option<usize>, expected: usize) -> bool {
        matches!(found, Some(found) if found == expected)
    }

    assert!(Geometry::new(0).is_none());
    assert!(Geometry::new(1).is_none());
    assert!(Geometry::new(2049).is_none());
    assert!(Geometry::new(u16::MAX).is_none());

    let Some(ring) = Geometry::new(SEGMENTS) else {
        panic!()
    };
    assert!(ring.segments() == 512);
    assert!(ring.bytes() == 2_101_330);
    assert!(ring.always_fits() == 65_532);
    assert!(is(ring.management(0), 82));
    assert!(is(ring.management(511), 1104));
    assert!(ring.management(512).is_none());
    assert!(is(ring.data(0), 4178));
    assert!(is(ring.data(511), 2_097_234));
    assert!(ring.data(512).is_none());
    // The last segment ends where the ring ends.
    assert!(ring.bytes() == 2_097_234 + SEGMENT);

    let Some(least) = Geometry::new(2) else {
        panic!()
    };
    assert!(least.bytes() == 12_370);
    assert!(least.always_fits() == 4096);

    let Some(least_of_a_connection) = Geometry::new(32) else {
        panic!()
    };
    assert!(least_of_a_connection.bytes() == 135_250);
    assert!(least_of_a_connection.always_fits() == MAX_MESSAGE);

    let Some(most) = Geometry::new(2048) else {
        panic!()
    };
    assert!(most.bytes() == 8_392_786);
    // The table is full, and the data follows it.
    assert!(is(most.management(2047), 4176));
    assert!(is(most.data(0), 4178));

    // The positions and the table are at even places, so each of their values can be atomic.
    assert!(SIZE_OF_MEMORY + 4 == WRITE_POSITION);
    assert!(WRITE_POSITION + 2 == READ_POSITION);
    assert!(READ_POSITION + 2 == NUMBER_OF_SEGMENTS);
    assert!(NUMBER_OF_SEGMENTS + 2 == TABLE);
    assert!(TABLE.is_multiple_of(2));
    assert!(MAX_MESSAGE < SKIPPED as usize && SKIPPED < EMPTY);
};
