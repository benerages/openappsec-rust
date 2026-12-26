//! Random numbers that depend only on a seed.
//!
//! The method is SplitMix64: the state grows by a fixed odd number, and each result is the state after
//! three rounds of shifts and multiplications. All of it is done with 64-bit whole numbers that wrap on
//! purpose, so every machine gives the same numbers. It must not change, as the seed names a set of
//! sequences.

const STEP: u64 = 0x9e37_79b9_7f4a_7c15;

/// The numbers of one sequence.
pub struct Random {
    state: u64,
}

fn mix(value: u64) -> u64 {
    let value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    let value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

impl Random {
    /// The numbers for one sequence of a seed. They do not depend on the other sequences.
    #[must_use]
    pub fn new(seed: u64, sequence: u64) -> Self {
        let state = mix(mix(seed.wrapping_add(STEP)) ^ sequence.wrapping_mul(STEP));
        Self { state }
    }

    pub fn number(&mut self) -> u64 {
        self.state = self.state.wrapping_add(STEP);
        mix(self.state)
    }

    /// A number below `end`, or 0 if `end` is 0.
    pub fn below(&mut self, end: u64) -> u64 {
        let wide = u128::from(self.number()).wrapping_mul(u128::from(end));
        u64::try_from(wide >> 64).unwrap_or(0)
    }

    /// A number from `first` to `last`, both included.
    pub fn between(&mut self, first: u64, last: u64) -> u64 {
        let count = last.saturating_sub(first).saturating_add(1);
        first.saturating_add(self.below(count))
    }

    /// As [`Random::between`], for a number of things.
    pub fn size(&mut self, first: usize, last: usize) -> usize {
        let count = last.saturating_sub(first).saturating_add(1);
        let more = self.below(u64::try_from(count).unwrap_or(u64::MAX));
        first.saturating_add(usize::try_from(more).unwrap_or(0))
    }

    /// True in `percent` of 100 cases.
    pub fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }

    /// One of the items, or the default value if there is none.
    pub fn pick<T: Copy + Default>(&mut self, items: &[T]) -> T {
        let place = self.size(0, items.len().saturating_sub(1));
        items.get(place).copied().unwrap_or_default()
    }

    /// Brings the items into a random order.
    pub fn shuffle<T>(&mut self, items: &mut [T]) {
        for last in (1..items.len()).rev() {
            let other = self.size(0, last);
            items.swap(last, other);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Random;

    #[test]
    fn the_numbers_are_fixed() {
        let mut random = Random { state: 0 };
        // the published first results of SplitMix64 for the state 0
        assert_eq!(random.number(), 0xe220_a839_7b1d_cdaf);
        assert_eq!(random.number(), 0x6e78_9e6a_a1b9_65f4);
        assert_eq!(random.number(), 0x06c4_5d18_8009_454f);
    }

    #[test]
    fn every_number_of_a_range_occurs() {
        let mut random = Random::new(1, 1);
        let mut seen = [false; 5];
        for _ in 0..1000 {
            seen[random.size(0, 4)] = true;
            assert!((3..=9).contains(&random.between(3, 9)));
        }
        assert_eq!(seen, [true; 5]);
        assert_eq!(random.below(0), 0);
        assert_eq!(random.pick::<u8>(&[]), 0);
    }
}
