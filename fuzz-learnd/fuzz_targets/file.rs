//! Reads any bytes as a file of the learning services.
//!
//! What was read can be written and read again, and gives the same bytes then. Pieces of any size and
//! packing with gzip change nothing.
#![no_main]

use std::io::{self, BufRead, Read, Write};

use flate2::Compression;
use flate2::write::GzEncoder;
use libfuzzer_sys::fuzz_target;
use oas_learn_core::{
    Budget, CarryOn, Central, Decisions, Encoding, FromFile, Limits, Log, Monitor, ReadError,
    ScannerState, StateFile, ToFile, Trust, read, write,
};

const LIMITS: Limits = Limits {
    text_bytes: 1 << 10,
    unpacked_bytes: 1 << 20,
    memory_bytes: 1 << 20,
    files: 0,
};

/// For what we have written: it is longer than what was read, as each bad byte becomes three.
const WIDE: Limits = Limits {
    text_bytes: 1 << 10,
    unpacked_bytes: 1 << 30,
    memory_bytes: 1 << 30,
    files: 0,
};

/// Gives pieces with sizes that depend on `seed`.
struct Pieces<'a> {
    data: &'a [u8],
    seed: u8,
}

impl Read for Pieces<'_> {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

impl BufRead for Pieces<'_> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        let size = 1 + usize::from(self.seed % 32);
        Ok(&self.data[..size.min(self.data.len())])
    }

    fn consume(&mut self, amount: usize) {
        self.data = &self.data[amount..];
        self.seed = self.seed.wrapping_mul(5).wrapping_add(3);
    }
}

fn written<T: ToFile>(value: &T, encoding: Encoding) -> Vec<u8> {
    let mut out = Vec::new();
    write(value, encoding, &mut out).expect("everything that was read can be written");
    out
}

type Outcome = Result<(Vec<u8>, Encoding), ReadError>;

/// What a file gives, written as plain text, and the memory that was counted.
fn outcome<T: FromFile + ToFile>(from: &mut dyn BufRead, limits: Limits) -> (Outcome, u64) {
    let mut budget = Budget::new(limits);
    let result = read::<T>(from, &mut budget);
    let result = result.map(|(value, encoding)| (written(&value, Encoding::Plain), encoding));
    (result, budget.used())
}

fn check<T: FromFile + ToFile>(data: &[u8], seed: u8) {
    let whole = outcome::<T>(&mut &*data, LIMITS);
    assert_eq!(whole, outcome::<T>(&mut Pieces { data, seed }, LIMITS));

    if !data.starts_with(b"\x1f") {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(data).unwrap();
        let packed = encoder.finish().unwrap();
        let (result, used) = outcome::<T>(&mut &*packed, LIMITS);
        let result = result.map(|(file, encoding)| {
            assert_eq!(encoding, Encoding::Gzip);
            (file, Encoding::Plain)
        });
        assert_eq!((&result, used), (&whole.0, whole.1));
    }

    let Ok((file, _)) = whole.0 else { return };
    let again = read::<T>(&mut &*file, &mut Budget::new(WIDE));
    let Ok((value, Encoding::Plain)) = again else {
        panic!("what was written cannot be read");
    };
    assert_eq!(written(&value, Encoding::Plain), file);
    let packed = written(&value, Encoding::Gzip);
    let (result, _) = outcome::<T>(&mut &*packed, WIDE);
    assert_eq!(result, Ok((file, Encoding::Gzip)));
}

fuzz_target!(|data: &[u8]| {
    let [kind, seed, data @ ..] = data else {
        return;
    };
    let check = match kind % 8 {
        0 => check::<Log>,
        1 => check::<CarryOn>,
        2 => check::<StateFile>,
        3 => check::<Trust>,
        4 => check::<Monitor>,
        5 => check::<ScannerState>,
        6 => check::<Central>,
        _ => check::<Decisions>,
    };
    check(data, *seed);
});
