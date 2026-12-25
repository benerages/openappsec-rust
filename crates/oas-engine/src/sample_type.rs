//! What a value looks like.

use oas_decode::{SampleType, Samples, TypeSet};

use crate::Signatures;

/// So many NUL bytes make a value binary.
const NUL_BYTES: usize = 2;

/// The types with a pattern in the model.
pub(crate) const PATTERNS: [SampleType; 11] = [
    SampleType::HtmlInput,
    SampleType::Urls,
    SampleType::FreeText,
    SampleType::Pipes,
    SampleType::LongRandomText,
    SampleType::AdministrationConfig,
    SampleType::LocalFilePath,
    SampleType::SemicolonDelimiter,
    SampleType::AsteriskDelimiter,
    SampleType::CommaDelimiter,
    SampleType::AmpersandDelimiter,
];

impl Samples for Signatures {
    fn types(&self, value: &[u8]) -> TypeSet {
        let mut types = TypeSet::default();
        for kind in PATTERNS {
            let pattern = self.singles.sample_types.get(kind.name());
            if pattern.is_some_and(|pattern| pattern.is_match(value)) {
                types.insert(kind);
            }
        }
        if self.is_binary(value) {
            types.insert(SampleType::BinaryInput);
        }
        types
    }

    fn is_binary(&self, value: &[u8]) -> bool {
        let nul = value.iter().filter(|byte| **byte == 0);
        nul.take(NUL_BYTES).count() == NUL_BYTES || self.singles.magic_binary.is_match(value)
    }
}
