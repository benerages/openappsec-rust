//! A learned state for comparisons.
//!
//! ```json
//! {"types":{"url_param#q":["html_input"]},"keywords":{"url_param#q":["select"]}}
//! ```
//!
//! The keys are those of `filter_key`, in `keywords` also the names of types.

use std::collections::{BTreeMap, BTreeSet};

use oas_decode::{SampleType, TypeSet};
use oas_engine::Learned;

const TYPES: [SampleType; 14] = [
    SampleType::HtmlInput,
    SampleType::Urls,
    SampleType::FreeText,
    SampleType::FreeTextFrench,
    SampleType::Pipes,
    SampleType::LongRandomText,
    SampleType::Base64,
    SampleType::AdministrationConfig,
    SampleType::LocalFilePath,
    SampleType::SemicolonDelimiter,
    SampleType::AsteriskDelimiter,
    SampleType::CommaDelimiter,
    SampleType::AmpersandDelimiter,
    SampleType::BinaryInput,
];

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    types: BTreeMap<String, Vec<String>>,
    keywords: BTreeMap<String, BTreeSet<String>>,
}

/// Fixed answers from a file.
#[derive(Clone, Debug, Default)]
pub struct TestLearned {
    types: BTreeMap<Vec<u8>, TypeSet>,
    keywords: BTreeMap<Vec<u8>, BTreeSet<Vec<u8>>>,
}

impl TestLearned {
    /// A type that nobody knows has no effect, as in the engine.
    pub fn from_json(text: &[u8]) -> Result<Self, String> {
        let file: File = serde_json::from_slice(text).map_err(|error| error.to_string())?;
        let types = file.types.into_iter().map(|(key, names)| {
            let mut types = TypeSet::default();
            for kind in TYPES {
                if names.iter().any(|name| name == kind.name()) {
                    types.insert(kind);
                }
            }
            (key.into_bytes(), types)
        });
        let keywords = file.keywords.into_iter().map(|(key, words)| {
            let words = words.into_iter().map(String::into_bytes).collect();
            (key.into_bytes(), words)
        });
        Ok(Self {
            types: types.collect(),
            keywords: keywords.collect(),
        })
    }
}

impl Learned for TestLearned {
    fn types(&self, key: &[u8]) -> TypeSet {
        self.types.get(key).copied().unwrap_or_default()
    }

    fn is_confident(&self, key: &[u8], keyword: &[u8]) -> bool {
        let words = self.keywords.get(key);
        words.is_some_and(|words| words.contains(keyword))
    }
}
