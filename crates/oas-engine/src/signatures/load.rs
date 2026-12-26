//! Reads the patterns and the words that activate them.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use regex::bytes::Regex;
use serde_json::{Map, Value};

use crate::LoadError;
use crate::sample_type::PATTERNS;
use crate::signatures::gate::Tables;
use crate::signatures::headers::STRICT;
use crate::signatures::translate::{Pattern, Translated, compile, group_name, translate};
use crate::signatures::{List, PatternId};

const NO_REGEX: &str = "_noregex";

// Patterns of the C++ code that are not in the model.
const NOSPACES_LONG_VALUE: &str = r"^[^\s]{16,}$";
const EVASION_HEX: &str = r"(?:(?<!(?<!0x|%u)[0-9a-f][0-9a-f])|(?<!(?<!%)[0-9a-f][0-9a-f]))(0x[0-9a-f][0-9a-f])[\w.%?*\/\\]|[\w.%?*\/\\](?:(?<!(?<!0x|%u)[0-9a-f][0-9a-f])|(?<!(?<!%)[0-9a-f][0-9a-f]))(0x[0-9a-f][0-9a-f])";
const EVASION_BAD_HEX: &str = r"(%[cC]1%(([19][cC])|([pP][cC])|(8[sS])))[\w.%?*\/\\]|[\w.%?*\/\\](%[cC]1%(([19][cC])|([pP][cC])|(8[sS])))";
const UTF_EVASION_FOR_DOT: &str =
    r"(%[cC]0%[562aAfFeE][eE])[\w.%?*\/\\]|[\w.%?*\/\\](%[cC]0%[562aAfFeE][eE])";
/// The part of `EVASION_BAD_HEX` that is replaced.
const BAD_HEX: &str = r"%[cC]1%([19][cC]|[pP][cC]|8[sS])";
/// The part of `UTF_EVASION_FOR_DOT` that is replaced.
const DOT: &str = r"%[cC]0%[562aAfFeE][eE]";
const QUOTED_COMMA: &str = r#""\s*,\s*""#;

/// Immutable after loading. One value serves all threads.
pub struct Signatures {
    pub(crate) lists: Lists,
    pub(crate) words: Words,
    /// Finds the words.
    pub(crate) gate: Tables,
    pub(crate) singles: Singles,
    user_agent_prefix: Regex,
}

/// The five lists, in the order of the model.
pub(crate) struct Lists {
    pub specific: Vec<Compiled>,
    pub words: Vec<Compiled>,
    pub pattern: Vec<Compiled>,
    pub response_words: Vec<Compiled>,
    pub response_pattern: Vec<Compiled>,
}

/// The single patterns that belong to no other module.
pub(crate) struct Singles {
    pub un_escape: Regex,
    pub quotes: Regex,
    pub comment: Regex,
    pub quotes_space: Regex,
    pub long_text: Regex,
    /// A long value without white space.
    pub no_spaces: Pattern,
    /// A `0x41` that stands next to a part of a path.
    pub hex_near_path: Pattern,
    /// The same for `bad_hex`.
    pub bad_hex_near_path: Pattern,
    /// The same for `dot`.
    pub dot_near_path: Pattern,
    /// A wrong escape of `/` or `\`.
    pub bad_hex: Regex,
    /// A wrong escape of `.`.
    pub dot: Regex,
    pub quoted_comma: Regex,
    /// Keywords that say nothing in a long value without white space.
    pub ignored_without_spaces: Vec<String>,
    pub ignored: Ignored,
    pub ignored_in_url: Ignored,
    pub ignored_in_headers: Ignored,
    pub good_header_name: Regex,
    pub magic_binary: Regex,
    /// Matches the name of a pattern.
    pub binary_keywords: Regex,
    /// By the name of the header.
    pub headers: BTreeMap<String, Pattern>,
    /// By the name of the header. They are used with `CleanHeaders::Strict`.
    pub strict_headers: BTreeMap<&'static str, Regex>,
    /// By the name of the type.
    pub sample_types: BTreeMap<String, Pattern>,
    /// By the name of a pattern.
    pub attack_types: BTreeMap<String, Vec<String>>,
}

/// What does not count in some places of a request.
pub(crate) struct Ignored {
    /// Keywords.
    pub keys: Vec<String>,
    /// Names of patterns, and texts that a pattern found.
    pub patterns: Vec<String>,
    /// A value that needs no search.
    pub harmless: Option<Regex>,
}

impl Signatures {
    /// Gets all of `waap.data`.
    pub fn from_json(data: &Value) -> Result<Self, LoadError> {
        let model = data
            .get("waap_signatures")
            .ok_or(LoadError::Missing("waap_signatures"))?;
        let texts = Texts {
            specific: filled(model, "specific_acuracy_keywords_regex_list")?,
            words: filled(model, "words_regex_list")?,
            pattern: filled(model, "pattern_regex_list")?,
            response_words: filled(model, "resp_body_words_regex_list")?,
            response_pattern: filled(model, "resp_body_pattern_regex_list")?,
        };
        let mut lists = Lists {
            specific: list(List::Specific, &texts.specific)?,
            words: list(List::Words, &texts.words)?,
            pattern: list(List::Pattern, &texts.pattern)?,
            response_words: list(List::ResponseWords, &texts.response_words)?,
            response_pattern: list(List::ResponsePattern, &texts.response_pattern)?,
        };
        let singles = Singles {
            un_escape: entry_pattern(model, "un_escape_pattern")?,
            quotes: entry_pattern(model, "quotes_ev_pattern")?,
            comment: entry_pattern(model, "comment_ev_pattern")?,
            quotes_space: entry_pattern(model, "quotes_space_ev_fast_reg")?,
            long_text: entry_pattern(model, "longtext_re")?,
            no_spaces: constant("nospaces_long_value_re", NOSPACES_LONG_VALUE)?,
            hex_near_path: constant("evasion_hex_regex", EVASION_HEX)?,
            bad_hex_near_path: constant("evasion_bad_hex_regex", EVASION_BAD_HEX)?,
            dot_near_path: constant("utf_evasion_for_dot", UTF_EVASION_FOR_DOT)?,
            bad_hex: single("bad_hex", BAD_HEX)?,
            dot: single("dot", DOT)?,
            quoted_comma: single("quoted_comma", QUOTED_COMMA)?,
            ignored_without_spaces: owned_strings(model, "ignored_for_nospace_long_value")?,
            ignored: ignored(
                model,
                "global_ignored",
                ["global_ignored.keys", "global_ignored.patterns"],
                None,
            )?,
            ignored_in_url: ignored(
                model,
                "ignored_for_url",
                ["ignored_for_url.keys", "ignored_for_url.patterns"],
                Some("ignored_for_url.regex"),
            )?,
            ignored_in_headers: ignored(
                model,
                "ignored_for_headers",
                ["ignored_for_headers.keys", "ignored_for_headers.patterns"],
                Some("ignored_for_headers.regex"),
            )?,
            good_header_name: entry_pattern(model, "good_header_name_re")?,
            magic_binary: entry_pattern(model, "format_magic_binary_re")?,
            binary_keywords: entry_pattern(model, "binary_data_kw_filter")?,
            headers: named_patterns(model, "headers_re")?,
            strict_headers: strict_headers()?,
            sample_types: sample_types(model)?,
            attack_types: attack_types(model)?,
        };
        let words = Words::new(model, &texts, &mut lists)?;
        Ok(Self {
            lists,
            gate: Tables::new(&words)?,
            words,
            singles,
            user_agent_prefix: entry_pattern(model, "user_agent_prefix_re")?,
        })
    }

    /// Removes the name of a known client from the start of a `User-Agent`.
    pub fn without_agent_prefix<'v>(&self, value: &'v [u8]) -> &'v [u8] {
        let prefix = self.user_agent_prefix.find(value);
        let end = prefix.map_or(0, |found| found.end());
        value.get(end..).unwrap_or(value)
    }
}

pub(crate) struct Compiled {
    pub id: PatternId,
    pub name: String,
    pub search: Search,
}

pub(crate) enum Search {
    /// The pattern does not run. If its word is active, the match is this word in lower case.
    Literal(Vec<u8>),
    Whole(Regex),
    /// The keyword is the named group, and the regex goes on after it. `find_named` searches it.
    Named(Regex),
}

/// The words that activate patterns.
#[derive(Debug, Default)]
pub(crate) struct Words {
    /// The words to search for.
    pub keys: Vec<Key>,
    /// All words and names of groups. Numbers of words are places in this list.
    pub words: Vec<Word>,
    pub groups: Vec<Group>,
    /// The empty word. It is always active.
    pub empty: Option<usize>,
}

/// A word to search for and the numbers of its four forms. A form that nothing uses is `None`.
#[derive(Debug)]
pub(crate) struct Key {
    pub text: String,
    /// Every occurrence counts.
    pub literal: bool,
    pub base: Option<usize>,
    /// No word character before it.
    pub napre: Option<usize>,
    /// No word character after it.
    pub napost: Option<usize>,
    /// Neither before nor after it.
    pub napost_napre: Option<usize>,
}

/// What an active word does.
#[derive(Debug, Default)]
pub(crate) struct Word {
    pub name: String,
    /// The request patterns that run.
    pub patterns: Vec<PatternId>,
    /// The words that become active too.
    pub sets: Vec<usize>,
    /// Places in [`Words::groups`].
    pub groups: Vec<usize>,
}

/// Becomes active when enough of its words are active.
#[derive(Debug)]
pub(crate) struct Group {
    pub needed: usize,
    /// The word of the group itself.
    pub word: usize,
}

/// The patterns as they are in the model.
struct Texts<'m> {
    specific: Vec<&'m str>,
    words: Vec<&'m str>,
    pattern: Vec<&'m str>,
    response_words: Vec<&'m str>,
    response_pattern: Vec<&'m str>,
}

/// Where a pattern is and which word activates it.
struct Place<'m> {
    list: List,
    index: usize,
    word: Option<&'m str>,
    literal: bool,
}

impl Words {
    /// Also turns the patterns that a word stands for into literals.
    fn new(model: &Value, texts: &Texts<'_>, lists: &mut Lists) -> Result<Self, LoadError> {
        let entries = object(model, "preconditions")?;
        let keys = filled(model, "precondition_keys")?;
        let mut places = HashMap::new();
        for (list, patterns) in [
            (List::Specific, &texts.specific),
            (List::Words, &texts.words),
            (List::Pattern, &texts.pattern),
            (List::ResponseWords, &texts.response_words),
            (List::ResponsePattern, &texts.response_pattern),
        ] {
            for (index, pcre2) in patterns.iter().enumerate() {
                let place = Place {
                    list,
                    index,
                    word: None,
                    literal: false,
                };
                if places.insert(*pcre2, place).is_some() {
                    let reason = "the pattern is there twice";
                    return Err(pattern_error(list_name(list), index, pcre2, reason));
                }
            }
        }

        let mut words = Self::default();
        let mut numbers = HashMap::new();
        for name in entries
            .keys()
            .map(String::as_str)
            .chain(keys.iter().copied())
        {
            words.number(&mut numbers, name);
        }
        let mut groups = HashMap::new();
        let mut literal_words = Vec::new();
        for (name, actions) in entries {
            let error = |reason: String| LoadError::Precondition {
                word: name.clone(),
                reason,
            };
            let actions = actions.as_array();
            let actions = actions.ok_or_else(|| error("there is no list of actions".to_owned()))?;
            let (mut sets, mut in_groups) = (Vec::new(), Vec::new());
            for action in actions {
                match Action::new(action).ok_or_else(|| error(format!("{action} is not known")))? {
                    Action::Regex { pcre2, literal } => {
                        let place = places.get_mut(pcre2);
                        let place =
                            place.ok_or_else(|| error(format!("{pcre2:?} is in no list")))?;
                        if place.word.is_some_and(|word| word != name) {
                            return Err(error(format!("{pcre2:?} is under two words")));
                        }
                        place.word = Some(name);
                        place.literal |= literal;
                        if literal {
                            literal_words.push(name.as_str());
                        }
                    }
                    Action::Set(target) => {
                        let target = words.number(&mut numbers, target);
                        if !sets.contains(&target) {
                            sets.push(target);
                        }
                    }
                    Action::Group { needed, group } => {
                        let word = words.number(&mut numbers, group);
                        let group = *groups.entry(word).or_insert_with(|| {
                            words.groups.push(Group { needed, word });
                            words.groups.len().saturating_sub(1)
                        });
                        if !in_groups.contains(&group) {
                            in_groups.push(group);
                        }
                    }
                }
            }
            if let Some(word) = words.get_mut(&numbers, name) {
                word.sets = sets;
                word.groups = in_groups;
            }
        }

        words.connect(&numbers, places, lists)?;
        literal_words.sort_unstable();
        let literal = |word: &str| literal_words.binary_search(&word).is_ok();
        for key in keys.iter().filter(|key| !key.is_empty()) {
            let forms = ["_napre", "_napost", "_napost_napre"].map(|form| format!("{key}{form}"));
            let [napre, napost, both] = forms.each_ref().map(|form| {
                let number = numbers.get(form.as_str());
                number.copied()
            });
            words.keys.push(Key {
                text: (*key).to_owned(),
                literal: forms.iter().any(|form| literal(form)),
                base: numbers.get(key).copied(),
                napre,
                napost,
                napost_napre: both,
            });
        }
        words.empty = numbers.get("").copied();
        words.check_activation()?;
        Ok(words)
    }

    /// Each word with request patterns must be able to become active: as the empty word or a form
    /// of a key, by a set of such a word, or by a group with enough words of these kinds.
    fn check_activation(&self) -> Result<(), LoadError> {
        let forms = self.keys.iter().flat_map(|key| {
            let forms = [key.base, key.napre, key.napost, key.napost_napre];
            forms.into_iter().flatten()
        });
        let found: BTreeSet<usize> = forms.chain(self.empty).collect();
        let mut active = found.clone();
        for word in found.iter().filter_map(|number| self.words.get(*number)) {
            active.extend(&word.sets);
        }
        let groups = active
            .iter()
            .filter_map(|number| self.words.get(*number))
            .flat_map(|word| &word.groups);
        let mut counts = vec![0_usize; self.groups.len()];
        for group in groups {
            if let Some(count) = counts.get_mut(*group) {
                *count = count.saturating_add(1);
            }
        }
        let full = self.groups.iter().zip(counts);
        let full = full.filter(|(group, count)| *count >= group.needed);
        active.extend(full.map(|(group, _)| group.word));
        for (number, word) in self.words.iter().enumerate() {
            if !word.patterns.is_empty() && !active.contains(&number) {
                return Err(LoadError::Precondition {
                    word: word.name.clone(),
                    reason: "it has patterns, but nothing makes it active".to_owned(),
                });
            }
        }
        Ok(())
    }

    /// The number of a word, a new one if it has none yet.
    fn number<'m>(&mut self, numbers: &mut HashMap<&'m str, usize>, name: &'m str) -> usize {
        *numbers.entry(name).or_insert_with(|| {
            let word = Word {
                name: name.to_owned(),
                ..Word::default()
            };
            self.words.push(word);
            self.words.len().saturating_sub(1)
        })
    }

    fn get_mut(&mut self, numbers: &HashMap<&str, usize>, name: &str) -> Option<&mut Word> {
        self.words.get_mut(*numbers.get(name)?)
    }

    /// Gives each request pattern to its word. Without a gate all patterns of a response run, so
    /// they have no word and none of them is a literal.
    fn connect(
        &mut self,
        numbers: &HashMap<&str, usize>,
        places: HashMap<&str, Place<'_>>,
        lists: &mut Lists,
    ) -> Result<(), LoadError> {
        let mut places: Vec<_> = places.into_iter().collect();
        places.sort_unstable_by_key(|(_, place)| (place.list, place.index));
        for (pcre2, place) in places {
            let patterns = match place.list {
                List::Specific => &mut lists.specific,
                List::Words => &mut lists.words,
                List::Pattern => &mut lists.pattern,
                List::ResponseWords | List::ResponsePattern => continue,
            };
            let word = place.word.and_then(|name| self.get_mut(numbers, name));
            let (Some(word), Some(pattern)) = (word, patterns.get_mut(place.index)) else {
                let reason = "no word activates it";
                return Err(pattern_error(
                    list_name(place.list),
                    place.index,
                    pcre2,
                    reason,
                ));
            };
            word.patterns.push(pattern.id);
            if place.literal {
                let text = base_word(&word.name).to_ascii_lowercase();
                pattern.search = Search::Literal(text.into_bytes());
            }
        }
        Ok(())
    }
}

enum Action<'m> {
    Regex { pcre2: &'m str, literal: bool },
    Set(&'m str),
    Group { needed: usize, group: &'m str },
}

impl<'m> Action<'m> {
    fn new(action: &'m Value) -> Option<Self> {
        let parts: Option<Vec<_>> = action.as_array()?.iter().map(Value::as_str).collect();
        match *parts?.as_slice() {
            ["regex", pcre2, flag] if flag.is_empty() || flag == NO_REGEX => Some(Self::Regex {
                pcre2,
                literal: flag == NO_REGEX,
            }),
            ["set", name] => Some(Self::Set(name)),
            ["and_condition", group] => {
                let (needed, _) = group.split_once('_')?;
                let needed = needed.parse().ok().filter(|needed| *needed > 0)?;
                Some(Self::Group { needed, group })
            }
            _ => None,
        }
    }
}

/// A word without the suffix of its form.
pub(super) fn base_word(word: &str) -> &str {
    ["_napost_napre", "_napost", "_napre"]
        .iter()
        .find_map(|suffix| word.strip_suffix(suffix))
        .unwrap_or(word)
}

fn list_name(list: List) -> &'static str {
    match list {
        List::Specific => "specific_acuracy_keywords_regex_list",
        List::Words => "words_regex_list",
        List::Pattern => "pattern_regex_list",
        List::ResponseWords => "resp_body_words_regex_list",
        List::ResponsePattern => "resp_body_pattern_regex_list",
    }
}

fn list(list: List, patterns: &[&str]) -> Result<Vec<Compiled>, LoadError> {
    let compiled = patterns.iter().enumerate().map(|(index, pcre2)| {
        list_pattern(list, index, pcre2)
            .map_err(|reason| pattern_error(list_name(list), index, pcre2, &reason))
    });
    compiled.collect()
}

fn list_pattern(list: List, index: usize, pcre2: &str) -> Result<Compiled, String> {
    let id = PatternId {
        list,
        index: u16::try_from(index).map_err(|_| "the list is too long")?,
    };
    let list = list_name(list);
    let name = group_name(pcre2).ok_or("there is no named group around it")?;
    let search = match translate(list, pcre2)? {
        Translated::Whole(text) => Search::Whole(compile(list, &text)?),
        Translated::Named(text) => Search::Named(compile(list, &text)?),
        Translated::Function(_) => return Err("a function has no ranges".to_owned()),
    };
    Ok(Compiled {
        id,
        name: name.to_owned(),
        search,
    })
}

fn pattern_error(list: &str, index: usize, pcre2: &str, reason: &str) -> LoadError {
    LoadError::Pattern {
        list: list.to_owned(),
        index,
        name: group_name(pcre2).unwrap_or_default().to_owned(),
        reason: reason.to_owned(),
    }
}

/// For the single patterns that other modules own.
pub(crate) fn single(name: &str, pcre2: &str) -> Result<Regex, LoadError> {
    let error = |reason| LoadError::Pattern {
        list: "single".to_owned(),
        index: 0,
        name: name.to_owned(),
        reason,
    };
    match translate(name, pcre2).map_err(error)? {
        Translated::Whole(text) => compile(name, &text).map_err(error),
        Translated::Named(_) => Err(error("only a list has named groups".to_owned())),
        Translated::Function(_) => Err(error("it is a function".to_owned())),
    }
}

fn constant(name: &str, pcre2: &str) -> Result<Pattern, LoadError> {
    Pattern::new(name, name, pcre2)
}

/// The names of the parts are those with the name of the entry before them.
fn ignored(
    model: &Value,
    name: &'static str,
    [keys, patterns]: [&'static str; 2],
    harmless: Option<&'static str>,
) -> Result<Ignored, LoadError> {
    let parts = object(model, name)?;
    let part = |path: &'static str| {
        let key = path.rsplit('.').next().unwrap_or(path);
        parts.get(key).ok_or(LoadError::Missing(path))
    };
    let list = |path| owned(part(path)?).ok_or_else(|| wrong_form(path));
    let pattern = |path| {
        let pcre2 = part(path)?.as_str();
        single(path, pcre2.ok_or_else(|| wrong_form(path))?)
    };
    Ok(Ignored {
        keys: list(keys)?,
        patterns: list(patterns)?,
        harmless: harmless.map(pattern).transpose()?,
    })
}

fn entry<'m>(model: &'m Value, name: &'static str) -> Result<&'m Value, LoadError> {
    model.get(name).ok_or(LoadError::Missing(name))
}

fn wrong_form(name: &str) -> LoadError {
    LoadError::Json(format!("{name} has another form"))
}

fn strings<'m>(model: &'m Value, name: &'static str) -> Result<Vec<&'m str>, LoadError> {
    string_list(entry(model, name)?).ok_or_else(|| wrong_form(name))
}

/// The same, but an empty list is an error.
fn filled<'m>(model: &'m Value, name: &'static str) -> Result<Vec<&'m str>, LoadError> {
    let list = strings(model, name)?;
    if list.is_empty() {
        return Err(is_empty(name));
    }
    Ok(list)
}

fn owned_strings(model: &Value, name: &'static str) -> Result<Vec<String>, LoadError> {
    owned(entry(model, name)?).ok_or_else(|| wrong_form(name))
}

fn is_empty(name: &str) -> LoadError {
    LoadError::Json(format!("{name} is empty"))
}

fn string_list(list: &Value) -> Option<Vec<&str>> {
    list.as_array()?.iter().map(Value::as_str).collect()
}

fn owned(list: &Value) -> Option<Vec<String>> {
    let texts = string_list(list)?.into_iter().map(str::to_owned);
    Some(texts.collect())
}

fn object<'m>(model: &'m Value, name: &'static str) -> Result<&'m Map<String, Value>, LoadError> {
    entry(model, name)?
        .as_object()
        .ok_or_else(|| wrong_form(name))
}

/// The same, but an empty object is an error.
fn filled_object<'m>(
    model: &'m Value,
    name: &'static str,
) -> Result<&'m Map<String, Value>, LoadError> {
    let object = object(model, name)?;
    if object.is_empty() {
        return Err(is_empty(name));
    }
    Ok(object)
}

fn entry_pattern(model: &Value, name: &'static str) -> Result<Regex, LoadError> {
    let pcre2 = entry(model, name)?.as_str();
    single(name, pcre2.ok_or_else(|| wrong_form(name))?)
}

/// These patterns are for our own engine, so they are not translated.
fn strict_headers() -> Result<BTreeMap<&'static str, Regex>, LoadError> {
    let patterns = STRICT.into_iter().enumerate();
    let patterns = patterns.map(|(index, (name, pattern))| {
        let error = |reason| LoadError::Pattern {
            list: "strict_headers".to_owned(),
            index,
            name: name.to_owned(),
            reason,
        };
        Ok((name, compile(name, pattern).map_err(error)?))
    });
    patterns.collect()
}

/// An entry with a pattern for each key.
fn named_patterns(
    model: &Value,
    name: &'static str,
) -> Result<BTreeMap<String, Pattern>, LoadError> {
    let patterns = filled_object(model, name)?.iter().map(|(key, pcre2)| {
        let pcre2 = pcre2.as_str().ok_or_else(|| wrong_form(name))?;
        Ok((key.clone(), Pattern::new(name, key, pcre2)?))
    });
    patterns.collect()
}

/// Every name must be known, because nothing would use another one.
fn sample_types(model: &Value) -> Result<BTreeMap<String, Pattern>, LoadError> {
    let list = "format_types_regex_list";
    let types = named_patterns(model, list)?;
    let is_known = |name: &str| PATTERNS.iter().any(|kind| kind.name() == name);
    if let Some(name) = types.keys().find(|name| !is_known(name)) {
        return Err(LoadError::Pattern {
            list: list.to_owned(),
            index: 0,
            name: name.clone(),
            reason: "the type is not known".to_owned(),
        });
    }
    Ok(types)
}

fn attack_types(model: &Value) -> Result<BTreeMap<String, Vec<String>>, LoadError> {
    let name = "attack_types_map";
    let types = filled_object(model, name)?.iter().map(|(pattern, types)| {
        let types = owned(types).ok_or_else(|| wrong_form(name))?;
        Ok((pattern.clone(), types))
    });
    types.collect()
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::Read;
    use std::path::Path;
    use std::sync::LazyLock;

    use flate2::read::GzDecoder;

    use super::*;

    static SIGNATURES: LazyLock<Signatures> = LazyLock::new(|| {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/waap.data.gz");
        let mut text = String::new();
        let file = File::open(path).unwrap();
        GzDecoder::new(file).read_to_string(&mut text).unwrap();
        let model = serde_json::from_str(&text).unwrap();
        Signatures::from_json(&model).unwrap()
    });

    fn request_patterns() -> impl Iterator<Item = &'static Compiled> {
        let lists = &SIGNATURES.lists;
        let lists = [&lists.specific, &lists.words, &lists.pattern];
        lists.into_iter().flatten()
    }

    fn response_patterns() -> impl Iterator<Item = &'static Compiled> {
        let lists = &SIGNATURES.lists;
        [&lists.response_words, &lists.response_pattern]
            .into_iter()
            .flatten()
    }

    fn word(name: &str) -> &'static Word {
        let words = &SIGNATURES.words.words;
        words.iter().find(|word| word.name == name).unwrap()
    }

    #[test]
    fn the_model_has_1576_request_and_364_response_patterns() {
        assert_eq!(request_patterns().count(), 1576);
        assert_eq!(response_patterns().count(), 364);
        let singles = &SIGNATURES.singles;
        assert_eq!(singles.headers.len(), 34);
        assert_eq!(singles.strict_headers.len(), 3);
        for name in singles.strict_headers.keys() {
            assert!(singles.headers.contains_key(*name), "{name}");
        }
        assert_eq!(singles.sample_types.len(), 11);
        assert_eq!(singles.attack_types.len(), 1516);
        let types = &singles.attack_types["code_execution_fast_reg_0"];
        assert_eq!(types, &["Remote Code Execution"]);
    }

    #[test]
    fn request_patterns_have_412_literals() {
        let literal = |pattern: &&Compiled| matches!(pattern.search, Search::Literal(_));
        assert_eq!(request_patterns().filter(literal).count(), 412);
        assert_eq!(response_patterns().filter(literal).count(), 0);
    }

    #[test]
    fn a_literal_is_its_word_without_suffix() {
        let word = word("/backup_napost");
        let [id] = word.patterns[..] else {
            panic!("{word:?}");
        };
        let mut patterns = request_patterns();
        let pattern = patterns.find(|pattern| pattern.id == id).unwrap();
        assert_eq!(pattern.name, "vuln_os_dirs_4");
        assert!(matches!(&pattern.search, Search::Literal(text) if text == b"/backup"));
    }

    #[test]
    fn a_pattern_keeps_its_place() {
        let words = &SIGNATURES.lists.words;
        for pattern in &words[56..=60] {
            assert_eq!(pattern.name, "xss_html_special");
        }
        let id = PatternId {
            list: List::Words,
            index: 1003,
        };
        assert_eq!(words[1003].id, id);
        assert!(matches!(words[1003].search, Search::Named(_)));
    }

    #[test]
    fn every_request_pattern_has_one_word() {
        let words = SIGNATURES.words.words.iter();
        let mut ids: Vec<_> = words.flat_map(|word| &word.patterns).copied().collect();
        ids.sort_unstable();
        let expected: Vec<_> = request_patterns().map(|pattern| pattern.id).collect();
        assert_eq!(ids, expected);
    }

    #[test]
    fn a_key_knows_its_forms() {
        let words = &SIGNATURES.words;
        assert_eq!(words.keys.len(), 1624);
        assert!(words.keys.iter().all(|key| !key.text.is_empty()));
        let name = |number: Option<usize>| number.map(|number| words.words[number].name.as_str());
        assert_eq!(name(words.empty), Some(""));
        let key = |text: &str| words.keys.iter().find(|key| key.text == text).unwrap();
        let backup = key("/backup");
        assert!(backup.literal);
        assert_eq!(name(backup.base), Some("/backup"));
        assert_eq!(name(backup.napost), Some("/backup_napost"));
        // Only the forms with a suffix make a key literal.
        let heading = key("<h4");
        assert!(!heading.literal);
        assert_eq!(name(heading.base), Some("<h4"));
        assert_eq!(name(heading.napost_napre), None);
    }

    #[test]
    fn a_word_knows_its_sets_and_groups() {
        let words = &SIGNATURES.words;
        let exclamation = word("!");
        let sets = exclamation.sets.iter();
        let sets: Vec<_> = sets.map(|set| words.words[*set].name.as_str()).collect();
        assert_eq!(sets, ["sql_compare", "sql_operators"]);
        let [group] = word("\n").groups[..] else {
            panic!("{:?}", word("\n"));
        };
        let group = &words.groups[group];
        assert_eq!(group.needed, 3);
        assert_eq!(words.words[group.word].name, "3_\r,\n,=");
    }

    #[test]
    fn a_single_pattern_is_a_regex() {
        let regex = single("a_name", r"^a.$").unwrap();
        assert!(regex.is_match(b"ab\n"));
        assert!(!regex.is_match(b"a\n"));
        let error = single("a_name", "(?=a)").unwrap_err();
        assert!(
            matches!(&error, LoadError::Pattern { list, name, .. }
                if list == "single" && name == "a_name"),
            "{error}"
        );
    }
}
