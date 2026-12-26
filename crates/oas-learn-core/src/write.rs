//! Writes the files in the form that the agents and SmartSync read.

use std::collections::BTreeMap;
use std::io::{self, BufWriter, Write};

use flate2::Compression;
use flate2::write::GzEncoder;

use crate::read::sealed::Sealed;
use crate::{
    CarryOn, Central, Decided, Decisions, Encoding, Groups, Log, Monitor, ScannerState, State,
    StateFile, TextId, Texts, Trust,
};

mod json;

use json::Writer;

/// The content of a file that can be written.
pub trait ToFile: Sealed {
    #[doc(hidden)]
    fn to_file(&self, to: &mut Writer<'_>) -> io::Result<()>;
}

/// Writes a file. Lists are sorted by the bytes of their texts, except in a [`StateFile`], which keeps
/// its order, and in lists whose order has a meaning.
///
/// # Errors
///
/// The error of `to`, and [`io::ErrorKind::InvalidInput`] if a number is not from the texts of `value`
/// or if a level is infinite or no number.
pub fn write<T: ToFile>(value: &T, encoding: Encoding, to: &mut dyn Write) -> io::Result<()> {
    match encoding {
        Encoding::Plain => {
            let mut out = BufWriter::new(&mut *to);
            value.to_file(&mut Writer::new(&mut out))?;
            out.flush()
        }
        Encoding::Gzip => {
            let encoder = GzEncoder::new(&mut *to, Compression::default());
            let mut out = BufWriter::new(encoder);
            value.to_file(&mut Writer::new(&mut out))?;
            let encoder = out.into_inner().map_err(|error| error.into_error())?;
            encoder.finish()?.flush()
        }
    }
}

fn text(texts: &Texts, id: TextId) -> io::Result<&str> {
    texts
        .get(id)
        .ok_or_else(|| io::ErrorKind::InvalidInput.into())
}

/// The entries of a map, sorted by the bytes of their texts.
fn sorted<'a, V>(
    texts: &'a Texts,
    entries: &'a BTreeMap<TextId, V>,
) -> io::Result<Vec<(&'a str, &'a V)>> {
    let entries = entries
        .iter()
        .map(|(id, value)| Ok((text(texts, *id)?, value)));
    let mut entries = entries.collect::<io::Result<Vec<_>>>()?;
    entries.sort_unstable_by_key(|(text, _)| *text);
    Ok(entries)
}

/// A list of texts, sorted by their bytes.
fn put_sorted(to: &mut Writer<'_>, texts: &Texts, ids: &[TextId]) -> io::Result<()> {
    let ids = ids.iter().map(|id| text(texts, *id));
    let mut ids = ids.collect::<io::Result<Vec<_>>>()?;
    ids.sort_unstable();
    to.list(ids, |to, text| to.text(text))
}

/// `{"key": ..., "value": ...}`
fn put_pair(
    to: &mut Writer<'_>,
    key: &str,
    value: impl FnOnce(&mut Writer<'_>) -> io::Result<()>,
) -> io::Result<()> {
    to.object(|to| {
        to.field("key", |to| to.text(key))?;
        to.field("value", value)
    })
}

fn put_groups(to: &mut Writer<'_>, groups: &Groups) -> io::Result<()> {
    let texts = &groups.texts;
    to.list(sorted(texts, &groups.entries)?, |to, (key, values)| {
        put_pair(to, key, |to| {
            to.list(sorted(texts, values)?, |to, (value, sources)| {
                put_pair(to, value, |to| put_sorted(to, texts, sources))
            })
        })
    })
}

/// A map, sorted by the bytes of its names.
fn put_map<V>(
    to: &mut Writer<'_>,
    texts: &Texts,
    entries: &BTreeMap<TextId, V>,
    mut value: impl FnMut(&mut Writer<'_>, &V) -> io::Result<()>,
) -> io::Result<()> {
    let entries = sorted(texts, entries)?;
    to.object(|to| {
        for (name, entry) in entries {
            to.field(name, |to| value(to, entry))?;
        }
        Ok(())
    })
}

impl ToFile for Log {
    fn to_file(&self, to: &mut Writer<'_>) -> io::Result<()> {
        to.object(|to| to.field("window_logger", |to| put_groups(to, &self.groups)))
    }
}

impl ToFile for CarryOn {
    fn to_file(&self, to: &mut Writer<'_>) -> io::Result<()> {
        let texts = &self.log.groups.texts;
        to.object(|to| {
            to.field("window_logger", |to| put_groups(to, &self.log.groups))?;
            if self.older.is_empty() {
                return Ok(());
            }
            to.field("older", |to| {
                put_map(to, texts, &self.older, |to, values| {
                    put_map(to, texts, values, |to, sources| {
                        put_map(to, texts, sources, |to, number| to.whole(*number))
                    })
                })
            })
        })
    }
}

impl ToFile for Trust {
    fn to_file(&self, to: &mut Writer<'_>) -> io::Result<()> {
        to.object(|to| to.field("logger", |to| put_groups(to, &self.groups)))
    }
}

impl ToFile for Monitor {
    fn to_file(&self, to: &mut Writer<'_>) -> io::Result<()> {
        to.object(|to| to.field("Monitor", |to| put_groups(to, &self.groups)))
    }
}

impl ToFile for ScannerState {
    fn to_file(&self, to: &mut Writer<'_>) -> io::Result<()> {
        let window = |to: &mut Writer<'_>, window: &Monitor| {
            let Groups { texts, entries } = &window.groups;
            put_map(to, texts, entries, |to, keys| {
                put_map(to, texts, keys, |to, indicators| {
                    let names = indicators.iter().map(|id| text(texts, *id));
                    let mut names = names.collect::<io::Result<Vec<_>>>()?;
                    names.sort_unstable();
                    to.object(|to| {
                        for name in names {
                            to.field(name, |to| to.word("true"))?;
                        }
                        Ok(())
                    })
                })
            })
        };
        to.object(|to| {
            to.field("LastMonitors", |to| {
                to.list(&self.windows, |to, one| {
                    to.object(|to| to.field("Monitor", |to| window(to, one)))
                })
            })
        })
    }
}

impl ToFile for Central {
    fn to_file(&self, to: &mut Writer<'_>) -> io::Result<()> {
        let texts = &self.texts;
        let sources = |to: &mut Writer<'_>, ids: &Vec<TextId>| put_sorted(to, texts, ids);
        to.object(|to| {
            to.field("unifiedIndicators", |to| {
                to.object(|to| {
                    to.field("trustedSources", |to| sources(to, &self.trusted))?;
                    to.field("logger", |to| {
                        put_map(to, texts, &self.entries, |to, entry| {
                            to.object(|to| {
                                to.field("totalSources", |to| sources(to, &entry.total))?;
                                to.field("indicators", |to| {
                                    put_map(to, texts, &entry.indicators, sources)
                                })?;
                                to.field("types", |to| put_map(to, texts, &entry.types, sources))
                            })
                        })
                    })
                })
            })
        })
    }
}

impl ToFile for Decisions {
    /// Of a decision that is not `benign` only that is known, so its text is empty.
    fn to_file(&self, to: &mut Writer<'_>) -> io::Result<()> {
        to.object(|to| {
            to.field("decisions", |to| {
                to.list(&self.0, |to, decision| {
                    let decided = match decision.decided {
                        Decided::Benign => "benign",
                        Decided::Other => "",
                    };
                    to.object(|to| {
                        to.field("decision", |to| to.text(decided))?;
                        to.field("eventType", |to| to.text(&decision.event_type))?;
                        to.field("eventTitle", |to| to.text(&decision.title))
                    })
                })
            })
        })
    }
}

/// `{"first": ..., "second": ...}`
fn put_learned(
    to: &mut Writer<'_>,
    second: i64,
    first: impl FnOnce(&mut Writer<'_>) -> io::Result<()>,
) -> io::Result<()> {
    to.object(|to| {
        to.field("first", first)?;
        to.field("second", |to| to.whole(second))
    })
}

impl ToFile for StateFile {
    fn to_file(&self, to: &mut Writer<'_>) -> io::Result<()> {
        let texts = &self.texts;
        to.object(|to| {
            if self.version != 0 {
                to.field("version", |to| to.whole(self.version))?;
            }
            to.field("confidence_set", |to| {
                to.list_or_null(self.set.as_deref(), |to, entry| {
                    put_pair(to, text(texts, entry.key)?, |to| {
                        put_learned(to, entry.second, |to| {
                            to.list_or_null(entry.values.as_deref(), |to, id| {
                                to.text(text(texts, *id)?)
                            })
                        })
                    })
                })
            })?;
            to.field("confidence_levels", |to| {
                to.list_or_null(self.levels.as_deref(), |to, entry| {
                    put_pair(to, text(texts, entry.key)?, |to| {
                        to.list_or_null(entry.values.as_deref(), |to, (id, level)| {
                            put_pair(to, text(texts, *id)?, |to| to.float(*level))
                        })
                    })
                })
            })?;
            if self.last_window != 0 {
                to.field("last_window", |to| to.whole(self.last_window))?;
            }
            Ok(())
        })
    }
}

impl Sealed for State {}
impl ToFile for State {
    fn to_file(&self, to: &mut Writer<'_>) -> io::Result<()> {
        let texts = &self.texts;
        to.object(|to| {
            to.field("version", |to| to.whole(1))?;
            to.field("confidence_set", |to| {
                to.list(sorted(texts, &self.set)?, |to, (key, values)| {
                    put_pair(to, key, |to| {
                        put_learned(to, 0, |to| put_sorted(to, texts, values))
                    })
                })
            })?;
            to.field("confidence_levels", |to| {
                to.list(sorted(texts, &self.levels)?, |to, (key, levels)| {
                    put_pair(to, key, |to| {
                        to.list(sorted(texts, levels)?, |to, (value, level)| {
                            put_pair(to, value, |to| to.float(*level))
                        })
                    })
                })
            })?;
            match self.last_window.map(|window| window.number()) {
                None | Some(0) => Ok(()),
                Some(number) => to.field("last_window", |to| to.whole(number)),
            }
        })
    }
}
