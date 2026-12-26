//! From the findings to the verdict.

use std::collections::BTreeSet;

use oas_decode::Location;

use crate::{Class, Finding, HistoryKey, Reputation, Standing, StateEvent, step};

/// Takes the place of the reputation in what is learned, if every score counts.
const ANY_SCORE_REPUTATION: f64 = 10.0;

/// What the verdict is about.
#[derive(Clone, Copy, Debug)]
pub struct Evidence<'a> {
    pub source: &'a [u8],
    pub user_agent: &'a [u8],
    /// From `normalise_uri`.
    pub uri: &'a [u8],
    pub best: Option<&'a Finding>,
    /// No limit was hit so far.
    pub complete: bool,
    /// The engine also reports findings with a score that is too low to matter.
    pub any_score: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    AfterHeaders,
    Final,
}

/// The least confidence that is enough to block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confidence {
    Critical,
    High,
    Medium,
}

/// What happens to a request that was not examined completely because of a limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WhenIncomplete {
    /// The verdict says that it is not complete.
    Report,
    /// It is also blocked, unless `Rules::prevent` is `None` or an exception accepts it.
    Block,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rules {
    pub enabled: bool,
    /// `None`: nothing is blocked because of its score.
    pub prevent: Option<Confidence>,
    pub log_all: bool,
    pub incomplete: WhenIncomplete,
}

/// Exceptions that match the whole request.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RequestExceptions {
    pub accept: bool,
    pub reject: bool,
    pub no_log: bool,
    pub ids: BTreeSet<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Threat {
    None,
    Info,
    Low,
    Medium,
    High,
}

/// What decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    Score,
    Incomplete,
    Rejected,
    Accepted,
    Off,
}

#[must_use]
#[derive(Clone, Debug, PartialEq)]
pub struct Verdict {
    pub block: bool,
    pub threat: Threat,
    pub cause: Cause,
    pub final_score: f64,
    pub standing: Standing,
    pub fp_factor: f64,
    pub mean: f64,
    pub variance: f64,
    /// Always set if `complete` is false, unless the protection is off.
    pub log: bool,
    pub force_log: bool,
    pub complete: bool,
}

/// What `commit` of `oas-learn` has to apply, in this order.
#[must_use]
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Effects {
    pub events: Vec<StateEvent>,
}

/// Judges without changing the state.
pub fn evaluate(
    state: &dyn Reputation,
    evidence: &Evidence<'_>,
    rules: &Rules,
    exceptions: &RequestExceptions,
    phase: Phase,
) -> (Verdict, Effects) {
    let mut verdict = Verdict {
        block: false,
        threat: Threat::None,
        cause: Cause::Off,
        final_score: 0.0,
        standing: Standing {
            relative: 0.0,
            absolute: 0.0,
        },
        fp_factor: 0.0,
        mean: 0.0,
        variance: 0.0,
        log: false,
        force_log: false,
        complete: evidence.complete,
    };
    let mut effects = Effects::default();
    if !rules.enabled {
        return (verdict, effects);
    }
    if exceptions.accept {
        verdict.cause = Cause::Accepted;
    } else {
        verdict.cause = Cause::Score;
        let class = score(state, evidence, &mut verdict, &mut effects);
        verdict.block = rules
            .prevent
            .is_some_and(|confidence| verdict.threat >= blocks_from(confidence));
        if verdict.block || phase == Phase::Final {
            let reputation = if evidence.any_score {
                ANY_SCORE_REPUTATION
            } else {
                verdict.standing.relative
            };
            effects
                .events
                .push(learn_score(evidence.best, class, reputation));
        }
        // After the events: the limit itself teaches nothing.
        let blocks_incomplete =
            rules.prevent.is_some() && rules.incomplete == WhenIncomplete::Block;
        if !verdict.block && !verdict.complete && blocks_incomplete {
            verdict.block = true;
            verdict.cause = Cause::Incomplete;
        }
    }
    if exceptions.reject {
        verdict.block = true;
        verdict.cause = Cause::Rejected;
        verdict.threat = verdict.threat.max(Threat::Info);
    }
    let has_matched = exceptions.accept || exceptions.reject || !exceptions.ids.is_empty();
    verdict.force_log = has_matched && !exceptions.no_log;
    verdict.log = rules.log_all || verdict.threat > Threat::Info || !verdict.complete;
    (verdict, effects)
}

/// Sets the threat and the numbers.
fn score(
    state: &dyn Reputation,
    evidence: &Evidence<'_>,
    verdict: &mut Verdict,
    effects: &mut Effects,
) -> Class {
    let (source, user_agent) = (evidence.source, evidence.user_agent);
    let best = evidence.best.filter(|best| !best.score.keywords.is_empty());
    if let Some(best) = best {
        let (of_uri, of_name) = state.fp_scores(evidence.uri, &best.name);
        verdict.fp_factor = fp_factor(of_uri, of_name);
    }
    let event = client_event(evidence, best, verdict.fp_factor);
    let mut view = state.view(source, user_agent);
    verdict.standing = step(&mut view, &event);
    verdict.mean = view.mean;
    verdict.variance = view.variance;
    effects.events.push(event);

    let Some(best) = best else {
        return Class::Unknown;
    };
    let relative = verdict.standing.relative;
    let name = &best.name;
    let class = if relative < 1.5 && !state.seen(&HistoryKey::UriParam(evidence.uri, name)) {
        Class::TruePositive
    } else if relative > 5.0 && !state.seen(&HistoryKey::Client(source, user_agent)) {
        Class::FalsePositive
    } else {
        Class::Unknown
    };
    let keywords = &best.score.keywords;
    effects.events.push(StateEvent::Classified {
        class,
        uri: evidence.uri.to_vec(),
        name: name.clone(),
        source: source.to_vec(),
        user_agent: user_agent.to_vec(),
        count: class != Class::Unknown && !(keywords.len() > 3 && has_probing(keywords)),
    });
    let score = best.score.score * (10.0 - relative * 0.8) / 10.0 * verdict.fp_factor / 10.0;
    verdict.final_score = (score * 2.0).min(10.0);
    verdict.threat = threat(verdict.final_score);
    class
}

/// What the request says about its client.
fn client_event(evidence: &Evidence<'_>, best: Option<&Finding>, fp_factor: f64) -> StateEvent {
    let source = evidence.source.to_vec();
    let user_agent = evidence.user_agent.to_vec();
    match best {
        None if evidence.complete => StateEvent::Clean { source, user_agent },
        Some(best) if best.score.keywords.len() > 2 || !has_probing(&best.score.keywords) => {
            let strength = best.score.score * fp_factor / 10.0;
            let is_direct = matches!(
                best.location,
                Location::Url | Location::UrlParam | Location::Body
            );
            StateEvent::Attack {
                source,
                user_agent,
                strength,
                punish: strength > 1.0 && is_direct,
            }
        }
        // What a limit left out could have been an attack.
        _ => StateEvent::Observed { source, user_agent },
    }
}

fn has_probing(keywords: &[Vec<u8>]) -> bool {
    keywords.iter().any(|keyword| keyword == b"probing")
}

/// It is small if the URI and the name were often reported without an attack.
fn fp_factor(of_uri: f64, of_name: f64) -> f64 {
    let part = |score: f64| ((score * 2.0).trunc() / 3.0).trunc() + 3.3;
    part(of_name) * part(of_uri) / 10.0
}

fn threat(final_score: f64) -> Threat {
    match final_score {
        0.0 => Threat::None,
        score if score < 1.0 => Threat::Info,
        score if score < 3.0 => Threat::Low,
        score if score < 6.0 => Threat::Medium,
        _ => Threat::High,
    }
}

fn blocks_from(confidence: Confidence) -> Threat {
    match confidence {
        Confidence::Critical => Threat::High,
        Confidence::High => Threat::Medium,
        Confidence::Medium => Threat::Low,
    }
}

fn learn_score(best: Option<&Finding>, class: Class, reputation: f64) -> StateEvent {
    StateEvent::LearnScore {
        class,
        headers_pool: best.is_some_and(|best| best.location == Location::Header),
        keywords: best.map_or_else(Vec::new, |best| best.score.keywords.clone()),
        pairs: best.map_or_else(Vec::new, |best| best.score.pairs.clone()),
        html: best.is_some_and(|best| is_html(&best.text)),
        reputation,
    }
}

fn is_html(text: &[u8]) -> bool {
    const TAGS: [&[u8]; 8] = [b"html", b"p", b"div", b"img", b"ul", b"li", b"body", b"a"];
    let (mut opened, mut closed) = (0_usize, 0_usize);
    // The first part is the text before the first `<`.
    for part in text.split(|byte| *byte == b'<').skip(1) {
        if part.starts_with(b"/") {
            closed = closed.saturating_add(1);
        } else if TAGS.iter().any(|tag| part.starts_with(tag)) {
            opened = opened.saturating_add(1);
        }
    }
    closed > 3 || (text.len() > 30 && opened > 5)
}
