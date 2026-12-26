//! Reads the environment and checks it before the start.
//!
//! Only the variables of the roles that are on are read, besides those of all services. An empty
//! variable counts as not set. No type here has `Debug`, because of the password, and an error never
//! has the value of a variable.

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use oas_learn_core::{Limits, Switches};

use crate::http::HttpLimits;
use crate::log::Level;
use crate::storage::routes::StorageSettings;
use crate::sync::SyncSettings;
use crate::tuning::{Criteria, DatabaseSettings, TuningSettings};

const PUT_BYTES: u64 = 64 << 20;
const EVENTS_BYTES: u64 = 16 << 20;
const JOB_TIME: Duration = Duration::from_secs(120);
const QUERY_TIME: Duration = Duration::from_secs(5 * 60);

const NOT_TEXT: &str = "a text in UTF-8 is expected";
const NOT_DURATION: &str = "a duration above 0 is expected, such as 90s or 1h30m";
const NOT_PORT: &str = "a whole number up to 65535 is expected";
const NOT_LIMIT: &str = "a whole number above 0 is expected that is not too large for this limit";

const NO_TRACING: &str = "TRACER_ENABLED is not used, there is no tracing";
const OWN_STORAGE: &str =
    "SHARED_STORAGE_HOST and RP_BASEURL are not used, because the role storage is in this process";

/// The most that can be set. Both are far above what a process needs.
const MOST_CONNECTIONS: usize = 65_536;
const MOST_HEADERS: usize = 1024;

/// All settings of the process.
pub struct Config {
    pub level: Level,
    pub ports: Vec<u16>,
    /// Whether the routes exist that no program of ours uses.
    pub legacy: bool,
    pub http: HttpLimits,
    pub storage: Option<StorageConfig>,
    pub sync: Option<SyncConfig>,
    pub tuning: Option<TuningConfig>,
    /// Lines for the log.
    pub notes: Vec<&'static str>,
}

pub struct StorageConfig {
    pub root: PathBuf,
    /// How long a temporary file is kept.
    pub life: Duration,
    pub settings: StorageSettings,
}

pub struct SyncConfig {
    /// The address of the storage, if the role `storage` is not in this process.
    pub remote: Option<String>,
    pub settings: SyncSettings,
    /// `SERVER_TIMEOUT`
    pub time: Duration,
}

pub struct TuningConfig {
    /// The address of the storage, if the role `storage` is not in this process.
    pub remote: Option<String>,
    pub settings: TuningSettings,
}

/// A variable that ends the start, and what is expected of it.
pub struct ConfigError {
    pub variable: &'static str,
    pub problem: &'static str,
}

impl Config {
    /// Reads all settings. `variable` gives the value of a variable of the environment.
    ///
    /// # Errors
    ///
    /// The first variable that cannot be read, is out of its range or is missing.
    pub fn read(variable: &dyn Fn(&str) -> Option<OsString>) -> Result<Self, ConfigError> {
        let from = Reader(variable);
        let level = from.level()?;
        let roles = from.roles()?;
        let legacy = match from.text("OAS_LEARND_LEGACY_ROUTES")?.as_deref() {
            None | Some("on") => true,
            Some("off") => false,
            Some(_) => return Err(error("OAS_LEARND_LEGACY_ROUTES", "on or off is expected")),
        };
        let mut notes = Vec::new();
        if from.is_true("TRACER_ENABLED") {
            notes.push(NO_TRACING);
        }
        let host = from.remote_host(&roles)?;
        if roles.storage
            && (roles.sync || roles.tuning)
            && (from.get("SHARED_STORAGE_HOST").is_some() || from.get("RP_BASEURL").is_some())
        {
            notes.push(OWN_STORAGE);
        }
        Ok(Self {
            level,
            ports: from.ports(&roles)?,
            legacy,
            http: from.http()?,
            storage: roles.storage.then(|| from.storage()).transpose()?,
            sync: roles.sync.then(|| from.sync(&roles, &host)).transpose()?,
            tuning: roles
                .tuning
                .then(|| from.tuning(&roles, host))
                .transpose()?,
            notes,
        })
    }
}

/// `SERVER_PORT`, which is all that the command `health` needs.
///
/// # Errors
///
/// If it is no port.
pub fn port(variable: &dyn Fn(&str) -> Option<OsString>) -> Result<u16, ConfigError> {
    Ok(Reader(variable).port("SERVER_PORT")?.unwrap_or(80))
}

fn error(variable: &'static str, problem: &'static str) -> ConfigError {
    ConfigError { variable, problem }
}

#[derive(Default)]
struct Roles {
    storage: bool,
    sync: bool,
    tuning: bool,
}

struct Reader<'a>(&'a dyn Fn(&str) -> Option<OsString>);

impl Reader<'_> {
    fn get(&self, name: &str) -> Option<OsString> {
        (self.0)(name).filter(|value| !value.is_empty())
    }

    fn text(&self, name: &'static str) -> Result<Option<String>, ConfigError> {
        self.get(name)
            .map(|value| value.into_string().map_err(|_| error(name, NOT_TEXT)))
            .transpose()
    }

    fn text_or(&self, name: &'static str, default: &str) -> Result<String, ConfigError> {
        Ok(self.text(name)?.unwrap_or_else(|| default.to_owned()))
    }

    fn path_or(&self, name: &str, default: &str) -> PathBuf {
        self.get(name)
            .map_or_else(|| PathBuf::from(default), PathBuf::from)
    }

    fn is_true(&self, name: &str) -> bool {
        self.get(name)
            .is_some_and(|value| value.eq_ignore_ascii_case("true"))
    }

    fn duration_or(&self, name: &'static str, default: Duration) -> Result<Duration, ConfigError> {
        let Some(value) = self.get(name) else {
            return Ok(default);
        };
        value
            .to_str()
            .and_then(parse_duration)
            .filter(|time| !time.is_zero())
            .ok_or_else(|| error(name, NOT_DURATION))
    }

    /// A whole number as in Go source. `problem` says what is expected.
    fn whole(&self, name: &'static str, problem: &'static str) -> Result<Option<i64>, ConfigError> {
        self.get(name)
            .map(|value| {
                value
                    .to_str()
                    .and_then(parse_whole)
                    .ok_or_else(|| error(name, problem))
            })
            .transpose()
    }

    fn limit_or<T: TryFrom<i64>>(&self, name: &'static str, default: T) -> Result<T, ConfigError> {
        match self.whole(name, NOT_LIMIT)? {
            None => Ok(default),
            Some(value) if value > 0 => T::try_from(value).map_err(|_| error(name, NOT_LIMIT)),
            Some(_) => Err(error(name, NOT_LIMIT)),
        }
    }

    fn limit_up_to(
        &self,
        most: usize,
        name: &'static str,
        default: usize,
    ) -> Result<usize, ConfigError> {
        let value = self.limit_or(name, default)?;
        if value > most {
            return Err(error(name, NOT_LIMIT));
        }
        Ok(value)
    }

    /// Go takes 80 for 0 and negative numbers.
    fn port(&self, name: &'static str) -> Result<Option<u16>, ConfigError> {
        match self.whole(name, NOT_PORT)? {
            None => Ok(None),
            Some(value) if value <= 0 => Ok(Some(80)),
            Some(value) => u16::try_from(value)
                .map(Some)
                .map_err(|_| error(name, NOT_PORT)),
        }
    }

    fn ports(&self, roles: &Roles) -> Result<Vec<u16>, ConfigError> {
        let first = self.port("SERVER_PORT")?.unwrap_or(80);
        let second = self.port("SERVER_ALTERNATIVE_PORT")?;
        let second = second.or((roles.storage || roles.sync).then_some(8080));
        let mut ports = vec![first];
        ports.extend(second.filter(|port| *port != first));
        Ok(ports)
    }

    fn level(&self) -> Result<Level, ConfigError> {
        let text = self.text("LOG_LEVEL")?.map(|text| text.to_lowercase());
        match text.as_deref() {
            None | Some("info") => Ok(Level::Info),
            Some("debug" | "trace") => Ok(Level::Debug),
            Some("warn" | "warning") => Ok(Level::Warning),
            Some("error" | "fatal" | "panic") => Ok(Level::Error),
            Some(_) => Err(error(
                "LOG_LEVEL",
                "debug, info, warn, warning or error is expected",
            )),
        }
    }

    fn roles(&self) -> Result<Roles, ConfigError> {
        let mut roles = Roles::default();
        let Some(names) = self.text("OAS_LEARND_ROLES")? else {
            return Ok(Roles {
                storage: true,
                sync: true,
                tuning: true,
            });
        };
        for name in names.split(',') {
            match name.trim_matches(' ') {
                "storage" => roles.storage = true,
                "sync" => roles.sync = true,
                "tuning" => roles.tuning = true,
                _ => {
                    return Err(error(
                        "OAS_LEARND_ROLES",
                        "names of storage, sync and tuning are expected, separated by commas",
                    ));
                }
            }
        }
        Ok(roles)
    }

    fn http(&self) -> Result<HttpLimits, ConfigError> {
        let default = HttpLimits::DEFAULT;
        Ok(HttpLimits {
            head_bytes: self.limit_or("OAS_LEARND_LIMIT_HEAD_BYTES", default.head_bytes)?,
            headers: self.limit_up_to(MOST_HEADERS, "OAS_LEARND_LIMIT_HEADERS", default.headers)?,
            connections: self.limit_up_to(
                MOST_CONNECTIONS,
                "OAS_LEARND_LIMIT_CONNECTIONS",
                default.connections,
            )?,
            head_time: self.duration_or("OAS_LEARND_LIMIT_HEAD_TIME", default.head_time)?,
            idle_time: self.duration_or("OAS_LEARND_LIMIT_IDLE_TIME", default.idle_time)?,
        })
    }

    /// The address from `SHARED_STORAGE_HOST`, if the storage is not in this process.
    fn remote_host(&self, roles: &Roles) -> Result<Option<String>, ConfigError> {
        if roles.storage {
            return Ok(None);
        }
        let host = self.text("SHARED_STORAGE_HOST")?;
        Ok(host.map(|host| format!("http://{host}/api")))
    }

    /// `SERVER_TIMEOUT`, for `storage` and `sync`.
    fn time(&self) -> Result<Duration, ConfigError> {
        self.duration_or("SERVER_TIMEOUT", Duration::from_secs(15))
    }

    /// For the files that `sync` and `tuning` read.
    fn limits(&self) -> Result<Limits, ConfigError> {
        let default = Limits::DEFAULT;
        Ok(Limits {
            text_bytes: self.limit_or("OAS_LEARND_LIMIT_TEXT_BYTES", default.text_bytes)?,
            unpacked_bytes: self
                .limit_or("OAS_LEARND_LIMIT_FILE_UNPACKED", default.unpacked_bytes)?,
            memory_bytes: self.limit_or("OAS_LEARND_LIMIT_JOB_MEMORY", default.memory_bytes)?,
            files: self.limit_or("OAS_LEARND_LIMIT_JOB_FILES", default.files)?,
        })
    }

    fn storage(&self) -> Result<StorageConfig, ConfigError> {
        Ok(StorageConfig {
            root: self.path_or("FILESYSTEM_DB_ROOT", "/db/"),
            life: self.duration_or("FILESYSTEM_DB_TTL", Duration::from_secs(4 * 60 * 60))?,
            settings: StorageSettings {
                time: self.time()?,
                errors_code: self.text_or("ERRORS_CODE", "1111")?,
                put_bytes: self.limit_or("OAS_LEARND_LIMIT_PUT_BYTES", PUT_BYTES)?,
            },
        })
    }

    fn sync(&self, roles: &Roles, host: &Option<String>) -> Result<SyncConfig, ConfigError> {
        if let Some(mode) = self.get("APPSEC_MODE")
            && mode != "standalone"
            && mode != "stand-alone"
        {
            return Err(error(
                "APPSEC_MODE",
                "standalone or stand-alone is expected",
            ));
        }
        let remote = match host {
            Some(host) => Some(host.clone()),
            None if roles.storage => None,
            None => Some(self.text("RP_BASEURL")?.ok_or_else(|| {
                error(
                    "SHARED_STORAGE_HOST",
                    "this or RP_BASEURL is needed for the role sync without the role storage",
                )
            })?),
        };
        Ok(SyncConfig {
            remote,
            settings: SyncSettings {
                switches: Switches::GO,
                limits: self.limits()?,
                learn_all_paths: self.is_true("LEARN_ALL_PATHS"),
                lock: self.duration_or("FLOCK_TTL", Duration::from_secs(5 * 60))?,
                job_time: self.duration_or("OAS_LEARND_LIMIT_JOB_TIME", JOB_TIME)?,
            },
            time: self.time()?,
        })
    }

    fn tuning(&self, roles: &Roles, host: Option<String>) -> Result<TuningConfig, ConfigError> {
        if host.is_none() && !roles.storage {
            return Err(error(
                "SHARED_STORAGE_HOST",
                "it is needed for the role tuning without the role storage",
            ));
        }
        if self.get("K8S_NAMESPACE").is_some() {
            return Err(error(
                "K8S_NAMESPACE",
                "it cannot be set, as the role tuning does not run in Kubernetes",
            ));
        }
        if self
            .get("QUERY_DB_SSLMODE")
            .is_some_and(|mode| mode != "disable")
        {
            return Err(error("QUERY_DB_SSLMODE", "disable is expected"));
        }
        Ok(TuningConfig {
            remote: host,
            settings: TuningSettings {
                database: DatabaseSettings {
                    host: self.text_or("QUERY_DB_HOST", "db")?,
                    port: self.database_port()?,
                    user: self.text_or("QUERY_DB_USER", "postgres")?,
                    password: self.text_or("QUERY_DB_PASSWORD", "pass")?,
                    warning_time: self
                        .duration_or("QUERY_WARNINGTHRESHOLD", Duration::from_secs(5 * 60))?,
                    query_time: self.duration_or("OAS_LEARND_LIMIT_QUERY_TIME", QUERY_TIME)?,
                },
                tenant: self.text_or("QUERY_TENANT", "d62213d2-7dda-4b14-9003-b0a407809f91")?,
                criteria: self.criteria()?,
                interval: self.duration_or(
                    "SCHEDULER_TUNINGINTERVAL",
                    Duration::from_secs(24 * 60 * 60),
                )?,
                time: self.duration_or("OAS_LEARND_TUNING_TIMEOUT", Duration::from_secs(60))?,
                events_bytes: self.limit_or("OAS_LEARND_LIMIT_EVENTS_BYTES", EVENTS_BYTES)?,
                limits: self.limits()?,
                policy: self.path_or("POLICY_PATH", "/etc/cp/conf/local_policy.yaml"),
            },
        })
    }

    /// Only decimal digits, unlike the other whole numbers.
    fn database_port(&self) -> Result<u16, ConfigError> {
        let Some(value) = self.get("QUERY_DB_PORT") else {
            return Ok(5432);
        };
        value
            .to_str()
            .filter(|text| text.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|text| text.parse().ok())
            .filter(|port| *port > 0)
            .ok_or_else(|| {
                error(
                    "QUERY_DB_PORT",
                    "a decimal number from 1 to 65535 is expected",
                )
            })
    }

    fn criteria(&self) -> Result<Criteria, ConfigError> {
        let count = "TUNING_THRESHOLD_MINEVENTSCOUNT";
        let problem = "a whole number from 0 is expected";
        let min_events = match self.whole(count, problem)? {
            None => Criteria::DEFAULT.min_events,
            Some(value) if value >= 0 => value,
            Some(_) => return Err(error(count, problem)),
        };
        let min_ratio = match self.get("TUNING_THRESHOLD_MINRATIO") {
            None => Criteria::DEFAULT.min_ratio,
            Some(value) => value
                .to_str()
                .and_then(|text| text.parse::<f64>().ok())
                .filter(|ratio| ratio.is_finite() && *ratio > 0.0)
                .ok_or_else(|| {
                    error(
                        "TUNING_THRESHOLD_MINRATIO",
                        "a finite number above 0 is expected",
                    )
                })?,
        };
        Ok(Criteria {
            min_events,
            min_ratio,
        })
    }
}

/// `strconv.ParseInt` with base 0: `0x`, `0o`, `0b` and `0` in front choose the base, and one `_` can
/// be between two digits.
fn parse_whole(text: &str) -> Option<i64> {
    let (negative, number) = match text.strip_prefix('-') {
        Some(number) => (true, number),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    if number.is_empty()
        || number.starts_with('_')
        || number.ends_with('_')
        || number.contains("__")
        || !number
            .bytes()
            .all(|byte| byte == b'_' || byte.is_ascii_alphanumeric())
    {
        return None;
    }
    let lower = number.to_ascii_lowercase();
    let (base, digits) = if let Some(digits) = lower.strip_prefix("0x") {
        (16, digits)
    } else if let Some(digits) = lower.strip_prefix("0o") {
        (8, digits)
    } else if let Some(digits) = lower.strip_prefix("0b") {
        (2, digits)
    } else if lower.starts_with('0') {
        (8, lower.as_str())
    } else {
        (10, lower.as_str())
    };
    let digits = digits.replace('_', "");
    let value = i128::from(u64::from_str_radix(&digits, base).ok()?);
    i64::try_from(if negative {
        value.saturating_neg()
    } else {
        value
    })
    .ok()
}

/// The largest number of nanoseconds that Go adds up, one more than a duration can have.
const MOST: u64 = 1 << 63;

/// A duration above or equal to 0 in the form of Go, `time.ParseDuration`.
#[must_use]
pub fn parse_duration(text: &str) -> Option<Duration> {
    let mut rest = text.strip_prefix('+').unwrap_or(text);
    if rest == "0" {
        return Some(Duration::ZERO);
    }
    if rest.is_empty() {
        return None;
    }
    let mut sum = 0_u64;
    while !rest.is_empty() {
        let (digits, after) = split_digits(rest);
        let mut whole = 0_u64;
        for digit in digits.bytes().map(|byte| u64::from(byte & 0xF)) {
            whole = whole.checked_mul(10)?.checked_add(digit)?;
            if whole > MOST {
                return None;
            }
        }
        let (fraction, after) = match after.strip_prefix('.') {
            Some(after) => split_digits(after),
            None => ("", after),
        };
        if digits.is_empty() && fraction.is_empty() {
            return None;
        }
        let end = after
            .find(|c: char| c == '.' || c.is_ascii_digit())
            .unwrap_or(after.len());
        let (name, after) = after.split_at_checked(end)?;
        let unit = match name {
            "ns" => 1,
            // The micro sign and the Greek letter.
            "us" | "\u{b5}s" | "\u{3bc}s" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60_000_000_000,
            "h" => 3_600_000_000_000,
            _ => return None,
        };
        sum = sum
            .checked_add(whole.checked_mul(unit)?)?
            .checked_add(fraction_of(fraction, unit))?;
        if sum > MOST {
            return None;
        }
        rest = after;
    }
    (sum < MOST).then(|| Duration::from_nanos(sum))
}

fn split_digits(text: &str) -> (&str, &str) {
    let end = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    text.split_at_checked(end).unwrap_or((text, ""))
}

/// Counts with floating point numbers as Go does, and passes over digits that are too many.
fn fraction_of(digits: &str, unit: u64) -> u64 {
    let mut value = 0_u64;
    let mut scale = 1.0_f64;
    for digit in digits.bytes().map(|byte| u64::from(byte & 0xF)) {
        let Some(next) = value
            .checked_mul(10)
            .and_then(|value| value.checked_add(digit))
            .filter(|next| *next <= MOST)
        else {
            break;
        };
        value = next;
        scale *= 10.0;
    }
    (value as f64 * (unit as f64 / scale)) as u64
}
