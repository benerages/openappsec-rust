//! Stores events and asks for suggestions.
//!
//! All values are parameters. The only SQL that is put together at run time is the `INSERT`, from the names
//! of the columns, and the logs of a suggestion, from the name of one of four columns.
//!
//! The rows of a query are read in parts, so that a limit holds before all of them are in memory.

use std::borrow::Cow;
use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use tokio_postgres::Row as Found;
use tokio_postgres::types::{FromSql, ToSql, Type};

use super::collapse::{Finding, FindingKind, SeverityCounts, attack_types};
use super::db::{Call, Connection, Database, DbError, Failure, all};
use super::event::{Column, ColumnType, Conversion, Row, Value, columns};
use super::schema;
use super::texts::{LOG_COLUMNS, capital, log_column};
use crate::log::{self, Level};

/// How often something can be created for one event: the database, the table and the partition, and once
/// more if something else gets in between.
const REPAIRS: u32 = 4;

/// The rows of the first part of a result, and the most of any part. A whole part is in memory, and its rows
/// can be much larger than those before.
const FIRST_ROWS: usize = 16;
const PART_ROWS: usize = 64;

/// A part with more bytes than this makes the next one smaller.
const PART_BYTES: usize = 1 << 20;

/// What an `asset_id` or a name is if it is `NULL`.
const NIL: &str = "<nil>";

/// The numbers of an asset for its statistics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct General {
    /// The begin of the telemetry, or of the web requests, in seconds since 1970.
    pub begin: i64,
    /// All requests since the begin of the telemetry. Without telemetry they are the web requests.
    pub requests: i64,
    /// The web requests of the last 7 days, and what is in them.
    pub web_requests: i64,
    pub urls: i64,
    pub sources: i64,
    pub elapsed_hours: i64,
}

/// The hits of an exception for an asset.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Exception {
    pub id: String,
    pub asset: String,
    /// The time as in the event, or `<nil>`.
    pub last_hit: String,
    pub hits: i64,
    /// The hits for all assets.
    pub shared_hits: i64,
}

/// Takes the values of a row of [`Database::logs`]. `None` is `NULL`.
pub type EachLog<'a> = dyn FnMut(&[Option<String>]) -> Result<(), DbError> + Send + 'a;

/// Q1: findings for a field.
#[must_use]
pub fn q1(kind: FindingKind) -> String {
    let (name, having) = match kind {
        FindingKind::Url => ("url", "count(distinct matchedparameter)>=3"),
        FindingKind::Source => ("source", "count(distinct httpuripath)>=3"),
        FindingKind::ParameterName => ("parameterName", "count(distinct httpsourceid)>=3"),
        FindingKind::ParameterValue => (
            "parameterValue",
            "(count(distinct httpuripath)>=3 or count(distinct matchedparameter)>=3) \
             and count(distinct httpsourceid)>=3",
        ),
    };
    let field = log_column(kind);
    format!(
        "SELECT '' as tenant_id, A.assetid, max(assetname) as asset_name, {field} as {name}, \
           count(distinct httpsourceid) as number_of_sources, \
           eventseverity as severity, \
           ARRAY_AGG(distinct COALESCE(waapincidenttype, 'General')) as attack_types, \
           count(distinct httpuripath) as number_of_urls, \
           count(distinct matchedparameter) as number_of_parameters, \
           count(*) as number_of_requests, \
           ARRAY_AGG(distinct logindex) as log_ids \
         FROM appsec AS A \
         INNER JOIN ( \
           SELECT assetid, MAX(eventtime::timestamp) AS t \
           FROM appsec \
           WHERE eventtime::timestamp > CURRENT_TIMESTAMP - INTERVAL '120 days' \
             AND eventname='Web Request' \
             AND (practicesubtype='Web Application' or practicesubtype='Web API') \
           GROUP BY assetid \
         ) AS B ON A.assetid = B.assetid \
         WHERE eventtime::timestamp > CURRENT_TIMESTAMP - INTERVAL '120 days' \
           and eventtime::timestamp > t - INTERVAL '7 days' \
           and logindex IS NOT NULL \
           and eventname='Web Request' \
           and (practicesubtype='Web Application' or practicesubtype='Web API') \
           and (eventseverity='Critical' or eventseverity='High') \
           and {field}!='' \
         GROUP BY A.assetid, eventseverity, {field} \
         HAVING {having}"
    )
}

/// Q2: findings for URLs without parameter.
pub const Q2: &str = "\
SELECT '' as tenant_id, A.assetid, max(assetname) as asset_name, httpuripath as url,
  count(distinct httpsourceid) as number_of_sources,
  eventseverity as severity,
  ARRAY_AGG(distinct COALESCE(waapincidenttype, 'General')) as attack_types,
  count(distinct httpuripath) as number_of_urls,
  count(distinct matchedparameter) as number_of_parameters,
  count(*) as number_of_requests,
  ARRAY_AGG(distinct logindex) as log_ids
FROM appsec AS A
INNER JOIN (
  SELECT assetid, MAX(eventtime::timestamp) AS t
  FROM appsec
  WHERE eventtime::timestamp > '2017-1-1'
    AND eventname='Web Request'
    AND (practicesubtype='Web Application' or practicesubtype='Web API')
  GROUP BY assetid
) AS B ON A.assetid = B.assetid
WHERE eventtime::timestamp > CURRENT_TIMESTAMP - INTERVAL '7 days'
  and eventname='Web Request'
  and (practicesubtype='Web Application' or practicesubtype='Web API')
  and (eventseverity='Critical' or eventseverity='High')
  and matchedlocation='body'
  and httpuripath!=''
GROUP BY A.assetid, eventseverity, httpuripath
HAVING count(distinct httpsourceid)>=3 and count(distinct matchedparameter)=0";

/// Q3: web requests of the last 7 days.
pub const Q3: &str = "\
SELECT '' as tenant_id, assetid,
  count(distinct httpsourceid) as number_of_sources,
  count(distinct httpuripath) as number_of_urls,
  count(*) as number_of_requests,
  (EXTRACT(epoch from (max(CURRENT_TIMESTAMP - eventtime::timestamp)))/3600)::bigint as elapsed_hours
FROM appsec
WHERE eventtime::timestamp > CURRENT_TIMESTAMP - interval '7 days'
  and eventname='Web Request'
  and (practicesubtype='Web Application' or practicesubtype='Web API')
GROUP BY assetid";

/// Q4: begin of the telemetry.
pub const Q4: &str = "\
select '' as tenant_id, assetid, extract(epoch from min(eventtime::timestamp))::INTEGER as start_time
FROM appsec
WHERE LOWER(eventname)='waap telemetry' and eventtime::timestamp <= CURRENT_TIMESTAMP and reservedngena>0
GROUP BY assetid";

/// Q5: all requests since then.
pub const Q5: &str = "\
select '' as tenant_id, assetid, sum(reservedngena) as number_of_requests
FROM (
  SELECT eventtime, assetid, agentid, logindex, max(reservedngena) as reservedngena
  FROM appsec
  WHERE LOWER(eventname)='waap telemetry' and eventtime::timestamp <= CURRENT_TIMESTAMP and reservedngena is not null
  GROUP BY eventtime, assetid, agentid, logindex
) as requests
GROUP BY assetid";

/// Q6: requests by severity, last 7 days.
pub const Q6: &str = "\
SELECT '' as tenant_id, assetid,
  SUM(requests) AS number_of_requests,
  SUM(high_severity) AS high_severity,
  SUM(critical_severity) AS critical_severity
FROM (
  SELECT eventtime, assetid, agentid, logindex,
    COALESCE(MAX(reservedngena), 0) AS requests,
    COALESCE(MAX(reservedngeni), 0) AS high_severity,
    COALESCE(MAX(reservedngenj), 0) AS critical_severity
  FROM appsec
  WHERE LOWER(eventname)='waap telemetry'
    AND eventtime::timestamp > CURRENT_TIMESTAMP - interval '7 days'
    AND reservedngena IS NOT NULL
  GROUP BY eventtime, assetid, agentid, logindex
) as telemetry
GROUP BY assetid";

/// Q7: hits of exceptions, last 14 days.
pub const Q7: &str = "\
SELECT '' as tenant_id, exceptionId, assetid,
  MAX(eventtime) AS lastHitEvent,
  COUNT(exceptionId) AS hitCountPerAsset,
  (SUM(COUNT(exceptionId)) OVER (
    PARTITION BY exceptionId ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING
  ))::bigint AS hitCountPerException
FROM appsec, UNNEST(exceptionIdList) exceptionId
WHERE eventtime::timestamp > CURRENT_TIMESTAMP - INTERVAL '14 days'
  AND exceptionId IS NOT NULL
GROUP BY exceptionId, assetid
ORDER BY exceptionId";

/// Q8: logs of a suggestion. The parameters are the severity, the title and the asset, if there is one.
fn q8(kind: FindingKind, with_asset: bool) -> String {
    let columns = LOG_COLUMNS.map(|(column, _)| column).join(", ");
    let asset = if with_asset { " and assetid=$3" } else { "" };
    let title = log_column(kind);
    format!(
        "select {columns} from appsec where eventseverity=$1{asset} \
         and eventtime::timestamp >= CURRENT_TIMESTAMP - interval '7 days' and {title}=$2"
    )
}

/// The statement that stores a row. It names all columns; those that no field fills are always `NULL`.
fn insert() -> String {
    let (mut names, mut values) = (String::new(), String::new());
    let mut number = 0_u32;
    for column in columns() {
        if !names.is_empty() {
            names.push_str(", ");
            values.push_str(", ");
        }
        names.push_str(column.name);
        if column.kind.is_none() {
            values.push_str("NULL");
            continue;
        }
        number = number.saturating_add(1);
        // The driver only sends texts for texts, so the server makes the numbers, as for the service in Go.
        let kind = match column.column_type {
            ColumnType::Text => "text",
            ColumnType::Int => "text::integer",
            ColumnType::Timestamp => "text::timestamp",
            ColumnType::TextArray => "text[]",
        };
        // A `String` takes everything.
        let _ = write!(values, "${number}::{kind}");
    }
    format!("INSERT INTO appsec ({names}) VALUES ({values})")
}

/// The value of a column as a parameter. `Null` is a parameter without a value.
enum Parameter<'a> {
    Text(Option<Cow<'a, str>>),
    List(Option<&'a [String]>),
}

impl<'a> Parameter<'a> {
    fn new(column: &Column, value: &'a Value) -> Self {
        let list = column.column_type == ColumnType::TextArray;
        match value {
            Value::Null if list => Self::List(None),
            Value::Null => Self::Text(None),
            Value::Text(text) => Self::Text(Some(Cow::Borrowed(text))),
            Value::Number(number) => Self::Text(Some(Cow::Owned(number.to_string()))),
            Value::List(texts) if column.conversion == Conversion::ArrayLiteral => {
                Self::Text(Some(Cow::Owned(array_literal(texts))))
            }
            Value::List(texts) => Self::List(Some(texts)),
        }
    }

    fn sql(&self) -> &(dyn ToSql + Sync) {
        match self {
            Self::Text(text) => text,
            Self::List(list) => list,
        }
    }
}

/// A list as PostgreSQL writes it: `{"a","b \"c\""}`.
fn array_literal(texts: &[String]) -> String {
    let mut literal = String::from("{");
    for (index, text) in texts.iter().enumerate() {
        literal.push_str(if index == 0 { "\"" } else { ",\"" });
        for character in text.chars() {
            if let '"' | '\\' = character {
                literal.push('\\');
            }
            literal.push(character);
        }
        literal.push('"');
    }
    literal.push('}');
    literal
}

/// The counts of an asset in one row of Q3, Q4, Q5 or Q6. What a query does not have is 0.
struct Counts {
    asset: Option<String>,
    numbers: [i64; 4],
}

impl Database {
    /// Stores a row. The database, the table and the partition are created if they are missing.
    pub async fn store(&self, row: &Row) -> Result<(), DbError> {
        self.within_time("insert", async {
            let mut repairs = 0;
            loop {
                let Err(error) = self.insert(row).await else {
                    return Ok(());
                };
                if repairs == REPAIRS {
                    return Err(error);
                }
                self.create_missing(error, row).await?;
                repairs = repairs.saturating_add(1);
            }
        })
        .await
    }

    async fn insert(&self, row: &Row) -> Result<(), DbError> {
        let mut lease = self.lease().await?;
        let result = match lease.connection() {
            Ok(connection) => insert_into(connection, row).await,
            Err(failure) => Err(failure),
        };
        lease.end(result)
    }

    /// Creates what an insert did not find. Another error is given back.
    async fn create_missing(&self, error: DbError, row: &Row) -> Result<(), DbError> {
        let (what, sql) = match &error {
            DbError::NoTable => ("table", schema::create_table()),
            DbError::Refused(code) if code == "3D000" => ("database", schema::create_database()),
            DbError::Refused(code) if code == "23514" => {
                let time = row.partition_time.as_deref();
                let Some(sql) = time.and_then(schema::create_partition) else {
                    return Err(error);
                };
                ("partition", sql)
            }
            _ => return Err(error),
        };
        log::write(
            Level::Info,
            format_args!("database: the {what} is missing and will be created"),
        );
        let mut lease = match what {
            "database" => self.lease_without_database().await?,
            _ => self.lease().await?,
        };
        let result = match lease.connection() {
            Ok(connection) => connection.client.batch_execute(&sql).await,
            Err(failure) => return lease.end(Err(failure)),
        };
        match lease.end(result.map_err(Failure::from)) {
            Err(DbError::Refused(code)) if schema::ALREADY_THERE.contains(&&*code) => Ok(()),
            result => result,
        }
    }

    /// Runs a query and calls `each` for its rows.
    async fn ask(
        &self,
        name: &str,
        sql: &str,
        values: &[&(dyn ToSql + Sync)],
        each: &mut (dyn FnMut(&Found) -> Result<(), DbError> + Send),
    ) -> Result<(), DbError> {
        self.within_time(name, async {
            let mut lease = self.lease().await?;
            let result = match lease.connection() {
                Ok(connection) => read(connection, sql, values, self.limits.rows, each).await,
                Err(failure) => Err(failure),
            };
            lease.end(result)
        })
        .await
    }

    /// The findings of all assets, sorted by the asset: Q1 for each kind, and Q2.
    pub async fn findings(&self) -> Result<Vec<(String, Vec<Finding>)>, DbError> {
        let numbers = AtomicU64::new(0);
        let q1 = |name, kind| self.findings_of(name, Cow::Owned(q1(kind)), kind, &numbers);
        let calls: Vec<Call<_>> = vec![
            Box::pin(q1("q1 url", FindingKind::Url)),
            Box::pin(q1("q1 source", FindingKind::Source)),
            Box::pin(q1("q1 parameterName", FindingKind::ParameterName)),
            Box::pin(q1("q1 parameterValue", FindingKind::ParameterValue)),
            Box::pin(self.findings_of("q2", Cow::Borrowed(Q2), FindingKind::Url, &numbers)),
        ];
        let mut found: Vec<_> = all(calls).await?.into_iter().flatten().collect();
        found.sort_by(|a, b| a.0.cmp(&b.0));
        let mut assets: Vec<(String, Vec<Finding>)> = Vec::new();
        for (asset, finding) in found {
            match assets.last_mut() {
                Some((last, findings)) if *last == asset => findings.push(finding),
                _ => assets.push((asset, vec![finding])),
            }
        }
        Ok(assets)
    }

    /// `numbers` counts the numbers of logs in all queries of a run.
    async fn findings_of(
        &self,
        name: &str,
        sql: Cow<'_, str>,
        kind: FindingKind,
        numbers: &AtomicU64,
    ) -> Result<Vec<(String, Finding)>, DbError> {
        let mut found = Vec::new();
        self.ask(name, &sql, &[], &mut |row| {
            let log_ids: Vec<Option<i32>> = value(row, "log_ids")?;
            let count = u64::try_from(log_ids.len()).unwrap_or(u64::MAX);
            let before = numbers.fetch_add(count, Ordering::Relaxed);
            if before.saturating_add(count) > self.limits.log_numbers {
                return Err(DbError::Limit);
            }
            // With a `NULL` there are no numbers.
            let log_ids: Option<_> = log_ids.into_iter().map(|id| id.map(i64::from)).collect();
            let types: Vec<String> = value(row, "attack_types")?;
            let finding = Finding {
                kind,
                title: text(row, kind.name())?,
                severity: text(row, "severity")?,
                count: value(row, "number_of_requests")?,
                sources: value(row, "number_of_sources")?,
                urls: value(row, "number_of_urls")?,
                attack_types: attack_types(&types),
                log_ids: log_ids.unwrap_or_default(),
                asset_name: text(row, "asset_name")?,
            };
            found.push((text(row, "assetid")?, finding));
            Ok(())
        })
        .await?;
        Ok(found)
    }

    /// Asks for up to four counts of each asset.
    async fn counts(
        &self,
        name: &str,
        sql: &str,
        columns: &[&str],
    ) -> Result<Vec<Counts>, DbError> {
        let mut found = Vec::new();
        self.ask(name, sql, &[], &mut |row| {
            let mut numbers = [0; 4];
            for (number, column) in numbers.iter_mut().zip(columns) {
                *number = value(row, column)?;
            }
            found.push(Counts {
                asset: value(row, "assetid")?,
                numbers,
            });
            Ok(())
        })
        .await?;
        // An asset is there once, and `NULL` is before all others.
        found.sort_unstable_by(|a, b| a.asset.cmp(&b.asset));
        Ok(found)
    }

    /// The numbers for the statistics of all assets with web requests or telemetry, sorted by the asset: Q3,
    /// Q4 and Q5.
    pub async fn general(&self, now: SystemTime) -> Result<Vec<(String, General)>, DbError> {
        let web = [
            "number_of_requests",
            "number_of_urls",
            "number_of_sources",
            "elapsed_hours",
        ];
        let calls: Vec<Call<_>> = vec![
            Box::pin(self.counts("q3", Q3, &web)),
            Box::pin(async {
                let mut found = Vec::new();
                self.ask("q4", Q4, &[], &mut |row| {
                    let begin: i32 = value(row, "start_time")?;
                    found.push(Counts {
                        asset: value(row, "assetid")?,
                        numbers: [i64::from(begin), 0, 0, 0],
                    });
                    Ok(())
                })
                .await?;
                found.sort_unstable_by(|a, b| a.asset.cmp(&b.asset));
                Ok(found)
            }),
            Box::pin(self.counts("q5", Q5, &web[..1])),
        ];
        let Ok([web, begins, requests]) = <[_; 3]>::try_from(all(calls).await?) else {
            // There is one result for each call.
            return Err(DbError::Lost);
        };
        let now = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        let now = i64::try_from(now).unwrap_or(i64::MAX);
        let mut assets: Vec<_> = web.iter().chain(&begins).map(|row| &row.asset).collect();
        assets.sort_unstable();
        assets.dedup();
        let joined = assets.into_iter().map(|asset| {
            let [web_requests, urls, sources, elapsed_hours] =
                numbers_of(&web, asset).unwrap_or_default();
            let (begin, requests) = match numbers_of(&begins, asset) {
                Some([begin, ..]) => {
                    let [requests, ..] = numbers_of(&requests, asset).unwrap_or_default();
                    (begin, requests)
                }
                None => {
                    let elapsed = elapsed_hours.saturating_mul(3600);
                    (now.saturating_sub(elapsed), web_requests)
                }
            };
            let general = General {
                begin,
                requests,
                web_requests,
                urls,
                sources,
                elapsed_hours,
            };
            (asset.clone(), general)
        });
        Ok(named(joined))
    }

    /// The requests of the last 7 days by severity, sorted by the asset: Q6.
    pub async fn severities(&self) -> Result<Vec<(String, SeverityCounts)>, DbError> {
        let columns = ["number_of_requests", "high_severity", "critical_severity"];
        let found = self.counts("q6", Q6, &columns).await?;
        Ok(named(found.into_iter().map(|row| {
            let [total, high, critical, _] = row.numbers;
            let counts = SeverityCounts {
                total,
                high,
                critical,
            };
            (row.asset, counts)
        })))
    }

    /// The hits of the exceptions, sorted by the asset and the exception: Q7.
    pub async fn exceptions(&self) -> Result<Vec<Exception>, DbError> {
        let mut found = Vec::new();
        self.ask("q7", Q7, &[], &mut |row| {
            found.push(Exception {
                id: text(row, "exceptionid")?,
                asset: text(row, "assetid")?,
                last_hit: text(row, "lasthitevent")?,
                hits: value(row, "hitcountperasset")?,
                shared_hits: value(row, "hitcountperexception")?,
            });
            Ok(())
        })
        .await?;
        found.sort_unstable_by(|a, b| (&a.asset, a).cmp(&(&b.asset, b)));
        Ok(found)
    }

    /// The logs of a suggestion of the last 7 days: Q8. `each` gets the values of [`LOG_COLUMNS`] for each
    /// row, and its first error ends the query. An empty asset means all assets.
    pub async fn logs(
        &self,
        asset: &str,
        kind: FindingKind,
        title: &str,
        severity: &str,
        each: &mut EachLog<'_>,
    ) -> Result<(), DbError> {
        let severity = capital(severity);
        let with_asset = !asset.is_empty();
        let values: [&(dyn ToSql + Sync); 3] = [&severity, &title, &asset];
        let values = if with_asset { &values } else { &values[..2] };
        self.ask("q8", &q8(kind, with_asset), values, &mut |row| {
            let columns = row.columns().iter().enumerate();
            let texts = columns.map(|(index, column)| {
                if *column.type_() == Type::INT4 {
                    let number: Option<i32> = value(row, index)?;
                    Ok(number.map(|number| number.to_string()))
                } else {
                    value(row, index)
                }
            });
            each(&texts.collect::<Result<Vec<_>, _>>()?)
        })
        .await
    }
}

fn numbers_of(rows: &[Counts], asset: &Option<String>) -> Option<[i64; 4]> {
    let place = rows.binary_search_by(|row| row.asset.cmp(asset)).ok()?;
    rows.get(place).map(|row| row.numbers)
}

/// Gives the asset `NULL` its name and sorts by the names. If there is an asset with this name too, the one
/// that is `NULL` counts, which was before it.
fn named<T>(rows: impl Iterator<Item = (Option<String>, T)>) -> Vec<(String, T)> {
    let name = |asset: Option<String>| asset.unwrap_or_else(|| NIL.to_owned());
    let mut rows: Vec<_> = rows.map(|(asset, value)| (name(asset), value)).collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    rows.dedup_by(|later, first| later.0 == first.0);
    rows
}

/// A value of a row. The types are those of the queries, so another one is the error `datatype_mismatch`.
fn value<'a, T: FromSql<'a>>(
    row: &'a Found,
    column: impl tokio_postgres::row::RowIndex + std::fmt::Display,
) -> Result<T, DbError> {
    let value = row.try_get(column);
    value.map_err(|_| DbError::Refused("42804".to_owned()))
}

fn text(row: &Found, column: &str) -> Result<String, DbError> {
    let text: Option<String> = value(row, column)?;
    Ok(text.unwrap_or_else(|| NIL.to_owned()))
}

async fn insert_into(connection: &mut Connection, row: &Row) -> Result<(), Failure> {
    let statement = match &connection.insert {
        Some(statement) => statement.clone(),
        None => {
            let statement = connection.client.prepare(&insert()).await?;
            connection.insert.insert(statement).clone()
        }
    };
    let filled = columns().iter().zip(&row.values);
    let filled = filled.filter(|(column, _)| column.kind.is_some());
    let values: Vec<_> = filled
        .map(|(column, value)| Parameter::new(column, value))
        .collect();
    let values: Vec<_> = values.iter().map(Parameter::sql).collect();
    connection.client.execute(&statement, &values).await?;
    Ok(())
}

/// Reads the rows of a query in parts. A portal only lives in a transaction.
async fn read(
    connection: &mut Connection,
    sql: &str,
    values: &[&(dyn ToSql + Sync)],
    limit: u32,
    each: &mut (dyn FnMut(&Found) -> Result<(), DbError> + Send),
) -> Result<(), Failure> {
    let transaction = connection.client.build_transaction().read_only(true);
    let transaction = transaction.start().await?;
    let result: Result<(), Failure> = async {
        let portal = transaction.bind(sql, values).await?;
        let mut left = usize::try_from(limit).unwrap_or(usize::MAX);
        let mut size = FIRST_ROWS;
        loop {
            // One more than allowed shows that there are too many.
            let wanted = size.min(left.saturating_add(1));
            let count = i32::try_from(wanted).unwrap_or(i32::MAX);
            let rows = transaction.query_portal(&portal, count).await?;
            left = left.checked_sub(rows.len()).ok_or(DbError::Limit)?;
            let mut bytes = 0_usize;
            for row in &rows {
                bytes = bytes.saturating_add(row.raw_size_bytes());
                each(row)?;
            }
            if rows.len() < wanted {
                return Ok(());
            }
            size = if bytes > PART_BYTES {
                size / 4
            } else {
                size.saturating_mul(2)
            };
            size = size.clamp(1, PART_ROWS);
        }
    }
    .await;
    // The error of the query is the one that counts.
    let ended = match &result {
        Ok(()) => transaction.commit().await,
        Err(_) => transaction.rollback().await,
    };
    result?;
    Ok(ended?)
}
