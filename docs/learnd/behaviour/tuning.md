# Tuning

What the role `tuning` does: it stores the events of the agents in PostgreSQL, looks for suggestions, keeps statistics and a learning level for each asset, and stores decisions for the agent.

The source is the Go service `openappsec-smartsync-tuning` at `v1.1.38-3`. A line that begins with **Rust:** says where our code does something else on purpose; the name in brackets is the entry in `docs/learnd/differences.md`. All examples are artificial.

| Part | For |
|---|---|
| 1 Events, 2 Values and columns | `tuning/event.rs`, `columns.tsv`, `fields.tsv` |
| 3 Database, 4 Queries | `tuning/{db,schema,query}.rs` |
| 5 Suggestions, 6 Level, 7 Texts, 8 Decisions | `tuning/{collapse,level,texts,decide}.rs` |
| 9 Files, 10 A run, 11 Routes, 12 Settings | `tuning/{mod,files,job,routes,csv}.rs` |

## 1 Events

`POST /api/v1/agents/events` takes one event. `POST /api/v1/agents/events/bulk` takes `{"logs":[event, ...]}`.

```json
{"id":7,"tenantId":"","log":{"eventTime":"2026-12-25T10:00:00.000","eventName":"Web Request","eventSeverity":"High",
 "eventSource":{"agentId":"agent-1","assetId":"app.example.com/"},
 "eventData":{"logIndex":12,"assetName":"app","httpSourceId":"192.0.2.1","matchedParameter":"q"}}}
```

`fields.tsv` lists every known field. The first line is the header.

| Column | Meaning |
|---|---|
| `place` | `.` is the event itself. `log`, `log.eventSource`, `log.eventData` are the objects inside of it. `agentLog` has exactly the same fields as `log`; they are not listed twice |
| `name` | the name in the JSON |
| `kind` | `text`, `number`, `list` (of texts), `object`, `any` (every JSON value whose numbers fit into 64 bits of floating point: `1e999` is a wrong kind) |
| `column` | the name in `columns.tsv`, or `-` if the value is only checked and not stored |

Rules for reading:

- Names match without upper and lower case, with the simple folding of Unicode. An exact match goes first. `MgmtID` is `mgmtId`, `EVENTNAME` is `eventName`. `-` and `_` count: `correlationId` is not `correlation-id`.
- Unknown fields are skipped, whatever their value.
- `null` is allowed for every field and means that it is missing.
- A known field with another kind makes the whole request a 400, also if the field has no column, such as `cpuAvgSample`. In a bulk nothing is stored then.
- A number is an integer without fraction and exponent, and fits into 64 bits with a sign. `1.0`, `1e3`, `"1"`, `true` and `9223372036854775808` are of the wrong kind.
- A list is an array of texts. `null` inside of it is the empty text.
- If a name occurs twice, the later value counts. Two objects for the same name are merged field by field. For lists see "Repeated fields" in `files.md`. If the later value is `null`, a text, `id`, `eventSource` and `eventData` keep the earlier one, everything else is then missing.
- Bytes that are no UTF-8 and single surrogates become U+FFFD, see `files.md`.

| Case | Answer |
|---|---|
| everything is stored | 200, empty |
| the body cannot be read | 500 `unexpected error handling reading body` |
| no JSON, or a wrong kind | 400 `Failed to unmarshal log` |
| bulk without `logs`, with `null` or an empty list | 400 `Failed to unmarshal log` |
| event without `log` and without `agentLog` (missing or `null`) | **Rust:** 400 `Failed to unmarshal log`, before anything of the request is stored (`event-without-log`) |
| storing fails | 500 `failed to process log` |

The events of a bulk are stored one after the other, without a transaction. If one cannot be stored, the answer is 500 at once. The events before it stay, the ones after it are not tried.

`tenantId` and `X-Tenant-Id` do not change what is stored.

## 2 Values and columns

`columns.tsv` lists the columns of the table in their order. The first line is the header.

| Column | Meaning |
|---|---|
| `name` | as in `CREATE TABLE`. PostgreSQL makes it lower case, because it is not quoted |
| `type` | `TEXT`, `INT`, `TIMESTAMP`, `TEXT[]` |
| `kind` | kind of the field that fills it: `text`, `number`, `list`; `-` if no field does. Such a column is always `NULL` |
| `conversion` | `none`, `array`, `array-literal`, `number-to-text`, `text-to-number` |

The four columns with a conversion:

| Column | Type | Value | Stored |
|---|---|---|---|
| `exceptionIdList` | `TEXT[]` | `["a","b"]` | the array |
| `eventTags` | `TEXT` | `["a","b \"c\""]` | the text `{"a","b \"c\""}` |
| `id` | `TEXT` | `7` | the text `7` |
| `interfaceDirection` | `INT` | `"1"` | the number 1. A text that PostgreSQL does not read as an integer is an error, so the answer is 500 |

An array literal is `{`, each element in double quotes with `\` before `"` and `\`, separated by `,`, then `}`. An empty list is a value and not missing: `{}`.

Several fields can fill one column. The first one with a value counts. `0` and the empty text are no value, so the next place is asked, and at the end the column is `NULL`. The order is:

1. for the column `id` only: `id` of the event itself
2. `log.*` (this includes `log.id`)
3. `log.eventSource.*`
4. `log.eventData.*`
5. `agentLog.*`, then `agentLog.eventSource.*`, then `agentLog.eventData.*`

Before this, one `/` at the end is removed from `log.eventSource.assetId` and `log.eventData.assetId`, each for itself. It is not removed in `agentLog`.

| Event | Column | Stored |
|---|---|---|
| `log.eventSource.assetId` `"a"`, `log.eventData.assetId` `"b"` | `assetId` | `a` |
| `log.eventSource.assetId` `""`, `log.eventData.assetId` `"b/"` | `assetId` | `b` |
| `log.eventSource.assetId` `"/"`, `log.eventData.assetId` `"b"` | `assetId` | `b` |
| `log.eventData.assetId` `"a//"` | `assetId` | `a/` |
| only `agentLog.eventData.assetId` `"a/"` | `assetId` | `a/` |
| `log.eventName` missing, `agentLog.eventName` `"Web Request"` | `eventName` | `Web Request` |
| `log.eventData.logIndex` `0` | `logIndex` | `NULL` |
| `log.eventData.reservedNgenA` `0`, `agentLog.eventData.reservedNgenA` `5` | `reservedNgenA` | 5 |
| `log.eventTags` `[]` | `eventTags` | `{}` |
| `id` `7`, `log.id` `8` | `id` | `7` |
| `id` `0`, `log.id` `8` | `id` | `8` |
| `log.eventData.reservedNgenA` `2147483648` | `reservedNgenA` | accepted while reading; PostgreSQL refuses it for `INT`, so the answer is 500 |

## 3 Database

| | |
|---|---|
| Database | `i2datatubeschemasecurityeventlogsv03` |
| Table | `appsec`, partitioned by `eventTime` |
| Connections | at most 10, closed after 5 minutes without use. To create the database one more connection is opened, without the name of a database, so the server takes the one with the name of the user. It is closed at once |
| Session | `client_encoding` `UTF8`, `datestyle` `ISO, MDY`, `extra_float_digits` `2`. The time zone is not set, so the one of the server counts |
| Password | any character, as it is |

An event is stored with one `INSERT INTO appsec (...) VALUES (...)`. All values are parameters. The Go service names only the columns with a value; an insert of all columns with `NULL` gives the same row.

What is missing is created when an insert reports it:

| SQLSTATE of the insert | Meaning | Then |
|---|---|---|
| `3D000` | no database | `CREATE DATABASE i2datatubeschemasecurityeventlogsv03`, on the other connection |
| `42P01` | no table | `CREATE TABLE`, see below |
| `23514` | no partition | `CREATE TABLE appsec_... PARTITION OF appsec`, see below |
| any other | | the event is not stored |

After creating, the insert is tried again, at most 4 times, so 5 attempts in all. If the statement that creates something ends with `42P04`, `42P07` or `23505`, another connection was faster, and this is no error. Any other error ends the attempt.

**Rust:** `42710` counts as this case too (`created-at-once`). PostgreSQL gives it if the table of another connection appears between its look at the name of the table and at the name of its type.

The table, with the columns of `columns.tsv` in their order (shortened here):

```sql
CREATE TABLE appsec (eventTime TEXT, eventName TEXT, ..., exceptionIdList TEXT[], ..., agentHostInstanceName TEXT)
PARTITION BY RANGE(eventTime);
```

No column gets `NOT NULL`, a default or an index.

The partition for an event at `2026-12-25T10:00:00.000`:

```sql
CREATE TABLE appsec_2026_12_26 PARTITION OF appsec FOR VALUES FROM ('2026-12-25') TO ('2026-12-26')
```

- The name has the **next** day, without leading zeros: `2026-12-31` gives `appsec_2027_1_1`, `2026-01-08` gives `appsec_2026_1_9`.
- The bounds have leading zeros, four digits for the year and two for month and day.
- `eventTime` is a text, and the partition is chosen by comparing texts.
- The time is taken from `log.eventTime` only, not from `agentLog`. Without `log` no partition is created, and the answer is 500 if it is missing.
- The time is only read when the partition is missing. It has the form `2006-01-02T15:04:05.000`: four digits, two for month and day, one or two for the hour, two for minute and second, `.` or `,`, exactly three digits, and nothing after them. A sign can take the place of the first of these three, if the number is not below 0: `.+12` and `.-00`. The date must exist. Otherwise the answer is 500.
- If the partition is there, every text that lies between its bounds is stored, for example `2026-12-25T10:00:00`.

## 4 Queries

`Q1` to `Q6` belong to a run, `Q7` too, `Q8` to the logs of a suggestion. White space has no meaning. No query has an order, except `Q7`. A run asks for all assets at once; the assets are chosen afterwards.

`tenant_id` is always empty. In its place the setting `query.tenant` counts. An `assetid` that is `NULL` becomes the asset `<nil>`.

### Q1: findings for a field

It runs four times, with `{field}`, `{name}` and `{having}`:

| `{field}` | `{name}` | `{having}` |
|---|---|---|
| `httpuripath` | `url` | `count(distinct matchedparameter)>=3` |
| `httpsourceid` | `source` | `count(distinct httpuripath)>=3` |
| `matchedparameter` | `parameterName` | `count(distinct httpsourceid)>=3` |
| `matchedsample` | `parameterValue` | `(count(distinct httpuripath)>=3 or count(distinct matchedparameter)>=3) and count(distinct httpsourceid)>=3` |

```sql q1
SELECT '' as tenant_id, A.assetid, max(assetname) as asset_name, {field} as {name},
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
  WHERE eventtime::timestamp > CURRENT_TIMESTAMP - INTERVAL '120 days'
    AND eventname='Web Request'
    AND (practicesubtype='Web Application' or practicesubtype='Web API')
  GROUP BY assetid
) AS B ON A.assetid = B.assetid
WHERE eventtime::timestamp > CURRENT_TIMESTAMP - INTERVAL '120 days'
  and eventtime::timestamp > t - INTERVAL '7 days'
  and logindex IS NOT NULL
  and eventname='Web Request'
  and (practicesubtype='Web Application' or practicesubtype='Web API')
  and (eventseverity='Critical' or eventseverity='High')
  and {field}!=''
GROUP BY A.assetid, eventseverity, {field}
HAVING {having}
```

So it takes the 7 days before the latest web request of each asset.

### Q2: findings for URLs without parameter

```sql q2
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
HAVING count(distinct httpsourceid)>=3 and count(distinct matchedparameter)=0
```

This one also takes rows without `logindex`. If the array has a `NULL`, the finding counts as one without numbers, and part 5 drops it.

### From a row of Q1 or Q2 to a finding

| Finding | From |
|---|---|
| kind, title | `{name}` and its value. PostgreSQL returns the name in lower case; it is written `url`, `source`, `parameterName`, `parameterValue` |
| severity | `severity`, still as in the table: `Critical` or `High` |
| count, sources, urls | `number_of_requests`, `number_of_sources`, `number_of_urls` |
| attack types | each element of `attack_types` is split at `, `; `General` is dropped; each text once. If nothing is left: `["uncategorized indication"]`. Go has no fixed order here. **Rust:** sorted by bytes (`attack-type-order`) |
| numbers of the logs | `log_ids` |
| name of the asset | `asset_name`, or `<nil>` for `NULL` |

`["SQL Injection, General","Cross Site Scripting, SQL Injection"]` gives `["Cross Site Scripting","SQL Injection"]`. `["General"]` gives `["uncategorized indication"]`.

### Q3: web requests of the last 7 days

```sql q3
SELECT '' as tenant_id, assetid,
  count(distinct httpsourceid) as number_of_sources,
  count(distinct httpuripath) as number_of_urls,
  count(*) as number_of_requests,
  (EXTRACT(epoch from (max(CURRENT_TIMESTAMP - eventtime::timestamp)))/3600)::bigint as elapsed_hours
FROM appsec
WHERE eventtime::timestamp > CURRENT_TIMESTAMP - interval '7 days'
  and eventname='Web Request'
  and (practicesubtype='Web Application' or practicesubtype='Web API')
GROUP BY assetid
```

### Q4: begin of the telemetry

```sql q4
select '' as tenant_id, assetid, extract(epoch from min(eventtime::timestamp))::INTEGER as start_time
FROM appsec
WHERE LOWER(eventname)='waap telemetry' and eventtime::timestamp <= CURRENT_TIMESTAMP and reservedngena>0
GROUP BY assetid
```

### Q5: all requests since then

```sql q5
select '' as tenant_id, assetid, sum(reservedngena) as number_of_requests
FROM (
  SELECT eventtime, assetid, agentid, logindex, max(reservedngena) as reservedngena
  FROM appsec
  WHERE LOWER(eventname)='waap telemetry' and eventtime::timestamp <= CURRENT_TIMESTAMP and reservedngena is not null
  GROUP BY eventtime, assetid, agentid, logindex
) as requests
GROUP BY assetid
```

### Q6: requests by severity, last 7 days

```sql q6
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
GROUP BY assetid
```

### Q7: hits of exceptions, last 14 days

```sql q7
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
ORDER BY exceptionId
```

### Q8: logs of a suggestion

The columns, in this order, each as `column as "title"`:

| Column | Title | Column | Title |
|---|---|---|---|
| `eventTime` | `Event Time` | `waapIncidentType` | `AppSec Incident Type` |
| `eventName` | `Event Name` | `waapUserReputation` | `AppsSec User Reputation` |
| `eventReferenceId` | `Event Reference ID` | `matchedLocation` | `Matched Location` |
| `eventSeverity` | `Event Severity` | `matchedParameter` | `Matched Parameter` |
| `eventConfidence` | `Event Confidence` | `matchedSample` | `Matched Sample` |
| `eventLevel` | `Event Level` | `waapFoundIndicators` | `Found Indicators` |
| `agentId` | `Agent UUID` | `waapOverride` | `AppSec Override` |
| `practiceType` | `Practice Type` | `securityAction` | `Security Action` |
| `practiceSubType` | `Practice SubType` | `ruleName` | `Rule Name` |
| `httpSourceId` | `Source Identifier` | `assetName` | `Asset Name` |
| `httpHostName` | `HTTP Host` | `practiceName` | `Practice Name` |
| `httpMethod` | `HTTP Method` | `sourceIp` | `Source IP` |
| `httpUriPath` | `HTTP URI Path` | `sourcePort` | `Source Port` |
| `httpUriQuery` | `HTTP URI Query` | | |

First the left side from top to bottom, then the right side. `AppsSec` is spelled like this.

The same text is stored in each suggestion as `logQuery`, with the **name** of the asset where the query for the logs has its ID. It is compared byte by byte, so its white space matters. For a suggestion with the severity `high`, the name `app`, the kind `parameterName` and the title `q` it is one line:

```sql logquery
select eventTime as "Event Time", eventName as "Event Name", eventReferenceId as "Event Reference ID", eventSeverity as "Event Severity", eventConfidence as "Event Confidence", eventLevel as "Event Level", agentId as "Agent UUID", practiceType as "Practice Type", practiceSubType as "Practice SubType", httpSourceId as "Source Identifier", httpHostName as "HTTP Host", httpMethod as "HTTP Method", httpUriPath as "HTTP URI Path", httpUriQuery as "HTTP URI Query", waapIncidentType as "AppSec Incident Type", waapUserReputation as "AppsSec User Reputation", matchedLocation as "Matched Location", matchedParameter as "Matched Parameter", matchedSample as "Matched Sample", waapFoundIndicators as "Found Indicators", waapOverride as "AppSec Override", securityAction as "Security Action", ruleName as "Rule Name", assetName as "Asset Name", practiceName as "Practice Name", sourceIp as "Source IP", sourcePort as "Source Port" from appsec where eventseverity='High' and assetid='app' and eventtime::timestamp >= CURRENT_TIMESTAMP - interval '7 days' and matchedparameter='q'
```

The conditions, joined with ` and `:

1. `eventseverity=` and the severity with a capital first letter in each word;
2. `assetid=` and the ID or name. It is left out if the text is empty;
3. `eventtime::timestamp >= CURRENT_TIMESTAMP - interval '7 days'`;
4. the column of the kind, `=` and the title. The columns: `source` is `httpsourceid`, `url` is `httpuripath`, `parameterName` is `matchedparameter`, `parameterValue` is `matchedsample`. The kind matches without upper and lower case.

In `logQuery` a text is a literal: `'` is doubled. If the text has a `\`, each `\` is doubled too, and the literal begins with a space and `E`.

| Title | After `matchedparameter=` |
|---|---|
| `q` | `'q'` |
| `it's` | `'it''s'` |
| `it's \` | ` E'it''s \\'` |

**Rust:** when the query runs, severity, ID and title are parameters. Go uses the text above with the ID in the place of the name; the rows are the same. A kind that is none of the four is an error, so the answer is 500.

## 5 Suggestions

The input are the findings of one asset, from Q1 (four times) and Q2 together.

### Collapse

Findings that others contain are dropped.

1. Count for each number of a log in how many findings it is.
2. Sort the findings: by count, smallest first; then by kind: `parameterValue`, `url`, `source`, `parameterName`. Go has no fixed order after that. **Rust:** then by severity, then by title, by bytes; after the title, the numbers of the logs and the other fields decide (`collapse-order`).
3. Go through them in this order. A finding is contained if at most `numbers * 10 / 100` of its own numbers, rounded down, have the count 1 at this moment. Then it is dropped, and the count of each of its numbers goes down by 1. Otherwise it stays.

A finding without numbers is always dropped. The result has the order of step 2.

| Findings (kind, count, numbers) | Stays |
|---|---|
| `url` 3 {1,2,3}; `parameterName` 3 {1,2,3} | `parameterName` |
| `parameterName` 3 {1,2,3} | `parameterName` |
| `source` 9 {1 to 9}; `url` 20 {1 to 8, 21 to 32} | both: 1 of 9 is only in the first, 0 is allowed |
| `source` 10 {1 to 10}; `url` 20 {1 to 9, 21 to 31} | `url`: 1 of 10 is allowed |
| `source` 11 {1 to 11}; `url` 20 {1 to 9, 21 to 31} | both: 2 of 11, 1 is allowed |
| `source` 20 {1 to 20}; `url` 30 {1 to 18, 21 to 32} | `url`: 2 of 20 are allowed |
| `url` 5 {} | none |

### Enough events

A finding becomes a suggestion if one of these holds:

- its count is at least `tuning.threshold.minEventsCount`, 50;
- Q6 has a row for the asset, and the count is at least `n / (100 / minRatio)`, calculated as 64-bit floats. `n` is `critical_severity` if the severity is `Critical`, else `high_severity`. `tuning.threshold.minRatio` is 10, so this means a tenth.

| Count | Severity | high, critical of Q6 | Enough |
|---|---|---|---|
| 50 | High | no row | yes |
| 49 | High | no row | no |
| 49 | High | 490, 0 | yes |
| 49 | High | 491, 0 | no |
| 5 | Critical | 900, 50 | yes |
| 5 | High | 900, 50 | no |
| 3 | High | 0, 0 | yes |

### The event

A finding that is left, and has no decision, becomes:

```json
{"id":"0b5e1f8e-e1a4-11f0-8000-0242ac110002","decision":"undecided","eventType":"parameterName","eventTitle":"q","severity":"high",
 "logQuery":"select ...","metrics":[{"metric":"events","count":60},{"metric":"sources","count":5},{"metric":"urls","count":4}],
 "attackTypes":["SQL Injection"],"enforced":false,"policyVersion":0}
```

- `severity` is in lower case.
- `metrics`: always `events` first. For `url` then `sources`, for `source` then `urls`, for the two other kinds `sources` and `urls`.
- `id` is a new UUID in each run. Go uses version 1, Rust version 4; nobody reads the version (`uuid-version`).
- There can be two suggestions for the same kind and title, one for each severity.

A finding has a decision if the file `decisions.data` or the list `tuningEventsDecided` has an entry with the same kind and title. The file goes first, and in each the first match counts. Only the decision `undecided` leaves the suggestion there. If one of the two cannot be read, a message is logged and it counts as empty.

## 6 Level

The learning level of an asset is a number from 0 to 6.

| Level | Name |
|---|---|
| 0 | `No Data` |
| 1 | `Kindergarten` |
| 2 | `Primary School` |
| 3 | `High School` |
| 4 | `Graduate` |
| 5 | `Master` |
| 6 | `PHD` |

Input: the level so far; the hours since the begin (Q4) as a float; `requests`, all requests since the begin (Q5); `previous`, the number of requests at the last step; `web`, the web requests of the last 7 days (Q3); the learn ratio; the suggestions of this run and how many of them are `critical` (upper and lower case do not matter); the number of entries in `tuningEventsDecided`; the trusted sources (`trusted`) and the number the policy asks for (`wanted`).

### One step

Each run goes up by one level at most, and never down. Hours are cut to whole ones first: 23.9 is 23. From level 2 on, `requests` must also be at least `2 * previous`.

| From | `requests` at least | Other conditions |
|---|---|---|
| 0 | 1 | |
| 1 | 1000 | 6 h |
| 2 | 10,000 | 24 h; or 18 h, learn ratio at least 0.1 and 25,000 requests |
| 3 | 50,000 | 72 h; or 48 h and learn ratio at least 0.3 |
| 4 | 1,000,000 | `trusted` at least `wanted + 2`, and: 168 h; or at most 1 critical suggestion and 120 h; or at most 1 critical suggestion, 72 h and at least 1 decision |
| 5 | 10,000,000 | `trusted` at least `wanted + 5`, and: 216 h; or at most 1 suggestion and 168 h; or at most 1 suggestion, 96 h and learn ratio above 0.5 |
| 6 | | stays |

After a step `previous` is `requests`. Without a step `previous` stays.

If the stored level is above 6 or is -1, it stays. A level below -1 becomes -1, and `previous` becomes `requests`. In all these cases the texts of the level are empty. Below 0 the recommendation is -1 and its texts are empty. Above 6 it is 1, `Keep Learning`, with the tooltip as in part 7.

### Recovery

If the level is 0, the hours are **more than** 6 and `requests` is **more than** 1000, the level is set directly. Here the hours are not cut. The first line that holds counts:

| Condition | Level | New `previous` |
|---|---|---|
| hours < 24 or requests < 10,000 | 2 | `requests` |
| hours < 72 or requests < 50,000 | 3 | `requests` |
| hours < 168 or requests < 1,000,000 or trusted < wanted + 2 | 4 | `web` |
| hours < 216 or requests < 10,000,000 or trusted < wanted + 5 | 5 | `web` |
| otherwise | 6 | `requests` |

`startupTime` in the statistics becomes the begin from Q4 then.

### Examples

| Level | Hours | Requests | Previous | Web | Ratio | Critical | Suggestions | Decisions | Trusted | Wanted | New level | New previous |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 0 | 0.5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 0 | 0.5 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 1 |
| 0 | 6.0 | 5000 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 5000 |
| 0 | 6.1 | 1000 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 1000 |
| 0 | 6.1 | 1001 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 1001 |
| 0 | 23.9 | 20000 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 20000 |
| 0 | 24.0 | 9999 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 9999 |
| 0 | 24.0 | 10000 | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 0 | 3 | 10000 |
| 0 | 72.0 | 50000 | 0 | 1234 | 0 | 0 | 0 | 0 | 0 | 0 | 4 | 1234 |
| 0 | 168.0 | 1000000 | 0 | 1234 | 0 | 0 | 0 | 0 | 1 | 0 | 4 | 1234 |
| 0 | 168.0 | 1000000 | 0 | 1234 | 0 | 0 | 0 | 0 | 2 | 0 | 5 | 1234 |
| 0 | 216.0 | 10000000 | 0 | 1234 | 0 | 0 | 0 | 0 | 8 | 3 | 6 | 10000000 |
| 1 | 5.9 | 1000 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 1 |
| 1 | 6.0 | 999 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 1 |
| 1 | 6.0 | 1000 | 900 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 1000 |
| 2 | 23.9 | 10000 | 1000 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 1000 |
| 2 | 24.0 | 10000 | 5000 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 3 | 10000 |
| 2 | 24.0 | 10000 | 5001 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 5001 |
| 2 | 24.0 | 9999 | 1000 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 1000 |
| 2 | 18.0 | 25000 | 1000 | 0 | 0.1 | 0 | 0 | 0 | 0 | 0 | 3 | 25000 |
| 2 | 18.0 | 24999 | 1000 | 0 | 0.1 | 0 | 0 | 0 | 0 | 0 | 2 | 1000 |
| 3 | 72.0 | 50000 | 10000 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 4 | 50000 |
| 3 | 72.0 | 49999 | 10000 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 3 | 10000 |
| 3 | 48.0 | 50000 | 10000 | 0 | 0.3 | 0 | 0 | 0 | 0 | 0 | 4 | 50000 |
| 3 | 47.9 | 50000 | 10000 | 0 | 0.3 | 0 | 0 | 0 | 0 | 0 | 3 | 10000 |
| 4 | 168.0 | 1000000 | 50000 | 0 | 0 | 5 | 5 | 0 | 2 | 0 | 5 | 1000000 |
| 4 | 168.0 | 1000000 | 50000 | 0 | 0 | 0 | 0 | 0 | 4 | 3 | 4 | 50000 |
| 4 | 167.9 | 1000000 | 50000 | 0 | 0 | 2 | 2 | 1 | 2 | 0 | 4 | 50000 |
| 4 | 120.0 | 1000000 | 50000 | 0 | 0 | 1 | 9 | 0 | 2 | 0 | 5 | 1000000 |
| 4 | 72.0 | 1000000 | 50000 | 0 | 0 | 1 | 9 | 1 | 2 | 0 | 5 | 1000000 |
| 4 | 72.0 | 1000000 | 50000 | 0 | 0 | 1 | 9 | 0 | 2 | 0 | 4 | 50000 |
| 5 | 216.0 | 10000000 | 1000000 | 0 | 0 | 3 | 9 | 0 | 5 | 0 | 6 | 10000000 |
| 5 | 168.0 | 10000000 | 1000000 | 0 | 0 | 0 | 1 | 0 | 5 | 0 | 6 | 10000000 |
| 5 | 168.0 | 10000000 | 1000000 | 0 | 0.6 | 0 | 2 | 0 | 5 | 0 | 5 | 1000000 |
| 5 | 96.0 | 10000000 | 1000000 | 0 | 0.5 | 0 | 1 | 0 | 5 | 0 | 5 | 1000000 |
| 5 | 96.0 | 10000000 | 1000000 | 0 | 0.51 | 0 | 1 | 0 | 5 | 0 | 6 | 10000000 |
| 6 | 999.0 | 99000000 | 10000000 | 0 | 1 | 0 | 0 | 0 | 9 | 0 | 6 | 10000000 |

**Rust:** `2 * previous` and `wanted + 2` are at most the largest number of 64 bits (`large-numbers`).

### Learn ratio

It comes from the file that the agent writes, see `confidence.data` in part 9:

`learned / (levels + 1)`, where `learned` is the number of values in `confidence_set` over all keys (length of `value.first`), and `levels` is the number of values in `confidence_levels` whose level is above 20. If the file is missing or cannot be read, the ratio is 0.

```json
{"confidence_set":[{"key":"q","value":{"first":["a","b"],"second":0}}],
 "confidence_levels":[{"key":"q","value":[{"key":"a","value":100},{"key":"b","value":100},{"key":"c","value":20.5},{"key":"d","value":20}]}]}
```

This is 2 / (3 + 1) = 0.5.

### Trusted sources

`trusted` is the sum over `sourcesIdentifiers`. In each value the first IPv4 address with an optional `/n` is searched, as the pattern `(?:\d+\.){3}\d+(/\d+)?` finds it, anywhere in the text.

| Value | Counts | Why |
|---|---|---|
| `192.0.2.1` | 1 | an address |
| `192.0.2.0/24` | 256 | `2^(32-n)` |
| `192.0.2.0/33` | 0 | `n` above 32 |
| `198.51.100.*` | 5 | no address, but `*` |
| `*.example.com` | 5 | `*` |
| `app.example.com` | 1 | anything else |
| `2001:db8::1` | 1 | anything else |

An `n` that is no 64-bit number counts 0. **Rust:** the sum is at most the largest number of 64 bits (`large-numbers`).

## 7 Texts

### Tooltip of the level

What is missing for the next level, joined with ` and `, in this order:

1. if `requests < R`: `at least {R - requests} additional HTTP requests`. `R` is the number of the table, from level 2 on the larger one of it and `2 * previous`;
2. if the hours (not cut) are below `H`: `{H - whole hours} additional learning hours`;
3. for the levels 4 and 5, if `trusted < wanted + S`: `configuration of at least {wanted + S - trusted} additional trusted sources`.

Level and `previous` are the new ones of this run.

| Level | R | H | S | Text with what is missing | Text if nothing is missing |
|---|---|---|---|---|---|
| 0 | | | | `At least one HTTP request is required` | |
| 1 | 1000 | 6 | | `To advance to the next level, {missing} are required` | `ready to proceed to primary school` |
| 2 | 10000 | 24 | | `To advance to the next level, {missing} are required` | `ready to proceed to high school` |
| 3 | 50000 | 72 | | `To graduate, {missing} are required` | `ready to graduate` |
| 4 | 1000000 | 168 | 2 | `To become a master, {missing} are required` | `ready to proceed to Master` |
| 5 | 10000000 | 216 | 5 | `To get your PhD, {missing} are required` | `ready to proceed to PhD` |
| 6 | | | | empty | |

Numbers are written without separators.

| Level | Hours | Requests | Previous | Trusted | Wanted | Text |
|---|---|---|---|---|---|---|
| 1 | 2.5 | 400 | 1 | 0 | 0 | `To advance to the next level, at least 600 additional HTTP requests and 4 additional learning hours are required` |
| 1 | 6.0 | 1000 | 1 | 0 | 0 | `ready to proceed to primary school` |
| 2 | 30.5 | 12000 | 10000 | 0 | 0 | `To advance to the next level, at least 8000 additional HTTP requests are required` |
| 3 | 71.9 | 100000 | 50000 | 0 | 0 | `To graduate, 1 additional learning hours are required` |
| 4 | 200.2 | 2000000 | 500 | 1 | 3 | `To become a master, configuration of at least 4 additional trusted sources are required` |
| 5 | 216.0 | 10000000 | 5000000 | 5 | 0 | `ready to proceed to PhD` |

### Recommendation

| Level | Suggestions | Recommendation | Name |
|---|---|---|---|
| 0 | any | 0 | `Send Traffic` |
| 1, 2, 3, above 6 | any | 1 | `Keep Learning` |
| 4, 5 | at least one `critical` | 2 | `Review Tuning Suggestions With Critical Severity` |
| 4, 5 | none `critical` | 3 | `Prevent Critical Severity` |
| 6 | at least one | 4 | `Review Tuning Suggestions` |
| 6 | none | 5 | `Prevent High Severity And Above` |

### Tooltip of the recommendation

First rule: if the level after this run is at least 4 and the stored `mitigationMode` is empty, the policy is asked for the asset. If it cannot be read or does not have the asset, the tooltip is text `P`, whatever the recommendation is. Otherwise the values of the policy are stored (part 9) and used here.

| Recommendation | Condition | Text |
|---|---|---|
| 0 | | `Verify agent installation` |
| 1 | | `The learning mechanism requires additional ` and then `HTTP requests`, `time` or `HTTP requests and time` |
| 2 | | `The learning mechanism generated critical tuning suggestions, review them and decide whether the events are malicious or benign` |
| 3 | mode is `Detect` | `The system is ready to prevent critical severity events. Please navigate to threat prevention tab and change the web attacks practice settings. We will recommend to prevent high severity events upon getting a PhD` |
| 3 | else, level of the practice is `Critical` | text `P`, then ` We will recommend to prevent high severity events upon getting a PhD` |
| 3 | else | text `P` |
| 4 | | `The learning mechanism generated tuning suggestions, review them and decide whether the events are malicious or benign` |
| 5 | mode is `Detect` or level of the practice is `Critical` | `The system is ready to prevent high and critical severity events. Please navigate to threat prevention tab and change the web attacks practice settings` |
| 5 | else | `Well done! The asset is protected and high and critical severity events will be blocked!` |

Text `P`: `Well done! The asset is protected and critical severity events will be blocked!`

For recommendation 1, `HTTP requests` is there if requests are missing for the next level. `time` is there if hours are missing, or if nothing is missing.

## 8 Decisions

`POST /api/v2/assets/{assetId}/tuning` decides about suggestions. There are three lists of events:

| List | Where |
|---|---|
| for the agent | file `decisions.data`, field `decisions` |
| open | `tuningEvents` in `attributes.data` |
| decided | `tuningEventsDecided` in `attributes.data` |

Before the first event, `decided` becomes the list for the agent, followed by the entries of `tuningEventsDecided` whose kind and title are not in it yet.

For each event of the request, in order:

1. If its `id` is not empty and is known, it gets the kind and title of the known event. First `decided` is searched, then `open`; the first match counts.
2. All entries with this kind and title are taken out of `decided` (`before`) and out of `open` (`suggestions`).
3. If both are empty, the event is skipped with a message in the log.
4. They are taken out of the list for the agent too. The new entry is a copy of the first one of `before`, or else of `suggestions`, with the decision of the request and `enforced` false. In the copy, lists that were `null` are `[]`.
5. If the decision is not `undecided`, the entry goes to the end of `decided` and of the list for the agent. Any text is a decision; the known ones are `benign`, `malicious`, `dismiss` and `override`.
6. If it is `undecided`, `suggestions` go to the end of `open` as they are. If there are none, the entry goes there.

If every event was skipped, nothing is written and the answer is 200. Otherwise all three lists are written, also if they are the same as before, in this order: the file for the agent, `tuningEvents`, `tuningEventsDecided`. The first error ends this with 500.

Lists that are written after a decision are `[]` if they are empty, not `null`.

Kinds are compared by bytes. When an event is read, a kind that differs only in upper and lower case becomes `source`, `url`, `parameterName` or `parameterValue`; `parametername` in an older file is `parameterName`.

In the examples `q high 1` is an event with the kind `parameterName`, the title `q`, the severity `high` and the ID `1`.

| Before: agent / open / decided | Request | After: agent / open / decided |
|---|---|---|
| none / `q high 1`, `q critical 2`, `r high 3` / none | 1 `benign`, 2 `benign` | `q high 1 benign` / `r high 3` / `q high 1 benign` |
| `q high 1 benign` / none / `q high 1 benign` | 1 `malicious` | `q high 1 malicious` / none / `q high 1 malicious` |
| `q high 1 benign`, `r high 2 benign` / none / the same | 1 `undecided` | `r high 2 benign` / `q high 1 undecided` / `r high 2 benign` |
| none / `q high 1`, `r high 3`, `q critical 2` / none | 1 `undecided` | none / `r high 3`, `q high 1`, `q critical 2` / none |
| `q high 1 benign`, `q critical 2 malicious` / none / the same | 1 `malicious` | `q high 1 malicious` / none / `q high 1 malicious` |
| `s high 9 benign` / `q high 1` / none | 1 `benign` | `s high 9 benign`, `q high 1 benign` / none / the same as for the agent |
| none / `q high 1` / none | 8 `benign`, with an unknown title | nothing is written |

In the first example the ID 2 is not known any more after the first event, so the kind and title in the request count. They match the entry of 1 in `decided`, which stays the base, and there is one decision for both severities. After taking it back there is one suggestion, until the next run finds both again. Several severities come back only if they are still in `open`, as in the fourth example.

`GET .../tuning/review` returns the merged list `decided` from above without the entries whose `enforced` is true.

**Rust:** a run and a decision for the same asset wait for each other (`one-run`).

## 9 Files

All files are in the storage, see `storage.md`. Requests over HTTP go to `http://{SHARED_STORAGE_HOST}/api/...` with the header `X-Tenant-Id`. If the tenant is empty, the header is `tenant`.

| File | Path | Content |
|---|---|---|
| attributes | `svc/{sha1 of the asset ID, hex in lower case}/attributes.data` | JSON. The same for all tenants |
| decisions | `{tenant}/{asset}/tuning/decisions.data`, and the same with `.plain` at the end | JSON |
| confidence | `{tenant}/{asset}/Indicators/Confidence/processed/confidence.data`, and the same with `.plain` | JSON or gzip |
| policy | the setting `policy.path` on the local disk | JSON |

The asset ID is taken literally: `a%2Fb` is not `a/b`. For HTTP it is encoded once as one part of a path. The tenant is put in as it is. `svc/322444d3bb52c341f429ca0454f292dc242f315b/attributes.data` belongs to the asset `Any`, `svc/0e684440356e4469d821b8821ba7235572a1298b/attributes.data` to `app.example.com`.

The tenant is the one of the request header for the routes. For a run it is the setting `query.tenant`.

### Reading `decisions` and `confidence`

First the name with `.plain`, then the one without. The second one is read if the first one is missing, empty, or neither JSON nor gzip. If the first one could be unpacked but has not the expected form, the second one is not read.

- If the bytes are valid JSON, they are the content. Otherwise they are read as gzip, with all members and all checks. **gzip that is cut off or has other bytes after it is an error here.** This differs from `learning.md`.
- For `confidence`, each `NaN` in the raw bytes is replaced by `-100` first, so before unpacking and not inside of gzip.
- For `decisions`: 404 for the name without `.plain` means that there are no decisions. Any other error is an error: for the routes a 500, for a run a message, and the run goes on without decisions.
- For `confidence`: any error means a learn ratio of 0.

### Writing `decisions`

`decisions.data` first, because the agent reads only this one, then `decisions.data.plain`. Both have the same JSON, not compressed: `{"decisions":[...]}`.

### `attributes.data`

The file has these fields, here with the values of an asset that has nothing yet:

```json
{"statistics":{"status":"","elapsedTime":"","totalRequests":0,"criticalRequests":0,"highRequests":0,"uniqueUrls":0,"uniqueSources":0,
  "startupTime":0,"legitimateRequests":0,"maliciousRequests":0,"readiness":0,"readinessDisplayName":"","readinessToolTip":"",
  "preLvlReqCount":0,"recommendation":0,"recommendationDisplayName":"","recommendationToolTip":"","mitigationMode":"",
  "mitigationLevel":"","requestsFromStart":0},
 "tuningEvents":null,"tuningEventsDecided":null,
 "trustedSourcesPolicy":{"minNumOfSources":0,"sourcesIdentifiers":null},
 "assetExceptions":{},"certInstallStatus":null,"upstreamStatus":null,
 "version":0,"mgmtId":"","applicationUrls":"","name":"","type":"","family":""}
```

- `sourcesIdentifiers` is a list of `{"value":"192.0.2.1"}`.
- `assetExceptions` is `{"exceptions":{"exception-1":{"lastHitEvent":"2026-12-25T10:00:00.000","hitCount":3,"sharedHitCount":5}}}`.
- `certInstallStatus` is an object of `{"profileId","certType","url","status","message"}` for each URL, `upstreamStatus` one of `{"agentID","status","message"}` for each agent. This service only keeps them.
- Every write reads the file, changes one part and writes all of it. If it is missing (404), it begins with the values above. Any other error while reading ends this write.
- Go writes only the fields it knows. **Rust:** unknown fields stay (`keep-fields`), at every depth.
- Names match without upper and lower case when reading.

| Part | Changes |
|---|---|
| statistics | all of `statistics` |
| suggestions | `tuningEvents` |
| decided | `tuningEventsDecided` |
| exceptions | all of `assetExceptions` |
| values of the policy | `trustedSourcesPolicy`, `name`, `applicationUrls`, `mgmtId`, `version`, `statistics.mitigationMode`, `statistics.mitigationLevel` |

### Policy

```json
{"waap":{"WAAP":{
 "WebApplicationSecurity":[{"assetId":"app.example.com","assetName":"app","applicationUrls":"http://app.example.com",
   "webAttackMitigationMode":"Prevent","webAttackMitigationSeverity":"High",
   "trustedSources":[{"minNumOfSources":3,"sourcesIdentifiers":[{"value":"192.0.2.1"}]}]}],
 "WebAPISecurity":[]}}}
```

- First all of `WebApplicationSecurity`, then all of `WebAPISecurity`. For an asset the first entry with its ID counts.
- Mode is `webAttackMitigationMode`, level of the practice is `webAttackMitigationSeverity`.
- Only the first entry of `trustedSources` counts. If there is none: 3 wanted sources and an empty list.
- `version` in the attributes is the time of reading in seconds since 1970.
- The file is read as JSON. If this fails, as with YAML, the policy cannot be read. Then `wanted` and `trusted` are 0 for assets without stored values, so the level goes up to `Graduate` and not further.

## 10 A run

A run starts with the schedule or with `POST /api/v2/process-table`.

Schedule: `scheduler.tuningInterval` is `24h`, which means each day at 00:00 UTC. For another interval the times are the multiples of it, counted from 0001-01-01T00:00:00 UTC. There is no run at the start. An error is only logged. It runs for all assets.

Steps:

1. Q1 (four times) and Q2, at the same time.
2. Q3, Q4 and Q5, at the same time.
3. Q6.
4. Make the suggestions (part 5) and write `tuningEvents`, for each chosen asset with a row in step 1.
5. Make and write the statistics, for each chosen asset with a row in Q3 or Q4. If the asset had no row in step 1, write `[]` to `tuningEvents`.
6. Q7.
7. Write `assetExceptions`, for each asset with a row in Q7, also for those that were not chosen.

An error in 1, 2 or 3 ends the run, and nothing is written. An error in 6 ends the run too, but 4 and 5 stay. A file that cannot be written gives a message, and the run goes on with the next one. If the table does not exist yet, step 1 fails.

An asset without any row keeps its file as it is. If all findings of an asset were dropped or are decided, `tuningEvents` becomes `null`; the route for suggestions returns `[]` for it.

`assets chosen`: the IDs of the request, or all if one of them is `*`.

**Rust:** at most one run at a time (`one-run`). Waiting for another one counts for the time of a request.

### Numbers for the statistics

For an asset with a row in Q3:

| | with a row in Q4 | without |
|---|---|---|
| begin | `start_time` | now minus `elapsed_hours` hours |
| `requests` | `number_of_requests` of Q5 | `number_of_requests` of Q3 |

An asset with a row in Q4 but not in Q3 has `start_time`, Q5, and 0 for the rest. Without a row in Q5, `requests` is 0 (`no-request-row`).

### Making the statistics

They begin with the stored statistics. If the file cannot be read, all values are empty. The suggestions, decisions and trusted sources are read from the file here too, so the suggestions are already the new ones.

| Field | Value |
|---|---|
| `startupTime` | the begin, if the stored one is at most 1577836800. Otherwise it stays, see also "Recovery" |
| `requestsFromStart` | `requests` |
| `uniqueUrls`, `uniqueSources` | Q3 |
| `elapsedTime` | `elapsed_hours` of Q3: `0h`, `23h`, from 24 on `1d 0h`, `2d 2h` |
| `totalRequests`, `criticalRequests`, `highRequests` | Q6, or 0 without a row |
| `maliciousRequests` | critical and high together |
| `legitimateRequests` | total without malicious. It can be negative |
| `status` | `ready` if `totalRequests` is above 50, else `notReady` |
| `readiness`, `preLvlReqCount` | part 6. The hours go from the begin above to now, not from the stored `startupTime` |
| `readinessDisplayName`, `readinessToolTip`, `recommendation`, `recommendationDisplayName`, `recommendationToolTip` | part 7 |
| `mitigationMode`, `mitigationLevel` | stay, or come from the policy, see the tooltip of the recommendation |

If the stored `minNumOfSources` is 0, the trusted sources of the policy are used for this run, when the stored level is at least 4 already before the step, and again after it with the new level, for the tooltip. If the policy cannot be read or does not have the asset, the number and the list both count as empty for this run, also if a list is stored. This alone writes nothing.

Example: an asset with nothing stored, `start_time` 1798192800 (2026-12-25T10:00:00 UTC), a run 100 h later, Q5 60000, Q3 with 1234 requests, 40 URLs, 12 sources and 99 hours, Q6 with 60000, 14 high and 0 critical, no suggestions, no policy that can be read:

```json
{"status":"ready","elapsedTime":"4d 3h","totalRequests":60000,"criticalRequests":0,"highRequests":14,"uniqueUrls":40,"uniqueSources":12,
 "startupTime":1798192800,"legitimateRequests":59986,"maliciousRequests":14,"readiness":4,"readinessDisplayName":"Graduate",
 "readinessToolTip":"To become a master, at least 940000 additional HTTP requests and 68 additional learning hours and configuration of at least 2 additional trusted sources are required",
 "preLvlReqCount":1234,"recommendation":3,"recommendationDisplayName":"Prevent Critical Severity",
 "recommendationToolTip":"Well done! The asset is protected and critical severity events will be blocked!",
 "mitigationMode":"","mitigationLevel":"","requestsFromStart":60000}
```

### Exceptions

For each row of Q7: `lastHitEvent` is `lasthitevent`, `hitCount` is `hitcountperasset`, `sharedHitCount` is `hitcountperexception`. The new object replaces the old one of the asset. An asset without a row keeps what it has.

## 11 Routes

| Method and path | Does |
|---|---|
| `POST /api/v1/agents/events` | stores an event |
| `POST /api/v1/agents/events/bulk` | stores several events |
| `GET /api/v2/assets/{assetId}/statistics` | statistics |
| `GET /api/v2/assets/{assetId}/tuning` | suggestions |
| `GET /api/v2/assets/{assetId}/tuning/review` | decided events |
| `POST /api/v2/assets/{assetId}/tuning` | decides |
| `GET /api/v2/assets/{assetId}/logs?id=` | logs of a suggestion as CSV |
| `POST /api/v2/process-table` | a run |
| `POST /api/update-policy-crd` | takes the values of the policy |
| `GET /configuration`, `GET /configuration/{key}` | settings, see part 12 |
| `GET /health/live`, `GET /health/ready` | see `http.md` |

The first path, `/api/update-policy-crd` and `/configuration` also work with one `/` at the end. The others do not.

Common to all:

- Answers have `Content-Type: application/json; charset=UTF-8`, also those with an empty body. The CSV has `text/csv`.
- Another path: 404, `text/plain; charset=utf-8`, body `404 page not found` and a line feed. A known path with another method: 405 with an empty body.
- `X-Tenant-Id` is optional, except for `/api/update-policy-crd`. There, and for all paths below it, a missing header gives the 400 before the 404 or 405.
- A request has 60 s. If the time is over before the handler has answered, the answer is the one of its error, mostly 500.
- An error is a JSON object. `code` is a text, `path` is the decoded path without the query, the time is UTC with milliseconds:

```json
{"timestamp":"2026-12-25T10:00:00.000Z","path":"/api/v2/assets/Any/tuning","code":"404","message":"Tuning events not found"}
```

**`{assetId}`** is one part of the path. An empty part is the asset with the empty ID. It is decoded as a value of a form: `%XX` is a byte, `+` is a space. **Rust:** exactly once, on the part as it was sent (`decode-once`). Go decodes a second time if the path was already in its normal form, which changes only IDs with `%`.

| Sent | Asset |
|---|---|
| `app.example.com%2Fshop` | `app.example.com/shop` |
| `app+1` | `app 1` |
| `app%2B1` | `app+1` |
| `app%25zz` | `app%zz`. Go decodes twice here and answers 400 with the message `Bad Request` |
| `app%zz` | none. The server answers before any route: 400 with the text `400 Bad Request`, see "Frame" in `http.md` |

**Rust:** a wrong encoding has one answer (`one-answer`). In Go the answer of the route follows the 400 with the message `Bad Request`, except for the logs.

A `/` at the end of the asset ID is removed once for `POST .../tuning` and `process-table`, not for the `GET` routes.

### Statistics

200, except for a wrong encoding of the asset ID. The body is `{"statistics":{...}}` with the object of the file, only with the fields that part 9 lists. If the file cannot be read for any reason:

```json
{"statistics":{"status":"notReady","elapsedTime":"","totalRequests":0,"criticalRequests":0,"highRequests":0,"uniqueUrls":0,"uniqueSources":0,
 "startupTime":0,"legitimateRequests":0,"maliciousRequests":0,"readiness":0,"readinessDisplayName":"No Data",
 "readinessToolTip":"At least one HTTP request is required","preLvlReqCount":0,"recommendation":0,
 "recommendationDisplayName":"Send Traffic","recommendationToolTip":"Verify agent installation","mitigationMode":"","mitigationLevel":"",
 "requestsFromStart":0}}
```

### Suggestions and review

| Case | `tuning` | `tuning/review` |
|---|---|---|
| there are events | 200 `{"tuningEvents":[...]}` | 200 `{"tuningEvents":[...]}` |
| the list is `null`, missing or empty | 200 `{"tuningEvents":[]}` | the same |
| `attributes.data` is missing | 404 `Tuning events not found` | 404 `Tuning events not found` |
| any other error with `attributes.data` | 500 `unexpected error` | 500 `unexpected error` |
| an error with `decisions.data`, except 404 | not read | 500 `unexpected error` |

An event has the fields of the example in part 5, in this order, and no others. A `metrics` or `attackTypes` that is `null` in the file is `null` in the answer.

### Decide

The body is a list of events. Only `id`, `eventType`, `eventTitle` and `decision` have an effect, but all known fields must have their kind: `metrics` is a list of `{"metric":text,"count":number}`, `attackTypes` a list of texts, `enforced` a boolean, `policyVersion` a number, the others are texts.

| Case | Answer |
|---|---|
| done, or nothing to change, or the body is `[]` or `null` | 200, empty |
| no JSON or a wrong kind | 500 `unexpected error handling parse request body` |
| the body cannot be read | 500 `unexpected error handling reading body` |
| an error of the storage, also a missing `attributes.data` | 500 `unexpected error` |

The files are read before the first event is looked at, so also for `[]`.

### Logs

| Case | Answer |
|---|---|
| no `id` or an empty one | 400 `missing tuning id parameter` |
| `id` is not in `tuningEvents`, or `attributes.data` is missing | 404 `tuning id not found` |
| the table does not exist | 404 `tuning id not found` |
| any other error | 500 `unexpected error` |
| found | 200, `text/csv` |

Decided events are not found here. The logs come from Q8 with the ID of the asset from the path.

The CSV: a line with the titles, then one line for each row, separated by `,`, each with a line feed at the end. `NULL` is `<nil>`. A value is in double quotes if it has `,`, `"`, a line feed or a carriage return, if it begins with white space, or if it is `\.`. In quotes, `"` is doubled, and nothing else is changed. An empty value has no quotes. If there are no rows, the body is one line feed, without the titles.

| Value | In the CSV |
|---|---|
| `a` | `a` |
| `a,b` | `"a,b"` |
| `say "x"` | `"say ""x"""` |
| ` a` | `" a"` |
| `a ` | `a ` |
| `NULL` of the database | `<nil>` |

### Run

The body is a list of `{"mgmtId":"Any","intelligenceId":"..."}`. `mgmtId` is the ID of the asset, `*` means all. `intelligenceId` is not used, but must be a text.

| Case | Answer |
|---|---|
| the run is done | 200, empty |
| `[]` or `null` | 400 `missing assets in request body` |
| no JSON or a wrong kind | 500 `unexpected error handling Unmarshal TuningTrigger body` |
| the body cannot be read | 500 `unexpected error handling reading TuningTrigger body` |
| the run ended with an error, or after 60 s | 500 `unexpected error while process table in TuningTrigger` |

The run is part of the request: the answer comes when it is done.

### Policy

`POST /api/update-policy-crd`, the body is not read.

| Case | Answer |
|---|---|
| no `X-Tenant-Id` | 400, the body is the text `missing tenant ID`, not JSON |
| the policy cannot be read | 500 `failed to update crd policy` |
| done | 200, empty |

The values of the policy (part 9) are written for each asset of it. If a file cannot be written, the others are still done; the answer is 500 only if it was the one of the last asset. A policy without assets gives 200. **Rust:** no data of other assets is deleted (`no-delete`). Go sends such requests, but our storage has no such method.

**Rust:** this route needs `OAS_LEARND_LEGACY_ROUTES=on`, which is the default.

## 12 Settings

A setting comes from the environment, or else has the default. The name is in upper case with `_` for `.`. An empty variable counts as not set.

| Key | Variable | Default |
|---|---|---|
| `shared_storage.host` | `SHARED_STORAGE_HOST` | none; needed unless the role `storage` is in the same process |
| `query.db.host` | `QUERY_DB_HOST` | `db` |
| `query.db.port` | `QUERY_DB_PORT` | `5432` |
| `query.db.user` | `QUERY_DB_USER` | `postgres` |
| `query.db.password` | `QUERY_DB_PASSWORD` | `pass` |
| `query.db.sslmode` | `QUERY_DB_SSLMODE` | `disable`. **Rust:** any other value ends the start (`start-checks`) |
| `query.tenant` | `QUERY_TENANT` | `d62213d2-7dda-4b14-9003-b0a407809f91`, the tenant of all agents with local management |
| `query.warningThreshold` | `QUERY_WARNINGTHRESHOLD` | `5m`. A slower query gives a message |
| `tuning.threshold.minEventsCount` | `TUNING_THRESHOLD_MINEVENTSCOUNT` | 50, an integer |
| `tuning.threshold.minRatio` | `TUNING_THRESHOLD_MINRATIO` | 10.0, a number. **Rust:** new as a variable (`other-settings`) |
| `scheduler.tuningInterval` | `SCHEDULER_TUNINGINTERVAL` | `24h`, more than 0 |
| `policy.path` | `POLICY_PATH` | `/etc/cp/conf/local_policy.yaml` |
| `server.port` | `SERVER_PORT` | 80 |
| `server.timeout` | `SERVER_TIMEOUT` | `60s`. **Rust:** the variable is `OAS_LEARND_TUNING_TIMEOUT`, see `http.md` |
| `log.level` | `LOG_LEVEL` | `info` |

A time is written as in Go: `90s`, `1h30m`, `24h`.

`GET /configuration` returns the settings as nested objects with keys in lower case. The value of each key whose name contains `password` is `***`. Keys that have no default, such as `shared_storage.host`, are not in it. With an empty environment:

```json
{"errors":{"code":108,"filepath":"configs/error-responses.json"},
 "etcd":{"dir":"waapTuning","hosts":"http://smartsync-server-svc","timeout":"10s"},
 "kuberneteslistener":{"period":"30s"},"log":{"level":"info"},"policy":{"path":"/etc/cp/conf/local_policy.yaml"},
 "query":{"db":{"host":"db","password":"***","port":"5432","sslmode":"disable","user":"postgres"},
  "schema":{"path":"configs/tableSchema.json"},"tenant":"d62213d2-7dda-4b14-9003-b0a407809f91","warningthreshold":"5m"},
 "rp":{"baseurl":"http://open-appsec-shared-storage-svc/api","policyurl":"http://policy"},
 "scheduler":{"taskinterval":"60m","tokenizerinterval":"24h","tuninginterval":"24h"},
 "schemavalidator":{"schemafilepath":"api/tuningAPISchema.json"},
 "server":{"configurationserver":"","port":80,"querytimeout":"10s","timeout":"60s"},
 "tracer":{"enabled":false,"host":"localhost:6831"},
 "tuning":{"filename":"tuning_decisions","threshold":{"mineventscount":50,"minratio":10}}}
```

A value from the environment is a text there: `SERVER_PORT=81` gives `"port":"81"`.

`GET /configuration/{key}` returns the value of one key as JSON, for example `"db"` for `query.db.host`. The key matches without upper and lower case. The known keys are those of the table, if they have a value, and those of the object above. A key with others below it returns the object with the defaults, also if the environment sets one of them. An unknown key is 404:

```json
{"messageId":"116-000","message":"Requested configuration key is not set","referenceId":"","severity":"High"}
```

**Rust:** `POST /configuration` is 405 (`read-only-configuration`).

## Limits

These are limits of our code. A limit is an error, never a shorter result.

| What | Limit | Then |
|---|---|---|
| body of an event or bulk, events in it, length of one text of a known field | 16 MiB, 1000, 1 MiB | 413 |
| elements of one list of a known field in an event | 10,000 | 413 |
| body of a decision or a run, entries in it | 8 MiB, 1000 | 413 |
| rows of one query, numbers of logs in one run | 100,000, 5 million | the run ends, as with an error of this query |
| one query, one run by schedule, one run by request | 5 min, 30 min, 60 s | the same |
| CSV | 100,000 rows, 64 MiB | 500 before the first byte |
| a file, unpacked | 256 MiB | as if it could not be read |

## Not ported

Kubernetes and the cloud: the policy and decisions from resources of a cluster, `GET /tenants/{tenantId}/tenant-report`, the patterns of parameters and URLs, the state of certificates and servers.
