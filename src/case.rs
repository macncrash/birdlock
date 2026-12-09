//! A case is a directory. `case.json` names it. `records.jsonl` is the evidence.
//! Commands only append records. They do not rewrite history.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::json::{self, Value};
use crate::scan::{Hit, Status};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub time: String,
    pub module: String,
    pub subject: String,
    pub kind: String,
    pub status: String,
    pub name: String,
    pub url: String,
    pub detail: String,
    pub http_status: Option<u16>,
    pub category: String,
    pub sources: Vec<String>,
    pub links: Vec<String>,
    pub fields: Vec<(String, String)>,
}

impl Record {
    pub fn new(module: &str, subject: &str, kind: &str, status: &str) -> Self {
        Self {
            time: utc_now(),
            module: module.to_string(),
            subject: subject.to_string(),
            kind: kind.to_string(),
            status: status.to_string(),
            name: String::new(),
            url: String::new(),
            detail: String::new(),
            http_status: None,
            category: String::new(),
            sources: Vec::new(),
            links: Vec::new(),
            fields: Vec::new(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Case {
    pub dir: PathBuf,
    pub name: String,
    pub opened: String,
    pub subject: String,
}

pub fn cases_root() -> PathBuf {
    if let Ok(dir) = std::env::var("BIRDLOCK_CASES") {
        let dir = dir.trim();
        if !dir.is_empty() {
            return PathBuf::from(dir);
        }
    }
    PathBuf::from("cases")
}

pub fn valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_alphanumeric() || name.len() > 64 || name.contains("..") {
        return false;
    }
    name.chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

pub fn create(root: &Path, name: &str, subject: &str) -> Result<Case, String> {
    check_name(name)?;
    let dir = root.join(name);
    if dir.exists() {
        return Err(format!("case {name} already exists"));
    }
    fs::create_dir_all(&dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
    let case = Case {
        dir,
        name: name.to_string(),
        opened: utc_now(),
        subject: if subject.is_empty() {
            name.to_string()
        } else {
            subject.to_string()
        },
    };
    write_meta(&case)?;
    let _ = OpenOptions::new()
        .create(true)
        .append(true)
        .open(case.dir.join("records.jsonl"))
        .map_err(|e| format!("creating records: {e}"))?;
    Ok(case)
}

pub fn open(root: &Path, name: &str) -> Result<Case, String> {
    check_name(name)?;
    let dir = root.join(name);
    let text =
        fs::read_to_string(dir.join("case.json")).map_err(|_| format!("no case named {name}"))?;
    let value = json::parse(&text).map_err(|e| format!("case {name}: {e}"))?;
    let opened = value
        .get("opened")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let subject = value
        .get("subject")
        .and_then(Value::as_str)
        .unwrap_or(name)
        .to_string();
    Ok(Case {
        dir,
        name: name.to_string(),
        opened,
        subject,
    })
}

pub fn set_current(root: &Path, name: &str) -> Result<(), String> {
    let case = open(root, name)?;
    fs::create_dir_all(root).map_err(|e| format!("creating {}: {e}", root.display()))?;
    fs::write(root.join(".current"), format!("{}\n", case.name))
        .map_err(|e| format!("writing current case: {e}"))
}

pub fn current_name(root: &Path) -> Result<Option<String>, String> {
    let path = root.join(".current");
    if !path.exists() {
        return Ok(None);
    }
    let text = fs::read_to_string(&path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    let name = text.trim();
    if name.is_empty() {
        return Ok(None);
    }
    check_name(name)?;
    Ok(Some(name.to_string()))
}

pub fn list(root: &Path) -> Result<Vec<String>, String> {
    if !root.exists() {
        return Ok(Vec::new());
    }
    let mut names = Vec::new();
    let entries = fs::read_dir(root).map_err(|e| format!("reading {}: {e}", root.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') || !entry.path().join("case.json").is_file() {
            continue;
        }
        names.push(name);
    }
    names.sort();
    Ok(names)
}

pub fn append(case: &Case, record: &Record) -> Result<(), String> {
    let path = case.dir.join("records.jsonl");
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| format!("opening {}: {e}", path.display()))?;
    writeln!(file, "{}", json::stringify(&record_value(record)))
        .map_err(|e| format!("writing {}: {e}", path.display()))?;
    Ok(())
}

pub fn append_all(case: &Case, records: &[Record]) -> Result<(), String> {
    for record in records {
        append(case, record)?;
    }
    Ok(())
}

pub fn read_records(case: &Case) -> Result<Vec<Record>, String> {
    let path = case.dir.join("records.jsonl");
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(&path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let value =
            json::parse(line).map_err(|e| format!("{} line {}: {e}", path.display(), n + 1))?;
        out.push(
            record_from(&value).map_err(|e| format!("{} line {}: {e}", path.display(), n + 1))?,
        );
    }
    Ok(out)
}

/// One summary row, plus one row for each hit worth keeping.
/// Misses and illegal names stay in the summary counts so the file does not
/// grow by one line per site.
pub fn account_records(subject: &str, kind: &str, site_count: usize, hits: &[Hit]) -> Vec<Record> {
    let mut counts = [0usize; 7];
    for hit in hits {
        let idx = match hit.status {
            Status::Found => 0,
            Status::Missing => 1,
            Status::Disputed => 2,
            Status::Illegal => 3,
            Status::Waf => 4,
            Status::Error => 5,
            Status::Unknown => 6,
        };
        counts[idx] += 1;
    }
    let mut summary = Record::new("account", subject, kind, "summary");
    summary.detail = format!(
        "{} found, {} missing, {} disputed, {} illegal, {} waf, {} errors, {} unknown across {site_count} sites",
        counts[0], counts[1], counts[2], counts[3], counts[4], counts[5], counts[6]
    );
    let mut records = vec![summary];
    for hit in hits {
        if !matches!(
            hit.status,
            Status::Found | Status::Disputed | Status::Waf | Status::Error | Status::Unknown
        ) {
            continue;
        }
        let mut record = Record::new("account", subject, kind, hit.status.as_str());
        record.name = hit.name.clone();
        record.url = hit.url.clone();
        record.detail = hit.detail.clone().unwrap_or_default();
        record.http_status = hit.http_status;
        record.category = hit.category.clone();
        record.sources = hit.sources.clone();
        for (key, value) in &hit.meta {
            record.fields.push((key.clone(), value.clone()));
        }
        records.push(record);
    }
    records
}

pub fn found_urls(records: &[Record]) -> Vec<String> {
    let mut seen = Vec::new();
    for record in records {
        if record.module == "account" && record.status == "found" && is_web(&record.url) {
            push_unique(&mut seen, record.url.clone());
        }
    }
    seen
}

pub fn fetched_urls(records: &[Record]) -> Vec<String> {
    let mut seen = Vec::new();
    for record in records {
        if record.module != "page" {
            continue;
        }
        if is_web(&record.subject) {
            push_unique(&mut seen, record.subject.clone());
        }
        if is_web(&record.url) {
            push_unique(&mut seen, record.url.clone());
        }
    }
    seen
}

fn push_unique(out: &mut Vec<String>, value: String) {
    if !out.iter().any(|item| item == &value) {
        out.push(value);
    }
}

fn is_web(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    lower.starts_with("https://") || lower.starts_with("http://")
}

fn check_name(name: &str) -> Result<(), String> {
    if valid_name(name) {
        Ok(())
    } else {
        Err(format!(
            "case name {name:?} must start with a letter or digit and use only letters, digits, '.', '_' and '-'"
        ))
    }
}

fn write_meta(case: &Case) -> Result<(), String> {
    let value = Value::Object(vec![
        ("name".into(), Value::String(case.name.clone())),
        ("opened".into(), Value::String(case.opened.clone())),
        ("subject".into(), Value::String(case.subject.clone())),
    ]);
    let path = case.dir.join("case.json");
    fs::write(&path, format!("{}\n", json::stringify(&value)))
        .map_err(|e| format!("writing {}: {e}", path.display()))
}

fn record_value(record: &Record) -> Value {
    let sources = Value::Array(record.sources.iter().cloned().map(Value::String).collect());
    let links = Value::Array(record.links.iter().cloned().map(Value::String).collect());
    let fields = Value::Object(
        record
            .fields
            .iter()
            .map(|(k, v)| (k.clone(), Value::String(v.clone())))
            .collect(),
    );
    let http = match record.http_status {
        Some(code) => Value::Number(code.to_string()),
        None => Value::Null,
    };
    Value::Object(vec![
        ("time".into(), Value::String(record.time.clone())),
        ("module".into(), Value::String(record.module.clone())),
        ("subject".into(), Value::String(record.subject.clone())),
        ("kind".into(), Value::String(record.kind.clone())),
        ("status".into(), Value::String(record.status.clone())),
        ("name".into(), Value::String(record.name.clone())),
        ("url".into(), Value::String(record.url.clone())),
        ("detail".into(), Value::String(record.detail.clone())),
        ("http_status".into(), http),
        ("category".into(), Value::String(record.category.clone())),
        ("sources".into(), sources),
        ("links".into(), links),
        ("fields".into(), fields),
    ])
}

fn record_from(value: &Value) -> Result<Record, String> {
    if value.as_object().is_none() {
        return Err("record is not an object".into());
    }
    let text = |key| {
        value
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let list = |key| -> Vec<String> {
        value
            .get(key)
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default()
    };
    let fields = value
        .get("fields")
        .and_then(Value::as_object)
        .map(|pairs| {
            pairs
                .iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default();
    Ok(Record {
        time: text("time"),
        module: text("module"),
        subject: text("subject"),
        kind: text("kind"),
        status: text("status"),
        name: text("name"),
        url: text("url"),
        detail: text("detail"),
        http_status: value
            .get("http_status")
            .and_then(Value::as_i64)
            .and_then(|n| {
                if (0..=65535).contains(&n) {
                    Some(n as u16)
                } else {
                    None
                }
            }),
        category: text("category"),
        sources: list("sources"),
        links: list("links"),
        fields,
    })
}

pub fn utc_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_unix(secs)
}

pub fn format_unix(secs: u64) -> String {
    let days = (secs / 86400) as i64;
    let tod = secs % 86400;
    let (y, m, d) = civil_from_days(days);
    let hh = tod / 3600;
    let mm = (tod % 3600) / 60;
    let ss = tod % 60;
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Write;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;
    use crate::scan::{Hit, Status};

    #[test]
    fn unix_epoch_and_a_known_instant() {
        assert_eq!(format_unix(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix(1700000000), "2023-11-14T22:13:20Z");
    }

    #[test]
    fn case_roundtrip_and_bad_names() {
        let root = std::env::temp_dir().join(format!(
            "birdlock-case-{}-{}",
            std::process::id(),
            format_unix(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos() as u64
            )
            .replace(':', "")
        ));
        let _ = fs::remove_dir_all(&root);
        assert!(valid_name("jane"));
        assert!(!valid_name("../jane"));
        assert!(!valid_name(".hidden"));
        let case = create(&root, "jane", "Jane Doe").unwrap();
        set_current(&root, "jane").unwrap();
        assert_eq!(current_name(&root).unwrap().as_deref(), Some("jane"));
        let mut note = Record::new("case", "jane", "note", "note");
        note.detail = "checked the public github profile".into();
        append(&case, &note).unwrap();
        let hits = vec![Hit {
            account: "jane".into(),
            kind: "user".into(),
            name: "GitHub".into(),
            url: "https://github.com/jane".into(),
            status: Status::Found,
            category: "coding".into(),
            sources: vec!["wmn".into()],
            http_status: Some(200),
            detail: None,
            meta: vec![],
        }];
        append_all(&case, &account_records("jane", "user", 3, &hits)).unwrap();
        let loaded = open(&root, "jane").unwrap();
        assert_eq!(loaded.subject, "Jane Doe");
        let records = read_records(&loaded).unwrap();
        assert_eq!(records.len(), 3);
        assert_eq!(records[0].detail, "checked the public github profile");
        assert_eq!(
            found_urls(&records),
            vec!["https://github.com/jane".to_string()]
        );
        assert!(create(&root, "jane", "").is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn bad_record_line_names_the_line() {
        let root = std::env::temp_dir().join(format!("birdlock-bad-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let case = create(&root, "jane", "").unwrap();
        let mut note = Record::new("case", "jane", "note", "note");
        note.detail = "ok".into();
        append(&case, &note).unwrap();
        let path = case.dir.join("records.jsonl");
        let mut file = fs::OpenOptions::new().append(true).open(&path).unwrap();
        writeln!(file, "{{").unwrap();
        let err = read_records(&case).unwrap_err();
        assert!(err.contains("line 2"), "{err}");
        let _ = fs::remove_dir_all(&root);
    }
}
