//! Read-only checks. `judge` is pure so tests can feed it fixtures.
//! Nothing here changes a case, a site list, or the machine.

use std::process::Command;
use std::time::Duration;

use crate::case::Record;
use crate::http::{HttpClient, Request};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    pub name: String,
    pub status: String,
    pub detail: String,
    pub try_next: String,
}

#[derive(Clone, Debug)]
pub struct DoctorInput {
    pub curl_version: Result<String, String>,
    pub catalog_summary: Result<String, String>,
    pub case_ok: Option<Result<(), String>>,
    pub example_status: Option<Result<u16, String>>,
    pub record_errors: usize,
    pub record_waf: usize,
}

pub fn gather(
    catalog_summary: Result<String, String>,
    case_records: Option<Result<Vec<Record>, String>>,
    http: &dyn HttpClient,
    timeout: Duration,
    proxy: Option<&str>,
    user_agent: &str,
) -> DoctorInput {
    let curl_version = read_curl_version();
    let example_status = if curl_version.is_ok() {
        Some(fetch_example(http, timeout, proxy, user_agent))
    } else {
        None
    };
    let (case_ok, record_errors, record_waf) = match case_records {
        None => (None, 0, 0),
        Some(Ok(records)) => {
            let errors = records
                .iter()
                .filter(|r| r.module == "account" && r.status == "error")
                .count();
            let waf = records
                .iter()
                .filter(|r| r.module == "account" && r.status == "waf")
                .count();
            (Some(Ok(())), errors, waf)
        }
        Some(Err(err)) => (Some(Err(err)), 0, 0),
    };
    DoctorInput {
        curl_version,
        catalog_summary,
        case_ok,
        example_status,
        record_errors,
        record_waf,
    }
}

pub fn judge(input: &DoctorInput) -> Vec<Check> {
    let mut checks = Vec::new();
    match &input.curl_version {
        Ok(version) => checks.push(ok("curl", version)),
        Err(err) => checks.push(problem("curl", err, "Install curl and retry.")),
    }
    match &input.catalog_summary {
        Ok(summary) => checks.push(ok("site lists", summary)),
        Err(err) => checks.push(problem(
            "site lists",
            err,
            "Run from the birdlock repository, or set BIRDLOCK_DATA to the data directory.",
        )),
    }
    if let Some(case_ok) = &input.case_ok {
        match case_ok {
            Ok(()) => checks.push(ok("case", "case file and records can be read")),
            Err(err) => checks.push(problem(
                "case",
                err,
                "The message names the file. Fix that line, or start a new case.",
            )),
        }
    }
    if let Some(example) = &input.example_status {
        match example {
            Ok(code) if (200..300).contains(code) => {
                checks.push(ok("example.com", &format!("HTTP {code}")));
            }
            Ok(code) => checks.push(problem(
                "example.com",
                &format!("HTTP {code}"),
                "Check the network, or the TLS trust store.",
            )),
            Err(err) => checks.push(problem(
                "example.com",
                err,
                "Check the network, or the TLS trust store.",
            )),
        }
    }
    if let Some(Ok(())) = &input.case_ok {
        if input.record_errors == 0 {
            checks.push(ok("account errors", "no account errors in this case"));
        } else {
            checks.push(problem(
                "account errors",
                &count_phrase(input.record_errors, "account error", "account errors"),
                "Re-run the search with --verbose, or raise --timeout.",
            ));
        }
        if input.record_waf == 0 {
            checks.push(ok("block pages", "no block pages in this case"));
        } else {
            checks.push(problem(
                "block pages",
                &count_phrase(input.record_waf, "block page", "block pages"),
                "Those are block pages, not accounts.",
            ));
        }
    }
    checks
}

pub fn print_checks(checks: &[Check]) {
    for (i, check) in checks.iter().enumerate() {
        if i > 0 {
            println!();
        }
        let mark = if check.status == "ok" { "[+]" } else { "[!]" };
        println!("{mark} {}", check.name);
        if !check.detail.is_empty() {
            println!("    {}", check.detail);
        }
        if !check.try_next.is_empty() {
            println!("    try: {}", check.try_next);
        }
    }
}

pub fn to_records(checks: &[Check]) -> Vec<Record> {
    checks
        .iter()
        .map(|check| {
            let mut record = Record::new("doctor", &check.name, "check", &check.status);
            record.name = check.name.clone();
            record.detail = check.detail.clone();
            if !check.try_next.is_empty() {
                record.fields.push(("try".into(), check.try_next.clone()));
            }
            record
        })
        .collect()
}

fn read_curl_version() -> Result<String, String> {
    let out = Command::new("curl")
        .arg("--version")
        .output()
        .map_err(|e| format!("curl failed to start ({e}). Install curl and retry."))?;
    if !out.status.success() {
        return Err(format!("curl --version failed ({})", out.status));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text.lines().next().unwrap_or("").trim();
    if line.is_empty() {
        Ok("curl is installed".into())
    } else {
        Ok(line.to_string())
    }
}

fn fetch_example(
    http: &dyn HttpClient,
    timeout: Duration,
    proxy: Option<&str>,
    user_agent: &str,
) -> Result<u16, String> {
    let response = http.execute(&Request {
        method: "GET".into(),
        url: "https://example.com".into(),
        headers: Vec::new(),
        body: None,
        timeout,
        proxy: proxy.map(str::to_string),
        redirects: true,
        user_agent: user_agent.to_string(),
    })?;
    Ok(response.status)
}

fn ok(name: &str, detail: &str) -> Check {
    Check {
        name: name.to_string(),
        status: "ok".into(),
        detail: detail.to_string(),
        try_next: String::new(),
    }
}

fn problem(name: &str, detail: &str, try_next: &str) -> Check {
    Check {
        name: name.to_string(),
        status: "problem".into(),
        detail: detail.to_string(),
        try_next: try_next.to_string(),
    }
}

fn count_phrase(n: usize, singular: &str, plural: &str) -> String {
    if n == 1 {
        format!("1 {singular} in this case")
    } else {
        format!("{n} {plural} in this case")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn happy() -> DoctorInput {
        DoctorInput {
            curl_version: Ok("curl 8.7.1".into()),
            catalog_summary: Ok("user sites: 1, email sites: 1".into()),
            case_ok: Some(Ok(())),
            example_status: Some(Ok(200)),
            record_errors: 0,
            record_waf: 0,
        }
    }

    #[test]
    fn healthy_case_is_all_ok() {
        let checks = judge(&happy());
        assert!(checks.iter().all(|c| c.status == "ok"));
        assert!(checks.iter().all(|c| c.try_next.is_empty()));
        let names: Vec<_> = checks.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "curl",
                "site lists",
                "case",
                "example.com",
                "account errors",
                "block pages",
            ]
        );
    }

    #[test]
    fn missing_pieces_name_a_next_step() {
        let checks = judge(&DoctorInput {
            curl_version: Err("curl failed to start".into()),
            catalog_summary: Err("email list not found".into()),
            case_ok: None,
            example_status: None,
            record_errors: 0,
            record_waf: 0,
        });
        assert_eq!(checks.len(), 2);
        assert_eq!(checks[0].status, "problem");
        assert!(checks[0].try_next.contains("Install curl"));
        assert!(checks[1].try_next.contains("BIRDLOCK_DATA"));
        assert!(checks.iter().all(|c| c.name != "example.com"));
        assert!(checks.iter().all(|c| c.name != "account errors"));
    }

    #[test]
    fn network_errors_and_block_pages_are_separate() {
        let mut input = happy();
        input.example_status = Some(Err("tls handshake failed".into()));
        input.record_errors = 2;
        input.record_waf = 1;
        let checks = judge(&input);
        let example = checks.iter().find(|c| c.name == "example.com").unwrap();
        assert_eq!(example.status, "problem");
        assert!(example.try_next.contains("TLS"));
        let errors = checks.iter().find(|c| c.name == "account errors").unwrap();
        assert!(errors.detail.contains("2 account errors"));
        assert!(errors.try_next.contains("--timeout"));
        let blocks = checks.iter().find(|c| c.name == "block pages").unwrap();
        assert!(blocks.detail.contains("1 block page"));
        assert!(blocks.try_next.contains("block pages"));
    }

    #[test]
    fn a_broken_case_does_not_invent_error_counts() {
        let mut input = happy();
        input.case_ok = Some(Err("records.jsonl line 2: expected value".into()));
        input.record_errors = 9;
        input.record_waf = 9;
        let checks = judge(&input);
        assert!(checks
            .iter()
            .any(|c| c.name == "case" && c.status == "problem"));
        assert!(checks.iter().all(|c| c.name != "account errors"));
        assert!(checks.iter().all(|c| c.name != "block pages"));
    }

    #[test]
    fn records_keep_the_try_line() {
        let checks = judge(&DoctorInput {
            curl_version: Err("missing".into()),
            catalog_summary: Ok("lists loaded".into()),
            case_ok: None,
            example_status: None,
            record_errors: 0,
            record_waf: 0,
        });
        let rows = to_records(&checks);
        assert_eq!(rows[0].module, "doctor");
        assert_eq!(rows[0].subject, "curl");
        assert_eq!(rows[0].status, "problem");
        assert_eq!(rows[0].fields[0].0, "try");
        assert!(rows[1].fields.is_empty());
    }
}
