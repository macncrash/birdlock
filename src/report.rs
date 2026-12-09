//! Markdown report of one case. URLs are written as plain text.

use std::fs;
use std::path::{Path, PathBuf};

use crate::case::{Case, Record};

const UNCERTAIN: &[&str] = &["disputed", "waf", "error", "problem", "unknown"];

pub fn render(case: &Case, records: &[Record]) -> String {
    let mut out = String::new();
    line(&mut out, &format!("# {}", one_line(&case.name)));
    out.push('\n');
    line(&mut out, &format!("Subject: {}", one_line(&case.subject)));
    line(&mut out, &format!("Opened: {}", one_line(&case.opened)));
    line(&mut out, &format!("Records: {}", records.len()));
    out.push('\n');

    line(&mut out, "## Notes");
    out.push('\n');
    let notes: Vec<&Record> = records
        .iter()
        .filter(|r| r.module == "case" && r.kind == "note")
        .collect();
    if notes.is_empty() {
        line(&mut out, "No notes.");
    } else {
        for note in notes {
            line(
                &mut out,
                &format!("- {} {}", one_line(&note.time), one_line(&note.detail)),
            );
        }
    }
    out.push('\n');

    line(&mut out, "## Searches");
    out.push('\n');
    let runs = collect_runs(records);
    if runs.is_empty() {
        line(&mut out, "No account searches yet.");
        out.push('\n');
    } else {
        let mut keys = Vec::new();
        for run in &runs {
            let key = (run.subject.clone(), run.kind.clone());
            if !keys.contains(&key) {
                keys.push(key);
            }
        }
        for (subject, kind) in keys {
            line(
                &mut out,
                &format!("### {} ({})", one_line(&subject), one_line(&kind)),
            );
            out.push('\n');
            for run in runs
                .iter()
                .filter(|run| run.subject == subject && run.kind == kind)
            {
                if run.time.is_empty() {
                    line(&mut out, &one_line(&run.detail));
                } else if run.detail.is_empty() {
                    line(&mut out, &one_line(&run.time));
                } else {
                    line(
                        &mut out,
                        &format!("{}. {}", one_line(&run.time), one_line(&run.detail)),
                    );
                }
                out.push('\n');
                if run.found.is_empty() {
                    line(&mut out, "No accounts found in this search.");
                } else {
                    for (name, url) in &run.found {
                        let name = if name.is_empty() { "(unnamed)" } else { name };
                        line(
                            &mut out,
                            &format!("- {}  {}", one_line(name), one_line(url)),
                        );
                    }
                }
                out.push('\n');
            }
        }
    }

    line(&mut out, "## Pages");
    out.push('\n');
    let pages: Vec<&Record> = records
        .iter()
        .filter(|r| r.module == "page" && r.status == "fetched")
        .collect();
    if pages.is_empty() {
        line(&mut out, "No pages fetched.");
        out.push('\n');
    } else {
        for page in pages {
            let title = if page.name.is_empty() {
                "(no title)".to_string()
            } else {
                one_line(&page.name)
            };
            line(&mut out, &format!("### {title}"));
            out.push('\n');
            line(&mut out, &one_line(&page.url));
            if !page.subject.is_empty() && page.subject != page.url {
                line(
                    &mut out,
                    &format!("Fetched from {}", one_line(&page.subject)),
                );
            }
            if let Some(code) = page.http_status {
                line(&mut out, &format!("HTTP {code}"));
            }
            if !page.detail.is_empty() {
                out.push('\n');
                line(&mut out, &one_line(&page.detail));
            }
            if !page.fields.is_empty() {
                out.push('\n');
                for (key, value) in &page.fields {
                    line(
                        &mut out,
                        &format!("- {}: {}", one_line(key), one_line(value)),
                    );
                }
            }
            if !page.links.is_empty() {
                out.push('\n');
                line(&mut out, "Links:");
                for link in &page.links {
                    line(&mut out, &format!("- {}", one_line(link)));
                }
            }
            out.push('\n');
        }
    }

    line(&mut out, "## Needs another look");
    out.push('\n');
    let waiting: Vec<&Record> = records
        .iter()
        .filter(|r| UNCERTAIN.contains(&r.status.as_str()))
        .collect();
    if waiting.is_empty() {
        line(&mut out, "Nothing is waiting.");
    } else {
        for record in waiting {
            let mut text = format!("- {} {}", one_line(&record.time), one_line(&record.status));
            if !record.name.is_empty() {
                text.push(' ');
                text.push_str(&one_line(&record.name));
            }
            if !record.subject.is_empty() {
                text.push(' ');
                text.push_str(&one_line(&record.subject));
            }
            if !record.url.is_empty() && record.url != record.subject {
                text.push(' ');
                text.push_str(&one_line(&record.url));
            }
            line(&mut out, &text);
            if !record.detail.is_empty() {
                line(&mut out, &format!("  {}", one_line(&record.detail)));
            }
        }
    }
    out.push('\n');

    line(&mut out, "## Doctor");
    out.push('\n');
    let checks: Vec<&Record> = records.iter().filter(|r| r.module == "doctor").collect();
    if checks.is_empty() {
        line(&mut out, "Doctor has not been run for this case.");
    } else {
        for check in checks {
            let mark = if check.status == "ok" { "[+]" } else { "[!]" };
            let label = if check.subject.is_empty() {
                check.name.as_str()
            } else {
                check.subject.as_str()
            };
            line(&mut out, &format!("- {mark} {}", one_line(label)));
            if !check.detail.is_empty() {
                line(&mut out, &format!("  {}", one_line(&check.detail)));
            }
            if let Some(next) = check.fields.iter().find(|(key, _)| key == "try") {
                if !next.1.is_empty() {
                    line(&mut out, &format!("  try: {}", one_line(&next.1)));
                }
            }
        }
    }
    out.push('\n');
    out
}

pub fn write(case: &Case, records: &[Record], out: Option<&Path>) -> Result<PathBuf, String> {
    let path = match out {
        Some(path) => path.to_path_buf(),
        None => case.dir.join("report.md"),
    };
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("creating {}: {e}", parent.display()))?;
        }
    }
    let text = render(case, records);
    fs::write(&path, text).map_err(|e| format!("writing {}: {e}", path.display()))?;
    Ok(path)
}

struct Run {
    time: String,
    subject: String,
    kind: String,
    detail: String,
    found: Vec<(String, String)>,
}

fn collect_runs(records: &[Record]) -> Vec<Run> {
    let mut runs = Vec::new();
    for record in records {
        if record.module != "account" {
            continue;
        }
        if record.status == "summary" {
            runs.push(Run {
                time: record.time.clone(),
                subject: record.subject.clone(),
                kind: record.kind.clone(),
                detail: record.detail.clone(),
                found: Vec::new(),
            });
            continue;
        }
        if record.status != "found" {
            continue;
        }
        let hit = (record.name.clone(), record.url.clone());
        if let Some(run) = runs
            .iter_mut()
            .rev()
            .find(|run| run.subject == record.subject && run.kind == record.kind)
        {
            run.found.push(hit);
        } else {
            runs.push(Run {
                time: record.time.clone(),
                subject: record.subject.clone(),
                kind: record.kind.clone(),
                detail: String::new(),
                found: vec![hit],
            });
        }
    }
    runs
}

fn line(out: &mut String, text: &str) {
    out.push_str(text);
    out.push('\n');
}

fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use super::*;
    use crate::case::Record;

    fn at(module: &str, subject: &str, kind: &str, status: &str) -> Record {
        let mut record = Record::new(module, subject, kind, status);
        record.time = "2026-11-05T12:00:00Z".into();
        record
    }

    #[test]
    fn report_lists_found_accounts_and_holds_disputes() {
        let case = Case {
            dir: PathBuf::from("cases/jane"),
            name: "jane".into(),
            opened: "2026-11-05T11:00:00Z".into(),
            subject: "Jane Doe".into(),
        };
        let mut note = at("case", "Jane Doe", "note", "note");
        note.detail = "checked the public profile".into();
        let mut summary = at("account", "jane", "user", "summary");
        summary.detail =
            "1 found, 1 missing, 1 disputed, 0 illegal, 0 waf, 0 errors, 0 unknown across 3 sites"
                .into();
        let mut found = at("account", "jane", "user", "found");
        found.name = "GitHub".into();
        found.url = "https://github.com/jane".into();
        let mut disputed = at("account", "jane", "user", "disputed");
        disputed.name = "Example".into();
        disputed.url = "https://disputed.example/x".into();
        disputed.detail = "rules disagreed".into();
        let mut page = at("page", "https://github.com/jane", "url", "fetched");
        page.name = "Jane".into();
        page.url = "https://github.com/jane".into();
        page.detail = "A profile".into();
        page.http_status = Some(200);
        let mut check = at("doctor", "curl", "check", "ok");
        check.name = "curl".into();
        check.detail = "curl 8.7.1".into();

        let text = render(&case, &[note, summary, found, disputed, page, check]);
        let searches = text.find("## Searches").unwrap();
        let pages = text.find("## Pages").unwrap();
        let needs = text.find("## Needs another look").unwrap();
        let doctor = text.find("## Doctor").unwrap();
        assert!(text.find("## Notes").unwrap() < searches);
        assert!(searches < pages && pages < needs && needs < doctor);
        let found_at = text.find("https://github.com/jane").unwrap();
        let disputed_at = text.find("https://disputed.example/x").unwrap();
        assert!(found_at > searches && found_at < pages);
        assert!(disputed_at > needs);
        assert!(!text[searches..pages].contains("https://disputed.example/x"));
        assert!(text.contains("checked the public profile"));
        assert!(text.contains("Jane Doe"));
        assert!(text.contains("- [+] curl"));
        assert!(text.contains("curl 8.7.1"));
        assert!(!text.contains("]("));
        assert!(text.contains("rules disagreed"));
    }

    #[test]
    fn write_report_roundtrip() {
        let root = std::env::temp_dir().join(format!("birdlock-report-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let case = Case {
            dir: root.clone(),
            name: "jane".into(),
            opened: "2026-11-05T11:00:00Z".into(),
            subject: "jane".into(),
        };
        let path = write(&case, &[], None).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("# jane"));
        assert!(text.contains("No account searches yet."));
        let _ = fs::remove_dir_all(&root);
    }
}
