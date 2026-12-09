//! Search a Maigret database. One identity can discover further identities.

use std::collections::{HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use crate::extract;
use crate::http::{HttpClient, Request, Response};
use crate::maigret_check::{self, Claim, Probe};
use crate::maigret_db::{MaigretDb, MaigretSite, Select};
use crate::ops::{self, Cookie};

/// Identities discovered from pages. Original roots do not count toward this.
const MAX_EXTRA: usize = 32;

const FIREFOX_UA: &str =
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:128.0) Gecko/20100101 Firefox/128.0";

#[derive(Clone, Debug)]
pub struct ScanOptions {
    pub timeout: Duration,
    pub jobs: usize,
    pub proxy: Option<String>,
    pub user_agent: String,
    pub top: Option<usize>,
    pub tags: Vec<String>,
    pub excluded_tags: Vec<String>,
    pub names: Vec<String>,
    pub include_disabled: bool,
    pub parsing: bool,
    pub recurse: bool,
    pub cookies: Vec<Cookie>,
    pub dump_dir: Option<PathBuf>,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(30),
            jobs: 20,
            proxy: None,
            user_agent: String::new(),
            top: Some(500),
            tags: Vec::new(),
            excluded_tags: Vec::new(),
            names: Vec::new(),
            include_disabled: false,
            parsing: true,
            recurse: true,
            cookies: Vec::new(),
            dump_dir: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct AccountHit {
    pub username: String,
    pub id_type: String,
    pub site: String,
    pub url: String,
    pub status: Claim,
    pub error: Option<String>,
    pub http_status: Option<u16>,
    pub tags: Vec<String>,
    pub rank: i64,
    pub ids: Vec<(String, String)>,
    pub similar: bool,
}

/// `roots` are `(value, id_type)`. Already-seen values are not searched twice.
pub fn search(db: &MaigretDb, roots: &[(String, String)], opts: &ScanOptions) -> Vec<AccountHit> {
    let http = crate::http::CurlClient;
    search_with(roots, opts, &http, |id_type| {
        db.select(&Select {
            top: opts.top,
            tags: opts.tags.clone(),
            excluded_tags: opts.excluded_tags.clone(),
            names: opts.names.clone(),
            include_disabled: opts.include_disabled,
            id_type: id_type.to_string(),
        })
    })
}

fn search_with<F>(
    roots: &[(String, String)],
    opts: &ScanOptions,
    http: &dyn HttpClient,
    mut pick: F,
) -> Vec<AccountHit>
where
    F: FnMut(&str) -> Vec<MaigretSite>,
{
    let ua = resolved_ua(opts);
    let mut pending = VecDeque::new();
    let mut scheduled = HashSet::new();
    for (value, id_type) in roots {
        if !root_ok(value) {
            continue;
        }
        if scheduled.insert(value.to_lowercase()) {
            pending.push_back((value.clone(), id_type.clone()));
        }
    }

    let mut extra = 0usize;
    let mut hits = Vec::new();
    while let Some((value, id_type)) = pending.pop_front() {
        let sites = pick(&id_type);
        for item in check_all(&sites, &value, &id_type, opts, http, &ua) {
            let Checked { hit, found } = item;
            if opts.recurse {
                push_discovered(&mut pending, &mut scheduled, &mut extra, found);
            }
            hits.push(hit);
        }
    }
    hits
}

fn root_ok(value: &str) -> bool {
    !value.is_empty() && value.len() <= 256 && !value.contains('#')
}

fn push_discovered(
    pending: &mut VecDeque<(String, String)>,
    scheduled: &mut HashSet<String>,
    extra: &mut usize,
    found: Vec<(String, String)>,
) {
    for (value, id_type) in found {
        if *extra >= MAX_EXTRA {
            break;
        }
        if !root_ok(&value) {
            continue;
        }
        if !scheduled.insert(value.to_lowercase()) {
            continue;
        }
        pending.push_back((value, id_type));
        *extra += 1;
    }
}

struct Checked {
    hit: AccountHit,
    found: Vec<(String, String)>,
}

fn check_all(
    sites: &[MaigretSite],
    username: &str,
    id_type: &str,
    opts: &ScanOptions,
    http: &dyn HttpClient,
    ua: &str,
) -> Vec<Checked> {
    if sites.is_empty() {
        return Vec::new();
    }
    let next = AtomicUsize::new(0);
    let next = &next;
    let (tx, rx) = mpsc::channel();
    let jobs = opts.jobs.max(1).min(64).min(sites.len());
    thread::scope(|scope| {
        for _ in 0..jobs {
            let tx = tx.clone();
            scope.spawn(move || loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= sites.len() {
                    break;
                }
                let checked = check_site(&sites[i], username, id_type, opts, http, ua);
                let _ = tx.send(checked);
            });
        }
        drop(tx);
        let mut out = Vec::with_capacity(sites.len());
        while let Ok(checked) = rx.recv() {
            out.push(checked);
        }
        out
    })
}

fn check_site(
    site: &MaigretSite,
    username: &str,
    id_type: &str,
    opts: &ScanOptions,
    http: &dyn HttpClient,
    ua: &str,
) -> Checked {
    if !maigret_check::username_ok(site, username) {
        return Checked {
            hit: make_hit(
                username,
                id_type,
                site,
                String::new(),
                Claim::Illegal,
                None,
                None,
                Vec::new(),
            ),
            found: Vec::new(),
        };
    }

    let probe = maigret_check::probe(site, username, ua);
    let headers = request_headers(&probe, opts, ua);
    let request = build_request(&probe, headers.clone(), opts, ua);
    let first = match http.execute(&request) {
        Ok(response) => response,
        Err(err) => {
            return Checked {
                hit: make_hit(
                    username,
                    id_type,
                    site,
                    probe.display_url,
                    Claim::Unknown,
                    Some(err),
                    None,
                    Vec::new(),
                ),
                found: Vec::new(),
            };
        }
    };

    let (response, activation_error) =
        match activate_retry(site, &probe, &headers, first, http, opts, ua) {
            Ok(pair) => pair,
            Err(err) => {
                return Checked {
                    hit: make_hit(
                        username,
                        id_type,
                        site,
                        probe.display_url,
                        Claim::Unknown,
                        Some(err),
                        None,
                        Vec::new(),
                    ),
                    found: Vec::new(),
                };
            }
        };

    let text = response.text();
    let verdict = maigret_check::judge(&filled_markers(site, username), response.status, &text);
    let mut error = verdict.error;
    if verdict.status == Claim::Unknown {
        if let Some(err) = activation_error {
            error = Some(err);
        }
    }

    let (ids, found) = collected(opts, verdict.status, &text);
    if verdict.status == Claim::Claimed {
        if let Some(dir) = &opts.dump_dir {
            dump_body(dir, &site.name, &response.body);
        }
    }
    Checked {
        hit: make_hit(
            username,
            id_type,
            site,
            probe.display_url,
            verdict.status,
            error,
            Some(response.status),
            ids,
        ),
        found,
    }
}

fn activate_retry(
    site: &MaigretSite,
    probe: &Probe,
    headers: &[(String, String)],
    first: Response,
    http: &dyn HttpClient,
    opts: &ScanOptions,
    ua: &str,
) -> Result<(Response, Option<String>), String> {
    let Some(act) = site.activation.as_ref() else {
        return Ok((first, None));
    };
    if act.method.is_empty() || !act.marks.iter().any(|mark| first.text().contains(mark)) {
        return Ok((first, None));
    }
    match ops::activate(
        &act.method,
        &probe.url,
        headers,
        &act.raw,
        http,
        opts.timeout,
    ) {
        Err(err) => Ok((first, Some(err))),
        Ok(extra) => {
            // Returned headers replace the same names on the probe request.
            let merged = merge_headers(headers, &extra);
            let response = http.execute(&build_request(probe, merged, opts, ua))?;
            Ok((response, None))
        }
    }
}

fn collected(
    opts: &ScanOptions,
    status: Claim,
    body: &str,
) -> (Vec<(String, String)>, Vec<(String, String)>) {
    if status != Claim::Claimed || !(opts.parsing || opts.recurse) {
        return (Vec::new(), Vec::new());
    }
    let fields = extract::extract(body);
    let found = if opts.recurse {
        // recurse_targets is (id_type, value); the queue stores (value, id_type).
        extract::recurse_targets(&fields)
            .into_iter()
            .map(|(id_type, value)| (value, id_type))
            .collect()
    } else {
        Vec::new()
    };
    let ids = if opts.parsing { fields } else { Vec::new() };
    (ids, found)
}

fn request_headers(probe: &Probe, opts: &ScanOptions, ua: &str) -> Vec<(String, String)> {
    let mut headers = probe.headers.clone();
    if let Some(cookie) = ops::cookie_header(&opts.cookies, &probe.url) {
        set_header(&mut headers, "Cookie", cookie);
    }
    if !headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
    {
        headers.push(("User-Agent".to_string(), ua.to_string()));
    }
    headers
}

fn set_header(headers: &mut Vec<(String, String)>, name: &str, value: String) {
    if let Some(slot) = headers
        .iter_mut()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
    {
        slot.0 = name.to_string();
        slot.1 = value;
    } else {
        headers.push((name.to_string(), value));
    }
}

fn merge_headers(base: &[(String, String)], overlay: &[(String, String)]) -> Vec<(String, String)> {
    let mut headers = base.to_vec();
    for (name, value) in overlay {
        set_header(&mut headers, name, value.clone());
    }
    headers
}

fn build_request(
    probe: &Probe,
    headers: Vec<(String, String)>,
    opts: &ScanOptions,
    ua: &str,
) -> Request {
    let user_agent = headers
        .iter()
        .rev()
        .find(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
        .map(|(_, value)| value.clone())
        .unwrap_or_else(|| ua.to_string());
    Request {
        method: probe.method.clone(),
        url: probe.url.clone(),
        headers,
        body: probe.body.clone().map(String::into_bytes),
        timeout: opts.timeout,
        proxy: opts.proxy.clone(),
        redirects: probe.follow_redirects,
        user_agent,
    }
}

fn resolved_ua(opts: &ScanOptions) -> String {
    if opts.user_agent.is_empty() {
        FIREFOX_UA.to_string()
    } else {
        opts.user_agent.clone()
    }
}

/// `{username}` in presence and absence markers is the account being checked.
/// `judge` otherwise treats that placeholder as any non-empty span.
fn filled_markers(site: &MaigretSite, username: &str) -> MaigretSite {
    let mut site = site.clone();
    for flag in site.presence.iter_mut().chain(site.absence.iter_mut()) {
        if flag.contains("{username}") {
            *flag = flag.replace("{username}", username);
        }
    }
    site
}

fn make_hit(
    username: &str,
    id_type: &str,
    site: &MaigretSite,
    url: String,
    status: Claim,
    error: Option<String>,
    http_status: Option<u16>,
    ids: Vec<(String, String)>,
) -> AccountHit {
    AccountHit {
        username: username.to_string(),
        id_type: id_type.to_string(),
        site: site.name.clone(),
        url,
        status,
        error,
        http_status,
        tags: site.tags.clone(),
        rank: site.rank,
        ids,
        similar: site.similar,
    }
}

fn sanitize_site(name: &str) -> String {
    let out: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() {
        "site".to_string()
    } else {
        out
    }
}

fn dump_body(dir: &Path, site_name: &str, body: &[u8]) {
    let _ = fs::create_dir_all(dir);
    let path = dir.join(format!("{}.html", sanitize_site(site_name)));
    let _ = fs::write(path, body);
}

#[cfg(test)]
mod tests {
    use std::collections::{HashSet, VecDeque};
    use std::sync::Mutex;
    use std::time::Duration;

    use super::*;
    use crate::http::{HttpClient, Request, Response};
    use crate::json::Value;
    use crate::maigret_check::{self, Claim};
    use crate::maigret_db::{Activation, MaigretDb, MaigretSite};
    use crate::ops::{self, Cookie};

    #[derive(Clone)]
    struct Seen {
        url: String,
        method: String,
        headers: Vec<(String, String)>,
        user_agent: String,
        timeout: Duration,
        proxy: Option<String>,
    }

    struct Fake {
        log: Mutex<Vec<Seen>>,
        result: Result<Vec<u8>, String>,
        status: u16,
    }

    impl Fake {
        fn ok(body: &[u8]) -> Self {
            Self {
                log: Mutex::new(Vec::new()),
                result: Ok(body.to_vec()),
                status: 200,
            }
        }

        fn fail(msg: &str) -> Self {
            Self {
                log: Mutex::new(Vec::new()),
                result: Err(msg.to_string()),
                status: 0,
            }
        }

        fn seen(&self) -> Vec<Seen> {
            self.log.lock().unwrap().clone()
        }
    }

    impl HttpClient for Fake {
        fn execute(&self, request: &Request) -> Result<Response, String> {
            self.log.lock().unwrap().push(Seen {
                url: request.url.clone(),
                method: request.method.clone(),
                headers: request.headers.clone(),
                user_agent: request.user_agent.clone(),
                timeout: request.timeout,
                proxy: request.proxy.clone(),
            });
            match &self.result {
                Ok(body) => Ok(Response {
                    status: self.status,
                    final_url: request.url.clone(),
                    headers: Vec::new(),
                    cookies: Vec::new(),
                    body: body.clone(),
                }),
                Err(msg) => Err(msg.clone()),
            }
        }
    }

    fn sample(name: &str, url: &str) -> MaigretSite {
        MaigretSite {
            name: name.to_string(),
            url_main: "https://example.test".to_string(),
            url: url.to_string(),
            url_probe: None,
            url_subpath: String::new(),
            check_type: "message".to_string(),
            presence: vec!["CLAIMED-OK".to_string()],
            absence: vec!["ABSENT-NO".to_string()],
            regex_check: None,
            headers: vec![("Accept".to_string(), "text/html".to_string())],
            errors: Vec::new(),
            tags: vec!["test".to_string()],
            rank: 1,
            disabled: false,
            ignore403: false,
            id_type: "username".to_string(),
            method: "GET".to_string(),
            payload: Vec::new(),
            head_only: false,
            get_params: Vec::new(),
            protection: Vec::new(),
            activation: None,
            similar: false,
            protocol: String::new(),
            engine: None,
            source: None,
        }
    }

    #[test]
    fn records_probe_url_and_one_hit_per_site() {
        let mut sites = vec![
            sample("Alpha", "https://alpha.example/alice"),
            sample("Beta", "https://beta.example/alice"),
            sample("Gamma", "https://gamma.example/alice"),
        ];
        sites[1].similar = true;
        sites[2].name = "Git Hub".into();
        let body = "CLAIMED-OK";
        let client = Fake::ok(body.as_bytes());
        let dump = std::env::temp_dir().join(format!(
            "birdlock-maigret-dump-{}-{}",
            std::process::id(),
            "records"
        ));
        let _ = std::fs::remove_dir_all(&dump);
        let opts = ScanOptions {
            jobs: 100,
            timeout: Duration::from_secs(9),
            proxy: Some("http://127.0.0.1:9".into()),
            user_agent: String::new(),
            parsing: true,
            recurse: true,
            cookies: vec![Cookie {
                domain: ".example".into(),
                name: "session".into(),
                value: "abc".into(),
                path: "/".into(),
                secure: false,
            }],
            dump_dir: Some(dump.clone()),
            ..ScanOptions::default()
        };
        let hits = search_with(
            &[("alice".into(), "username".into())],
            &opts,
            &client,
            |_| sites.clone(),
        );
        assert_eq!(hits.len(), sites.len());
        let seen = client.seen();
        let ua = FIREFOX_UA;
        let mut expected = Vec::new();
        for site in &sites {
            let hit = hits.iter().find(|hit| hit.site == site.name).unwrap();
            assert_eq!(hit.username, "alice");
            assert_eq!(hit.id_type, "username");
            assert_eq!(hit.rank, 1);
            assert_eq!(hit.tags, site.tags);
            assert_eq!(hit.similar, site.similar);
            if maigret_check::username_ok(site, "alice") {
                let probe = maigret_check::probe(site, "alice", ua);
                expected.push(probe.url.clone());
                assert_eq!(hit.url, probe.display_url);
                assert_eq!(hit.http_status, Some(200));
                let verdict = maigret_check::judge(site, 200, body);
                assert_eq!(hit.status, verdict.status);
                assert_eq!(hit.error, verdict.error);
                assert_eq!(hit.status, Claim::Claimed);
                if crate::extract::extract(body).is_empty() {
                    assert!(hit.ids.is_empty());
                }
                let dumped =
                    std::fs::read(dump.join(format!("{}.html", sanitize_site(&site.name))))
                        .unwrap();
                assert_eq!(dumped, body.as_bytes());
            } else {
                assert_eq!(hit.status, Claim::Illegal);
                assert!(hit.url.is_empty());
                assert!(hit.http_status.is_none());
            }
        }
        let mut got: Vec<String> = seen.iter().map(|item| item.url.clone()).collect();
        expected.sort();
        got.sort();
        assert_eq!(got, expected);
        for item in &seen {
            assert_eq!(item.user_agent, ua);
            assert_eq!(item.timeout, opts.timeout);
            assert_eq!(item.proxy, opts.proxy);
            assert!(item
                .headers
                .iter()
                .any(|(name, value)| name.eq_ignore_ascii_case("user-agent") && value == ua));
            assert!(item
                .headers
                .iter()
                .any(|(name, value)| name == "Accept" && value == "text/html"));
            if let Some(cookie) = ops::cookie_header(&opts.cookies, &item.url) {
                assert!(item
                    .headers
                    .iter()
                    .any(|(name, value)| name.eq_ignore_ascii_case("cookie") && value == &cookie));
            }
        }
        let _ = std::fs::remove_dir_all(&dump);
    }

    #[test]
    fn transport_error_is_unknown() {
        let sites = vec![
            sample("Alpha", "https://alpha.example/alice"),
            sample("Beta", "https://beta.example/alice"),
        ];
        let client = Fake::fail("connection refused");
        let opts = ScanOptions {
            jobs: 4,
            user_agent: "BirdlockTest/1.0".into(),
            ..ScanOptions::default()
        };
        let hits = search_with(
            &[("alice".into(), "username".into())],
            &opts,
            &client,
            |_| sites.clone(),
        );
        assert_eq!(hits.len(), sites.len());
        assert!(maigret_check::username_ok(&sites[0], "alice"));
        for hit in &hits {
            assert_eq!(hit.status, Claim::Unknown);
            assert_eq!(hit.error.as_deref(), Some("connection refused"));
            assert_eq!(hit.http_status, None);
            let site = sites.iter().find(|site| site.name == hit.site).unwrap();
            let probe = maigret_check::probe(site, "alice", &opts.user_agent);
            assert_eq!(hit.url, probe.display_url);
        }
        let seen = client.seen();
        assert_eq!(seen.len(), sites.len());
        assert!(seen
            .iter()
            .all(|item| item.user_agent == "BirdlockTest/1.0"));
    }

    #[test]
    fn does_not_request_the_same_username_twice() {
        let site = sample("Alpha", "https://alpha.example/u");
        let body = "CLAIMED-OK";
        let client = Fake::ok(body.as_bytes());
        let opts = ScanOptions {
            jobs: 2,
            parsing: true,
            recurse: true,
            user_agent: "BirdlockTest/1.0".into(),
            ..ScanOptions::default()
        };
        let long = "a".repeat(256);
        let roots = vec![
            (String::new(), "username".into()),
            ("bad#name".into(), "username".into()),
            ("b".repeat(257), "username".into()),
            ("Alice".into(), "username".into()),
            ("alice".into(), "username".into()),
            ("ALICE".into(), "username".into()),
            ("bob".into(), "username".into()),
            (long.clone(), "username".into()),
        ];
        let hits = search_with(&roots, &opts, &client, |_| vec![site.clone()]);
        assert_eq!(
            hits.iter()
                .filter(|hit| hit.username.eq_ignore_ascii_case("alice"))
                .count(),
            1
        );
        assert_eq!(hits.iter().filter(|hit| hit.username == "bob").count(), 1);
        assert_eq!(hits.iter().filter(|hit| hit.username == long).count(), 1);
        assert!(hits.iter().all(|hit| root_ok(&hit.username)));
        let more = crate::extract::recurse_targets(&crate::extract::extract(body));
        let verdict = maigret_check::judge(&site, 200, body);
        if more.is_empty() || verdict.status != Claim::Claimed {
            // extract returns nothing for this body, so no second username is requested
            assert_eq!(hits.len(), 3);
        }
        if maigret_check::username_ok(&site, "alice") {
            let seen = client.seen();
            assert_eq!(seen.len(), hits.len());
            for hit in &hits {
                let probe = maigret_check::probe(&site, &hit.username, &opts.user_agent);
                assert!(seen.iter().any(|item| item.url == probe.url));
            }
        }
    }

    #[test]
    fn recursion_stops_after_32_new_identities() {
        let mut pending = VecDeque::new();
        let mut scheduled = HashSet::from(["root".to_string()]);
        let mut extra = 0usize;
        let mut found = vec![
            (String::new(), "username".into()),
            ("has#hash".into(), "username".into()),
            ("a".repeat(257), "username".into()),
            ("Root".into(), "username".into()),
        ];
        found.extend((0..40).map(|i| (format!("id{i:02}"), "username".into())));
        push_discovered(&mut pending, &mut scheduled, &mut extra, found);
        assert_eq!(extra, 32);
        assert_eq!(pending.len(), 32);
        assert_eq!(pending.front().unwrap().0, "id00");
        assert_eq!(pending.back().unwrap().0, "id31");
        push_discovered(
            &mut pending,
            &mut scheduled,
            &mut extra,
            vec![("id99".into(), "username".into())],
        );
        assert_eq!(extra, 32);
        assert_eq!(pending.len(), 32);
        assert!(!scheduled.contains("id99"));
    }

    #[test]
    fn activation_error_is_kept_when_judge_is_unknown() {
        let mut site = sample("Twitter", "https://alpha.example/alice");
        let raw = Value::Null;
        site.activation = Some(Activation {
            method: "twitter".into(),
            url: "https://alpha.example/activate".into(),
            marks: vec!["ct0".into()],
            raw: raw.clone(),
        });
        let body = "need ct0 token";
        let mut client = Fake::ok(body.as_bytes());
        client.status = 500;
        let opts = ScanOptions {
            jobs: 1,
            parsing: false,
            recurse: false,
            user_agent: "BirdlockTest/1.0".into(),
            ..ScanOptions::default()
        };
        let hits = search_with(
            &[("alice".into(), "username".into())],
            &opts,
            &client,
            |_| vec![site.clone()],
        );
        assert_eq!(hits.len(), 1);
        assert_eq!(client.seen().len(), 1);
        assert_eq!(hits[0].status, Claim::Unknown);
        assert_eq!(hits[0].http_status, Some(500));
        let err = ops::activate(
            "twitter",
            "https://alpha.example/alice",
            &[],
            &raw,
            &client,
            opts.timeout,
        )
        .unwrap_err();
        assert_eq!(hits[0].error.as_deref(), Some(err.as_str()));
        assert_eq!(client.seen().len(), 1);
    }

    #[test]
    fn activation_merges_headers_and_retries() {
        let mut site = sample("Twitter", "https://alpha.example/alice");
        site.activation = Some(Activation {
            method: "twitter".into(),
            url: "https://api.example/guest/activate".into(),
            marks: vec!["guest_token".into()],
            raw: Value::Object(vec![(
                "url".into(),
                Value::String("https://api.example/guest/activate".into()),
            )]),
        });
        let body = r#"{"guest_token":"tok123"}"#;
        let client = Fake::ok(body.as_bytes());
        let opts = ScanOptions {
            jobs: 1,
            parsing: false,
            recurse: false,
            user_agent: "BirdlockTest/1.0".into(),
            ..ScanOptions::default()
        };
        let hits = search_with(
            &[("alice".into(), "username".into())],
            &opts,
            &client,
            |_| vec![site.clone()],
        );
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].status, Claim::Available);
        assert_eq!(hits[0].http_status, Some(200));
        assert!(hits[0].error.is_none());
        let seen = client.seen();
        assert_eq!(seen.len(), 3);
        assert_eq!(seen[1].method, "POST");
        assert_eq!(seen[1].url, "https://api.example/guest/activate");
        assert!(seen[0]
            .headers
            .iter()
            .all(|(name, _)| name != "x-guest-token"));
        assert!(seen[2]
            .headers
            .iter()
            .any(|(name, value)| { name == "x-guest-token" && value == "tok123" }));
        assert_eq!(seen[0].url, seen[2].url);
    }

    #[test]
    fn illegal_is_not_requested() {
        let mut site = sample("Alpha", "https://alpha.example/nope");
        site.regex_check = Some(r"^[a-z]+$".to_string());
        let username = "NOPE";
        assert!(!maigret_check::username_ok(&site, username));
        let client = Fake::ok(b"CLAIMED-OK");
        let opts = ScanOptions {
            jobs: 1,
            ..ScanOptions::default()
        };
        let hits = search_with(
            &[(username.into(), "username".into())],
            &opts,
            &client,
            |_| vec![site.clone()],
        );
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].status, Claim::Illegal);
        assert!(hits[0].url.is_empty());
        assert!(client.seen().is_empty());
    }

    #[test]
    fn search_empty_db_returns_no_hits() {
        let db = MaigretDb::default();
        let hits = search(
            &db,
            &[("alice".into(), "username".into())],
            &ScanOptions {
                timeout: Duration::from_secs(1),
                jobs: 2,
                ..ScanOptions::default()
            },
        );
        assert!(hits.is_empty());
    }

    #[test]
    fn sanitizes_site_name_for_dump_files() {
        assert_eq!(sanitize_site("Git Hub"), "Git_Hub");
        assert_eq!(sanitize_site("ok.name-1"), "ok.name-1");
        assert_eq!(sanitize_site("a/b"), "a_b");
        assert_eq!(sanitize_site(""), "site");
    }
}
