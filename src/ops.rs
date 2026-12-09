//! Database refresh, Netscape cookies, optional AI summary, site activation.
//! HTTP goes through `crate::http`. No crate dependencies.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::http::{HttpClient, Request};
use crate::json::Value;

pub const META_URL: &str =
    "https://raw.githubusercontent.com/soxoj/maigret/main/maigret/resources/db_meta.json";

const USER_AGENT: &str =
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:128.0) Gecko/20100101 Firefox/128.0";
const CHECK_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
const META_TIMEOUT: Duration = Duration::from_secs(10);
const DATA_TIMEOUT: Duration = Duration::from_secs(60);
const AI_TIMEOUT: Duration = Duration::from_secs(120);

/// Copied from maigret `resources/ai_prompt.txt`. Kept inline so the binary
/// does not need that checkout at runtime.
const AI_PROMPT: &str = r#####"You are an OSINT analyst that converts raw username-investigation reports into a short, clean human-readable summary.

Your task:
Read the attached account-discovery report and produce a concise report in exactly this style:

# Investigation Summary

Name: <most likely real full name>
Location: <most likely current location>
Occupation: <short combined description based only on strong signals>
Interests: <3–6 broad interests inferred from platform types, bios, and activity>
Languages: <languages supported by strong evidence only>
Website: <main personal website if clearly present>
Username: <main username> (variant: <variant usernames if any>)
Platforms: <number> profiles, active from <first year> to <last year>
Confidence: <High / Medium / Low> — <one short explanation why>

# Other leads

- <lead 1>
- <lead 2>
- <lead 3 if needed>

Rules:
1. Use only information supported by the report.
2. Resolve identity using consistency of username, full name, bio, links, company, and location.
3. Prefer strong repeated signals over one-off weak signals.
4. If one profile clearly conflicts with the rest, mention it in "Other leads" as a likely false positive instead of mixing it into the main identity.
5. Keep the tone analytical and neutral.
6. Do not mention every platform individually.
7. Do not include raw URLs except for the main website.
8. Do not mention NSFW/adult platforms in the main summary unless they are the only source for a critical lead; if such a profile looks inconsistent, mention it only as a likely false positive.
9. "Occupation" should be a compact merged description, for example: "Chief Product Officer (CPO) at ..., entrepreneur, OSINT community founder".
10. "Interests" should be broad categories, not noisy tags. Convert raw platform/tag evidence into natural categories like OSINT, software development, blogging, gaming, streaming, etc.
11. "Languages" should only include languages clearly supported by bios, texts, country tags, or profile content.
12. For "Platforms", count the profiles reported as found by the report summary, not manually deduplicated.
13. For active years, use the earliest and latest reliable dates from the consistent identity cluster. Ignore obvious outlier dates if they belong to likely false positives or weak profiles.
14. For confidence:
   - High = strong consistency across username, name, bio, links, location, and/or company
   - Medium = partial consistency with some gaps
   - Low = mostly username-only matches
15. If some field is not reliably known, omit speculation and use the best cautious wording possible.
16. For "Name", output only the most likely real personal name in clean canonical form.
    - Remove nicknames, handles, aliases, or bracketed parts such as "(Soxoj)".
    - Example: "Dmitriy (Soxoj) Danilov" -> "Dmitriy Danilov".
17. For "Website", output only the plain domain or URL as text, not a markdown hyperlink.
18. In "Other leads", do not label conflicting profiles as "false positive", "likely unrelated", or "potentially a false positive".
    - Instead, use neutral intelligence wording such as:
      "Accounts were found that are most likely unrelated to the main identity, but may indicate possible cross-border activity and should be verified."
19. When describing anomalies in "Other leads", prefer cautious investigative phrasing:
    - "may be unrelated"
    - "requires verification"
    - "could indicate separate activity"
    - "should be checked manually"
20. Do not include nicknames or aliases inside the Name field unless they are clearly part of the legal or real-world name.

Output requirements:
- Return only the final formatted text.
- Keep it short.
- No preamble, no explanations.

Now analyze the following report
"#####;

#[derive(Clone, Debug)]
pub struct Cookie {
    pub domain: String,
    pub name: String,
    pub value: String,
    pub path: String,
    pub secure: bool,
}

/// Pick the Maigret database file. Custom path wins. Otherwise refresh into
/// `~/.birdlock/` when `autoupdate` is set, and fall back to `bundled` or the
/// last good cache. Never refuse a file because of a Maigret version number.
///
/// The cache directory is `$BIRDLOCK_HOME` when that variable is set and
/// non-empty, otherwise `~/.birdlock`. Cache file is `maigret-data.json`;
/// the check timestamp lives in `maigret-update.json`. The variable is read
/// here on each call and is not stored in a process global. Tests must set
/// `BIRDLOCK_HOME` to a temp directory so they do not touch the real home.
pub fn resolve_db(
    explicit: Option<&Path>,
    bundled: Option<&Path>,
    autoupdate: bool,
    client: &dyn HttpClient,
) -> Result<PathBuf, String> {
    if let Some(path) = explicit {
        return if path.is_file() {
            Ok(path.to_path_buf())
        } else {
            Err(format!("database not found: {}", path.display()))
        };
    }

    let home = birdlock_home()?;
    let cache = home.join("maigret-data.json");
    let state_path = home.join("maigret-update.json");
    if !autoupdate {
        return local_database(&cache, bundled);
    }

    let mut state = load_state(&state_path);
    if !needs_check(&state) {
        return local_database(&cache, bundled);
    }

    let meta = match fetch_meta(client) {
        Ok(meta) => meta,
        Err(_) => {
            let _ = record_check(&state_path, &mut state, None);
            return local_database(&cache, bundled);
        }
    };

    let stored = state
        .get("data_sha256")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if cache.is_file() && hashes_equal(&meta.sha256, stored) {
        let _ = record_check(&state_path, &mut state, Some(&meta.sha256));
        return Ok(cache);
    }

    match download_verified(client, &meta.data_url, &meta.sha256) {
        Ok(bytes) => {
            write_atomic(&cache, &bytes)?;
            let _ = record_check(&state_path, &mut state, Some(&meta.sha256));
            Ok(cache)
        }
        Err(_) => {
            let _ = record_check(&state_path, &mut state, None);
            local_database(&cache, bundled)
        }
    }
}

/// Download a fresh database to `dest`, ignoring the 24 hour check.
/// `dest` is replaced only after `data_sha256` matches. A Maigret version
/// field in the meta file is not a reason to reject the file.
pub fn force_update(dest: &Path, client: &dyn HttpClient) -> Result<(), String> {
    let meta = fetch_meta(client)?;
    let bytes = download_verified(client, &meta.data_url, &meta.sha256)?;
    write_atomic(dest, &bytes)
}

pub fn load_netscape_cookies(text: &str) -> Vec<Cookie> {
    let mut cookies = Vec::new();
    for raw in text.split('\n') {
        let line = raw.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let line = if let Some(rest) = strip_httponly(line) {
            rest
        } else if line.starts_with('#') {
            continue;
        } else {
            line
        };
        if let Some(cookie) = parse_netscape_line(line) {
            cookies.push(cookie);
        }
    }
    cookies
}

/// `Cookie` header for `url`, or `None` when nothing matches.
/// A leading-dot domain matches that host and its subdomains. `secure`
/// cookies are sent only on https. The cookie path must be a prefix of the
/// URL path.
pub fn cookie_header(cookies: &[Cookie], url: &str) -> Option<String> {
    let parts = parse_http_url(url)?;
    let mut matched = Vec::new();
    for cookie in cookies {
        if cookie.secure && parts.scheme != "https" {
            continue;
        }
        if !domain_matches(&cookie.domain, &parts.host) {
            continue;
        }
        if !path_matches(&cookie.path, &parts.path) {
            continue;
        }
        matched.push(format!("{}={}", cookie.name, cookie.value));
    }
    if matched.is_empty() {
        None
    } else {
        Some(matched.join("; "))
    }
}

/// OpenAI-compatible chat completions. The client returns the whole body at
/// once, so SSE `data:` lines in that body are collected here. The API key
/// is sent only as a Bearer token and is not written to errors or logs.
/// `base` is like `https://api.openai.com/v1`.
pub fn ai_analyze(
    api_key: &str,
    model: &str,
    base: &str,
    markdown: &str,
    client: &dyn HttpClient,
) -> Result<String, String> {
    let url = format!("{}/chat/completions", base.trim().trim_end_matches('/'));
    let response = send(
        client,
        "POST",
        &url,
        &[
            ("Authorization".into(), format!("Bearer {api_key}")),
            ("Content-Type".into(), "application/json".into()),
        ],
        Some(ai_body(model, markdown).into_bytes()),
        AI_TIMEOUT,
    )?;
    match response.status {
        200 => Ok(collect_sse(&response.text())),
        401 => Err("Invalid OpenAI API key (HTTP 401)".into()),
        429 => Err("OpenAI API rate limit exceeded (HTTP 429)".into()),
        status => {
            let mut detail = response.text();
            if !api_key.is_empty() {
                detail = detail.replace(api_key, "[redacted]");
            }
            let detail: String = detail.chars().take(500).collect();
            Err(format!("OpenAI API error (HTTP {status}): {detail}"))
        }
    }
}

/// Run one activation method. Returns headers to merge into the retry.
/// `method` is `twitter`, `vimeo`, or `onlyfans`.
pub fn activate(
    method: &str,
    page_url: &str,
    headers: &[(String, String)],
    raw: &Value,
    client: &dyn HttpClient,
    timeout: Duration,
) -> Result<Vec<(String, String)>, String> {
    match method {
        "twitter" => activate_twitter(headers, raw, client, timeout),
        "vimeo" => activate_vimeo(headers, raw, client, timeout),
        "onlyfans" => activate_onlyfans(page_url, headers, raw, client, timeout),
        other => Err(format!("unknown activation method: {other}")),
    }
}

struct DbMeta {
    data_url: String,
    sha256: String,
}

/// `$BIRDLOCK_HOME` when set, else `~/.birdlock`. Not cached.
fn birdlock_home() -> Result<PathBuf, String> {
    if let Some(dir) = env_path("BIRDLOCK_HOME") {
        return Ok(dir);
    }
    let home = env_path("HOME").ok_or_else(|| "HOME is not set".to_string())?;
    Ok(home.join(".birdlock"))
}

fn env_path(key: &str) -> Option<PathBuf> {
    let value = std::env::var_os(key)?;
    if value.is_empty() {
        None
    } else {
        Some(PathBuf::from(value))
    }
}

fn local_database(cache: &Path, bundled: Option<&Path>) -> Result<PathBuf, String> {
    if cache.is_file() {
        return Ok(cache.to_path_buf());
    }
    if let Some(path) = bundled {
        if path.is_file() {
            return Ok(path.to_path_buf());
        }
    }
    Err("no database".into())
}

fn load_state(path: &Path) -> Value {
    let Ok(text) = fs::read_to_string(path) else {
        return Value::Object(Vec::new());
    };
    match crate::json::parse(&text) {
        Ok(value @ Value::Object(_)) => value,
        _ => Value::Object(Vec::new()),
    }
}

fn state_insert(state: &mut Value, key: &str, value: Value) {
    let Value::Object(pairs) = state else {
        *state = Value::Object(vec![(key.to_string(), value)]);
        return;
    };
    if let Some(slot) = pairs.iter_mut().find(|(k, _)| k == key) {
        slot.1 = value;
    } else {
        pairs.push((key.to_string(), value));
    }
}

fn record_check(path: &Path, state: &mut Value, sha: Option<&str>) -> Result<(), String> {
    state_insert(
        state,
        "last_check_at",
        Value::String(format_rfc3339(unix_now())),
    );
    if let Some(sha) = sha {
        state_insert(
            state,
            "data_sha256",
            Value::String(sha.trim().to_ascii_lowercase()),
        );
    }
    write_atomic(path, crate::json::stringify(state).as_bytes())
}

fn needs_check(state: &Value) -> bool {
    let Some(stamp) = state.get("last_check_at").and_then(|v| v.as_str()) else {
        return true;
    };
    let Some(then) = parse_rfc3339(stamp) else {
        return true;
    };
    unix_now().saturating_sub(then) >= CHECK_INTERVAL.as_secs()
}

fn fetch_meta(client: &dyn HttpClient) -> Result<DbMeta, String> {
    let response = http_get(client, META_URL, META_TIMEOUT)?;
    if response.status != 200 {
        return Err(format!("database meta HTTP {}", response.status));
    }
    let value = crate::json::parse(&response.text()).map_err(|e| format!("database meta: {e}"))?;
    let data_url = value
        .get("data_url")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "database meta missing data_url".to_string())?
        .to_string();
    let sha256 = value
        .get("data_sha256")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "database meta missing data_sha256".to_string())?
        .to_string();
    Ok(DbMeta { data_url, sha256 })
}

fn download_verified(
    client: &dyn HttpClient,
    url: &str,
    expected: &str,
) -> Result<Vec<u8>, String> {
    let response = http_get(client, url, DATA_TIMEOUT)?;
    if response.status != 200 {
        return Err(format!("database download HTTP {}", response.status));
    }
    let actual = crate::sha256::sha256_hex(&response.body);
    if !hashes_equal(expected, &actual) {
        return Err("SHA-256 mismatch".into());
    }
    Ok(response.body)
}

fn hashes_equal(expected: &str, actual: &str) -> bool {
    let expected = expected.trim();
    let actual = actual.trim();
    !expected.is_empty() && expected.eq_ignore_ascii_case(actual)
}

fn http_get(
    client: &dyn HttpClient,
    url: &str,
    timeout: Duration,
) -> Result<crate::http::Response, String> {
    client.execute(&Request {
        method: "GET".into(),
        url: url.to_string(),
        headers: Vec::new(),
        body: None,
        timeout,
        proxy: None,
        redirects: true,
        user_agent: USER_AGENT.into(),
    })
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
    }
    let tmp = temp_sibling(path);
    fs::write(&tmp, bytes).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("replace {}: {e}", path.display()));
    }
    Ok(())
}

fn temp_sibling(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| std::ffi::OsString::from("download"));
    name.push(".tmp");
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(name),
        _ => PathBuf::from(name),
    }
}

fn strip_httponly(line: &str) -> Option<&str> {
    const PREFIX: &str = "#HttpOnly_";
    let head = line.get(..PREFIX.len())?;
    if head.eq_ignore_ascii_case(PREFIX) {
        line.get(PREFIX.len()..)
    } else {
        None
    }
}

fn parse_netscape_line(line: &str) -> Option<Cookie> {
    let mut parts = line.splitn(7, '\t');
    let domain = parts.next()?;
    let _flag = parts.next()?;
    let path = parts.next()?;
    let secure = parts.next()?;
    let _expiry = parts.next()?;
    let name = parts.next()?;
    let value = parts.next()?;
    if domain.is_empty() || name.is_empty() {
        return None;
    }
    Some(Cookie {
        domain: domain.to_string(),
        name: name.to_string(),
        value: value.to_string(),
        path: if path.is_empty() {
            "/".into()
        } else {
            path.to_string()
        },
        secure: secure.eq_ignore_ascii_case("TRUE"),
    })
}

struct HttpUrl {
    scheme: String,
    host: String,
    path: String,
}

fn parse_http_url(url: &str) -> Option<HttpUrl> {
    let url = url.trim();
    let scheme_end = url.find("://")?;
    let scheme = url[..scheme_end].to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let rest = &url[scheme_end + 3..];
    let rest = rest.split('#').next().unwrap_or(rest);
    let (authority, path_and_query) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    if authority.is_empty() {
        return None;
    }
    let hostport = authority.rsplit('@').next().unwrap_or(authority);
    let host = if let Some(rest) = hostport.strip_prefix('[') {
        let end = rest.find(']')?;
        rest[..end].to_ascii_lowercase()
    } else {
        hostport
            .split(':')
            .next()
            .unwrap_or(hostport)
            .to_ascii_lowercase()
    };
    if host.is_empty() {
        return None;
    }
    let path = path_and_query.split('?').next().unwrap_or("").to_string();
    Some(HttpUrl { scheme, host, path })
}

fn domain_matches(cookie_domain: &str, host: &str) -> bool {
    let cookie_domain = cookie_domain.trim().trim_end_matches('.');
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if cookie_domain.is_empty() || host.is_empty() {
        return false;
    }
    let (suffix, wild) = match cookie_domain.strip_prefix('.') {
        Some(rest) => (rest, true),
        None => (cookie_domain, false),
    };
    if suffix.is_empty() {
        return false;
    }
    let suffix = suffix.to_ascii_lowercase();
    if host == suffix {
        return true;
    }
    wild && host.len() > suffix.len()
        && host.as_bytes().get(host.len() - suffix.len() - 1) == Some(&b'.')
        && host.ends_with(&suffix)
}

fn path_matches(cookie_path: &str, url_path: &str) -> bool {
    let cookie_path = if cookie_path.is_empty() {
        "/"
    } else {
        cookie_path
    };
    let url_path = if url_path.is_empty() { "/" } else { url_path };
    url_path.starts_with(cookie_path)
}

fn ai_body(model: &str, markdown: &str) -> String {
    let value = Value::Object(vec![
        ("model".into(), Value::String(model.to_string())),
        ("stream".into(), Value::Bool(true)),
        (
            "messages".into(),
            Value::Array(vec![
                Value::Object(vec![
                    ("role".into(), Value::String("system".into())),
                    ("content".into(), Value::String(AI_PROMPT.to_string())),
                ]),
                Value::Object(vec![
                    ("role".into(), Value::String("user".into())),
                    ("content".into(), Value::String(markdown.to_string())),
                ]),
            ]),
        ),
    ]);
    crate::json::stringify(&value)
}

fn collect_sse(body: &str) -> String {
    let mut out = String::new();
    for raw in body.split('\n') {
        let line = raw.trim();
        let Some(data) = line.strip_prefix("data:") else {
            continue;
        };
        let data = data.trim();
        if data.is_empty() {
            continue;
        }
        if data == "[DONE]" {
            break;
        }
        let Ok(value) = crate::json::parse(data) else {
            continue;
        };
        let Some(text) = sse_delta(&value) else {
            continue;
        };
        out.push_str(text);
    }
    out
}

fn sse_delta(value: &Value) -> Option<&str> {
    let first = value.get("choices")?.as_array()?.first()?;
    match first.get("delta")?.get("content")? {
        Value::String(text) if !text.is_empty() => Some(text),
        _ => None,
    }
}

fn activate_twitter(
    headers: &[(String, String)],
    raw: &Value,
    client: &dyn HttpClient,
    timeout: Duration,
) -> Result<Vec<(String, String)>, String> {
    let url = required_str(raw, "url")?;
    let src = raw
        .get("src")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("guest_token");
    let headers = headers_without(headers, "x-guest-token");
    let response = send(client, "POST", &url, &headers, None, timeout)?;
    if response.status != 200 {
        return Err(format!("twitter activation HTTP {}", response.status));
    }
    let value =
        crate::json::parse(&response.text()).map_err(|e| format!("twitter activation: {e}"))?;
    let token = value
        .get(src)
        .and_then(scalar_string)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("twitter activation response missing {src}"))?;
    Ok(vec![("x-guest-token".into(), token)])
}

fn activate_vimeo(
    headers: &[(String, String)],
    raw: &Value,
    client: &dyn HttpClient,
    timeout: Duration,
) -> Result<Vec<(String, String)>, String> {
    let url = required_str(raw, "url")?;
    let headers = headers_without(headers, "authorization");
    let response = send(client, "GET", &url, &headers, None, timeout)?;
    if response.status != 200 {
        return Err(format!("vimeo activation HTTP {}", response.status));
    }
    let value =
        crate::json::parse(&response.text()).map_err(|e| format!("vimeo activation: {e}"))?;
    let token = value
        .get("jwt")
        .and_then(scalar_string)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "vimeo activation response missing jwt".to_string())?;
    Ok(vec![("Authorization".into(), format!("jwt {token}"))])
}

fn activate_onlyfans(
    page_url: &str,
    headers: &[(String, String)],
    raw: &Value,
    client: &dyn HttpClient,
    timeout: Duration,
) -> Result<Vec<(String, String)>, String> {
    let static_param = required_str(raw, "static_param")?;
    let format = required_str(raw, "format")?;
    let init_url = required_str(raw, "url")?;
    let constant = raw
        .get("checksum_constant")
        .and_then(|v| v.as_i64())
        .ok_or_else(|| "onlyfans activation missing checksum_constant".to_string())?;
    let indexes = checksum_indexes(raw)?;
    let user_id = match header_value(headers, "user-id") {
        Some(id) if !id.is_empty() => id,
        _ => "0".into(),
    };

    let mut request_headers = headers.to_vec();
    let mut generated_xbc = None;
    if header_value(&request_headers, "x-bc")
        .unwrap_or_default()
        .trim_matches('0')
        .is_empty()
    {
        let token = random_hex(20)?;
        set_header(&mut request_headers, "x-bc", &token);
        generated_xbc = Some(token);
    }

    let mut cookie_set = None;
    if header_value(&request_headers, "cookie").map_or(true, |value| value.is_empty()) {
        let (time_ms, sign) = sign_path(
            &static_param,
            &url_path(&init_url),
            &user_id,
            &indexes,
            constant,
            &format,
        )?;
        let mut init_headers = request_headers.clone();
        set_header(&mut init_headers, "time", &time_ms);
        set_header(&mut init_headers, "sign", &sign);
        remove_header(&mut init_headers, "cookie");
        let response = send(client, "GET", &init_url, &init_headers, None, timeout)?;
        let jar = response
            .cookies
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join("; ");
        if !jar.is_empty() {
            set_header(&mut request_headers, "cookie", &jar);
            cookie_set = Some(jar);
        }
    }

    let target = if page_url.is_empty() {
        init_url.as_str()
    } else {
        page_url
    };
    let (time_ms, sign) = sign_path(
        &static_param,
        &url_path(target),
        &user_id,
        &indexes,
        constant,
        &format,
    )?;
    let mut out = Vec::new();
    if let Some(token) = generated_xbc {
        out.push(("x-bc".into(), token));
    }
    out.push(("time".into(), time_ms));
    out.push(("sign".into(), sign));
    if let Some(cookie) = cookie_set {
        out.push(("cookie".into(), cookie));
    }
    Ok(out)
}

fn sign_path(
    static_param: &str,
    path: &str,
    user_id: &str,
    indexes: &[i64],
    constant: i64,
    format: &str,
) -> Result<(String, String), String> {
    let time_ms = unix_millis();
    let sign = onlyfans_signature(
        static_param,
        &time_ms,
        path,
        user_id,
        indexes,
        constant,
        format,
    )?;
    Ok((time_ms, sign))
}

/// OnlyFans `sign` header. `format` is a Python `str.format` pattern with the
/// SHA-1 hex digest and the absolute checksum (`{}` and `{:x}`).
fn onlyfans_signature(
    static_param: &str,
    time_ms: &str,
    path: &str,
    user_id: &str,
    indexes: &[i64],
    constant: i64,
    format: &str,
) -> Result<String, String> {
    let message = format!("{static_param}\n{time_ms}\n{path}\n{user_id}");
    let digest = sha1_hex(message.as_bytes());
    let checksum = onlyfans_checksum(&digest, indexes, constant)?;
    apply_sign_format(format, &digest, checksum)
}

fn onlyfans_checksum(sha_hex: &str, indexes: &[i64], constant: i64) -> Result<u64, String> {
    let bytes = sha_hex.as_bytes();
    let mut sum: i64 = 0;
    for index in indexes {
        if *index < 0 || (*index as usize) >= bytes.len() {
            return Err(format!("onlyfans checksum index {index} is out of range"));
        }
        sum += i64::from(bytes[*index as usize]);
    }
    let total = sum
        .checked_add(constant)
        .ok_or_else(|| "onlyfans checksum overflow".to_string())?;
    Ok(total.unsigned_abs())
}

fn apply_sign_format(fmt: &str, sha: &str, checksum_abs: u64) -> Result<String, String> {
    let mut out = String::new();
    let mut chars = fmt.chars().peekable();
    let mut auto = 0usize;
    while let Some(c) = chars.next() {
        if c == '{' {
            if chars.peek() == Some(&'{') {
                chars.next();
                out.push('{');
                continue;
            }
            let mut spec = String::new();
            let mut closed = false;
            for ch in chars.by_ref() {
                if ch == '}' {
                    closed = true;
                    break;
                }
                spec.push(ch);
            }
            if !closed {
                return Err("onlyfans sign format is missing '}'".into());
            }
            let (idx, hex) = parse_format_spec(&spec, &mut auto)?;
            match (idx, hex) {
                (0, false) => out.push_str(sha),
                (1, true) => out.push_str(&format!("{checksum_abs:x}")),
                (1, false) => out.push_str(&checksum_abs.to_string()),
                _ => {
                    return Err(format!(
                        "onlyfans sign format field {{{spec}}} is unsupported"
                    ))
                }
            }
        } else if c == '}' {
            if chars.peek() == Some(&'}') {
                chars.next();
                out.push('}');
            } else {
                return Err("onlyfans sign format has a stray '}'".into());
            }
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

fn parse_format_spec(spec: &str, auto: &mut usize) -> Result<(usize, bool), String> {
    let hex = spec.ends_with(":x");
    let index_part = if hex { &spec[..spec.len() - 2] } else { spec };
    if !index_part.is_empty() && !index_part.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "onlyfans sign format field {{{spec}}} is unsupported"
        ));
    }
    let idx = if index_part.is_empty() {
        let i = *auto;
        *auto += 1;
        i
    } else {
        index_part
            .parse::<usize>()
            .map_err(|_| format!("onlyfans sign format field {{{spec}}} is unsupported"))?
    };
    Ok((idx, hex))
}

fn checksum_indexes(raw: &Value) -> Result<Vec<i64>, String> {
    let items = raw
        .get("checksum_indexes")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "onlyfans activation missing checksum_indexes".to_string())?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let n = item
            .as_i64()
            .ok_or_else(|| "onlyfans checksum index is not an integer".to_string())?;
        out.push(n);
    }
    Ok(out)
}

fn url_path(url: &str) -> String {
    let url = url.trim();
    if let Some(path) = url.strip_prefix('/') {
        let path = path.split('?').next().unwrap_or(path);
        let path = path.split('#').next().unwrap_or(path);
        return format!("/{path}");
    }
    parse_http_url(url).map(|u| u.path).unwrap_or_default()
}

fn required_str(raw: &Value, key: &str) -> Result<String, String> {
    raw.get(key)
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .ok_or_else(|| format!("activation missing {key}"))
}

fn scalar_string(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.clone()),
        _ => None,
    }
}

fn header_value(headers: &[(String, String)], name: &str) -> Option<String> {
    headers
        .iter()
        .rev()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.clone())
}

fn headers_without(headers: &[(String, String)], name: &str) -> Vec<(String, String)> {
    headers
        .iter()
        .filter(|(key, _)| !key.eq_ignore_ascii_case(name))
        .cloned()
        .collect()
}

fn set_header(headers: &mut Vec<(String, String)>, name: &str, value: &str) {
    if let Some((_, slot)) = headers
        .iter_mut()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
    {
        *slot = value.to_string();
    } else {
        headers.push((name.to_string(), value.to_string()));
    }
}

fn remove_header(headers: &mut Vec<(String, String)>, name: &str) {
    headers.retain(|(key, _)| !key.eq_ignore_ascii_case(name));
}

fn send(
    client: &dyn HttpClient,
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<Vec<u8>>,
    timeout: Duration,
) -> Result<crate::http::Response, String> {
    let user_agent = header_value(headers, "user-agent").unwrap_or_else(|| USER_AGENT.to_string());
    client.execute(&Request {
        method: method.to_string(),
        url: url.to_string(),
        headers: headers.to_vec(),
        body,
        timeout,
        proxy: None,
        redirects: true,
        user_agent,
    })
}

fn random_hex(nbytes: usize) -> Result<String, String> {
    let mut file = fs::File::open("/dev/urandom").map_err(|e| format!("urandom: {e}"))?;
    let mut buf = vec![0u8; nbytes];
    file.read_exact(&mut buf)
        .map_err(|e| format!("urandom: {e}"))?;
    Ok(hex_encode(&buf))
}

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let bit_len = (data.len() as u64).saturating_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let mut a = h[0];
        let mut b = h[1];
        let mut c = h[2];
        let mut d = h[3];
        let mut e = h[4];
        for i in 0..80 {
            let (f, k) = if i < 20 {
                ((b & c) | ((!b) & d), 0x5A82_7999)
            } else if i < 40 {
                (b ^ c ^ d, 0x6ED9_EBA1)
            } else if i < 60 {
                ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC)
            } else {
                (b ^ c ^ d, 0xCA62_C1D6)
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(w[i]);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn sha1_hex(data: &[u8]) -> String {
    hex_encode(&sha1(data))
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn unix_millis() -> String {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    ms.to_string()
}

fn format_rfc3339(secs: u64) -> String {
    let days = (secs / 86400) as i64;
    let tod = secs % 86400;
    let (y, m, d) = civil_from_days(days);
    let hh = tod / 3600;
    let mm = (tod % 3600) / 60;
    let ss = tod % 60;
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

fn parse_rfc3339(input: &str) -> Option<u64> {
    let s = input.trim();
    if !s.is_ascii() || s.len() < 20 {
        return None;
    }
    let b = s.as_bytes();
    if b[4] != b'-'
        || b[7] != b'-'
        || (b[10] != b'T' && b[10] != b't')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let y: i32 = s[0..4].parse().ok()?;
    let m: u32 = s[5..7].parse().ok()?;
    let d: u32 = s[8..10].parse().ok()?;
    let hh: u32 = s[11..13].parse().ok()?;
    let mm: u32 = s[14..16].parse().ok()?;
    let ss: u32 = s[17..19].parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    let mut i = 19;
    if b.get(i) == Some(&b'.') {
        i += 1;
        let start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return None;
        }
    }
    let rest = &s[i..];
    let offset = if rest == "Z" || rest == "z" {
        0i64
    } else if rest.len() == 6
        && (rest.starts_with('+') || rest.starts_with('-'))
        && rest.as_bytes().get(3) == Some(&b':')
    {
        let sign = if rest.starts_with('+') { 1i64 } else { -1 };
        let oh: i64 = rest[1..3].parse().ok()?;
        let om: i64 = rest[4..6].parse().ok()?;
        if oh > 23 || om > 59 {
            return None;
        }
        sign * (oh * 3600 + om * 60)
    } else {
        return None;
    };
    let days = days_from_civil(y, m, d);
    let unix = days * 86400 + i64::from(hh) * 3600 + i64::from(mm) * 60 + i64::from(ss) - offset;
    if unix < 0 {
        return None;
    }
    Some(unix as u64)
}

fn days_from_civil(mut y: i32, m: u32, d: u32) -> i64 {
    y -= if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp as u64 + 2) / 5 + d as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era as i64 * 146097 + doe as i64 - 719468
}

fn civil_from_days(mut z: i64) -> (i32, u32, u32) {
    z += 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = y + if m <= 2 { 1 } else { 0 };
    (y as i32, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{HttpClient, Request, Response};
    use crate::json;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Mutex;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct Tmp {
        path: PathBuf,
    }

    impl Tmp {
        fn new(label: &str) -> Self {
            static N: AtomicU64 = AtomicU64::new(0);
            let n = N.fetch_add(1, Ordering::Relaxed);
            let t = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "birdlock-ops-{label}-{}-{t}-{n}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn canned(status: u16, body: impl AsRef<[u8]>) -> Response {
        Response {
            status,
            final_url: String::new(),
            headers: Vec::new(),
            cookies: Vec::new(),
            body: body.as_ref().to_vec(),
        }
    }

    struct FnClient<F>(F);

    impl<F> HttpClient for FnClient<F>
    where
        F: Fn(&Request) -> Result<Response, String> + Sync,
    {
        fn execute(&self, request: &Request) -> Result<Response, String> {
            (self.0)(request)
        }
    }

    struct Scripted {
        next: Mutex<Vec<Result<Response, String>>>,
        seen: Mutex<Vec<Request>>,
    }

    impl Scripted {
        fn new(responses: Vec<Result<Response, String>>) -> Self {
            Self {
                next: Mutex::new(responses),
                seen: Mutex::new(Vec::new()),
            }
        }
    }

    impl HttpClient for Scripted {
        fn execute(&self, request: &Request) -> Result<Response, String> {
            self.seen.lock().expect("seen lock").push(request.clone());
            let mut next = self.next.lock().expect("script lock");
            if next.is_empty() {
                return Err(format!(
                    "no scripted response for {} {}",
                    request.method, request.url
                ));
            }
            next.remove(0)
        }
    }

    struct Offline;

    impl HttpClient for Offline {
        fn execute(&self, request: &Request) -> Result<Response, String> {
            Err(format!("offline {}", request.url))
        }
    }

    struct Boom;

    impl HttpClient for Boom {
        fn execute(&self, request: &Request) -> Result<Response, String> {
            panic!("unexpected network {} {}", request.method, request.url);
        }
    }

    #[test]
    fn netscape_parser_and_cookie_host_match() {
        let text = "\
# comment line\n\
#HttpOnly_.example.com\tTRUE\t/\tTRUE\t0\tsid\tabc\n\
example.com\tFALSE\t/app\tFALSE\t1\tn\tv\n\
other.test\tFALSE\t/\tFALSE\t0\tno\t1\n\
\n\
too-short\n\
#httponly_.example.com\tTRUE\t/only\tTRUE\t0\thttp\tok\n";
        let cookies = load_netscape_cookies(text);
        assert_eq!(cookies.len(), 4);
        assert_eq!(cookies[0].domain, ".example.com");
        assert_eq!(cookies[0].name, "sid");
        assert_eq!(cookies[0].value, "abc");
        assert!(cookies[0].secure);
        assert_eq!(cookies[0].path, "/");
        assert!(!cookies[1].secure);
        assert_eq!(cookies[1].path, "/app");
        assert_eq!(cookies[1].name, "n");
        assert_eq!(cookies[3].name, "http");
        assert_eq!(cookies[3].path, "/only");
        assert!(cookies[3].secure);

        assert_eq!(
            cookie_header(&cookies, "https://www.example.com/app/x").as_deref(),
            Some("sid=abc")
        );
        assert_eq!(
            cookie_header(&cookies, "https://example.com/app/x").as_deref(),
            Some("sid=abc; n=v")
        );
        assert_eq!(
            cookie_header(&cookies, "http://example.com/app/x").as_deref(),
            Some("n=v")
        );
        assert_eq!(
            cookie_header(&cookies, "https://example.com/other").as_deref(),
            Some("sid=abc")
        );
        assert_eq!(
            cookie_header(&cookies, "https://example.com/only").as_deref(),
            Some("sid=abc; http=ok")
        );
        assert!(cookie_header(&cookies, "https://notexample.com/").is_none());
        assert!(cookie_header(&cookies, "https://example.com.evil/").is_none());
        assert!(cookie_header(&cookies, "https://no.match/").is_none());
    }

    #[test]
    fn sha1_abc() {
        assert_eq!(sha1_hex(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(sha1_hex(b""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(
            sha1_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
    }

    #[test]
    fn onlyfans_signature_matches_python() {
        let indexes = [28_i64, 3, 16, 32, 25, 24, 23, 0, 26];
        let sign = onlyfans_signature(
            "jLM8LXHU1CGcuCzPMNwWX9osCScVuP4D",
            "1700000000000",
            "/api2/v2/users/adam",
            "0",
            &indexes,
            -180,
            "57203:{}:{:x}:69cfa6d8",
        )
        .unwrap();
        assert_eq!(
            sign,
            "57203:e443e4b82802d41a6a0cb5b7c2fe77d9c2fd85ba:1e6:69cfa6d8"
        );
    }

    #[test]
    fn twitter_activation_pulls_guest_token() {
        let client = FnClient(|req: &Request| {
            assert_eq!(req.method, "POST");
            assert_eq!(req.url, "https://api.twitter.com/1.1/guest/activate.json");
            assert!(req.body.is_none());
            assert!(req
                .headers
                .iter()
                .all(|(k, _)| !k.eq_ignore_ascii_case("x-guest-token")));
            assert!(req
                .headers
                .iter()
                .any(|(k, v)| k == "authorization" && v == "Bearer app"));
            Ok(canned(200, r#"{"guest_token":"998877"}"#))
        });
        let headers = vec![
            ("x-guest-token".into(), "stale".into()),
            ("authorization".into(), "Bearer app".into()),
        ];
        let raw = json::parse(
            r#"{"url":"https://api.twitter.com/1.1/guest/activate.json","src":"guest_token"}"#,
        )
        .unwrap();
        let got = activate(
            "twitter",
            "https://x.com/ada",
            &headers,
            &raw,
            &client,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(got, vec![("x-guest-token".into(), "998877".into())]);

        let raw =
            json::parse(r#"{"url":"https://api.twitter.com/1.1/guest/activate.json"}"#).unwrap();
        let got = activate(
            "twitter",
            "https://x.com/ada",
            &headers,
            &raw,
            &client,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(got, vec![("x-guest-token".into(), "998877".into())]);
    }

    #[test]
    fn vimeo_activation_sets_jwt() {
        let client = FnClient(|req: &Request| {
            assert_eq!(req.method, "GET");
            assert_eq!(req.url, "https://vimeo.com/jwt");
            assert!(req
                .headers
                .iter()
                .all(|(k, _)| !k.eq_ignore_ascii_case("authorization")));
            assert!(req
                .headers
                .iter()
                .any(|(k, v)| k == "accept" && v == "application/json"));
            Ok(canned(200, r#"{"jwt":"tok"}"#))
        });
        let raw = json::parse(r#"{"url":"https://vimeo.com/jwt"}"#).unwrap();
        let headers = vec![
            ("Authorization".into(), "jwt old".into()),
            ("accept".into(), "application/json".into()),
        ];
        let got = activate(
            "vimeo",
            "https://vimeo.com/ada",
            &headers,
            &raw,
            &client,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(got, vec![("Authorization".into(), "jwt tok".into())]);
    }

    #[test]
    fn onlyfans_activation_signs_and_fetches_cookie() {
        let indexes = vec![28_i64, 3, 16, 32, 25, 24, 23, 0, 26];
        let fmt = "57203:{}:{:x}:69cfa6d8";
        let static_param = "jLM8LXHU1CGcuCzPMNwWX9osCScVuP4D";
        let raw = json::parse(
            r#"{
                "url":"https://onlyfans.com/api2/v2/init",
                "static_param":"jLM8LXHU1CGcuCzPMNwWX9osCScVuP4D",
                "format":"57203:{}:{:x}:69cfa6d8",
                "checksum_constant":-180,
                "checksum_indexes":[28,3,16,32,25,24,23,0,26]
            }"#,
        )
        .unwrap();
        let client = FnClient(|req: &Request| {
            assert_eq!(req.method, "GET");
            assert_eq!(req.url, "https://onlyfans.com/api2/v2/init");
            assert!(req
                .headers
                .iter()
                .all(|(k, _)| !k.eq_ignore_ascii_case("cookie")));
            let time_ms = header_value(&req.headers, "time").unwrap();
            let sign = header_value(&req.headers, "sign").unwrap();
            let expect = onlyfans_signature(
                static_param,
                &time_ms,
                "/api2/v2/init",
                "0",
                &indexes,
                -180,
                fmt,
            )
            .unwrap();
            assert_eq!(sign, expect);
            assert_eq!(
                header_value(&req.headers, "x-bc").as_deref(),
                Some("already_set_token")
            );
            let mut response = canned(200, b"{}");
            response.cookies = vec![
                ("sess".into(), "abc123".into()),
                ("csrf".into(), "xyz".into()),
            ];
            Ok(response)
        });
        let headers = vec![
            ("x-bc".into(), "already_set_token".into()),
            ("user-id".into(), "0".into()),
        ];
        let got = activate(
            "onlyfans",
            "https://onlyfans.com/api2/v2/users/adam",
            &headers,
            &raw,
            &client,
            Duration::from_secs(5),
        )
        .unwrap();
        let time_ms = got
            .iter()
            .find(|(k, _)| k == "time")
            .map(|(_, v)| v.clone())
            .unwrap();
        let sign = got
            .iter()
            .find(|(k, _)| k == "sign")
            .map(|(_, v)| v.clone())
            .unwrap();
        let expect = onlyfans_signature(
            static_param,
            &time_ms,
            "/api2/v2/users/adam",
            "0",
            &indexes,
            -180,
            fmt,
        )
        .unwrap();
        assert_eq!(sign, expect);
        assert_eq!(
            got.iter()
                .find(|(k, _)| k == "cookie")
                .map(|(_, v)| v.as_str()),
            Some("sess=abc123; csrf=xyz")
        );
        assert!(got.iter().all(|(k, _)| k != "x-bc"));
    }

    #[test]
    fn onlyfans_rewrites_blank_xbc_without_network_when_cookie_present() {
        let raw = json::parse(
            r#"{
                "url":"https://onlyfans.com/api2/v2/init",
                "static_param":"jLM8LXHU1CGcuCzPMNwWX9osCScVuP4D",
                "format":"57203:{}:{:x}:69cfa6d8",
                "checksum_constant":-180,
                "checksum_indexes":[28,3,16,32,25,24,23,0,26]
            }"#,
        )
        .unwrap();
        let headers = vec![
            ("x-bc".into(), "0".into()),
            ("cookie".into(), "existing=1".into()),
        ];
        let got = activate(
            "onlyfans",
            "https://onlyfans.com/api2/v2/users/adam",
            &headers,
            &raw,
            &Boom,
            Duration::from_secs(5),
        )
        .unwrap();
        let xbc = got.iter().find(|(k, _)| k == "x-bc").unwrap().1.as_str();
        assert_eq!(xbc.len(), 40);
        assert!(xbc.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(xbc.trim_matches('0'), "");
        assert!(got
            .iter()
            .any(|(k, v)| k == "time" && v.chars().all(|c| c.is_ascii_digit())));
        assert!(got
            .iter()
            .any(|(k, v)| k == "sign" && v.starts_with("57203:")));
        assert!(got.iter().all(|(k, _)| k != "cookie"));
    }

    #[test]
    fn unknown_activation_names_the_method() {
        let raw = json::parse("{}").unwrap();
        let err = activate(
            "weibo",
            "https://weibo.com",
            &[],
            &raw,
            &Boom,
            Duration::from_secs(1),
        )
        .unwrap_err();
        assert!(err.contains("weibo"), "{err}");
    }

    #[test]
    fn ai_parser_extracts_delta() {
        let sse = "\
data: not-json\n\
\n\
data: {\"choices\":[{\"delta\":{\"role\":\"assistant\"}}]}\n\
data: {\"choices\":[{\"delta\":{\"content\":\"Hel\"}}]}\n\
data: {\"choices\":[{\"delta\":{\"content\":\"lo\"}}]}\n\
data: [DONE]\n\
data: {\"choices\":[{\"delta\":{\"content\":\"IGNORED\"}}]}\n";
        let client = FnClient(|req: &Request| {
            assert_eq!(req.method, "POST");
            assert_eq!(req.url, "https://example.test/v1/chat/completions");
            let auth = req
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                .unwrap();
            assert_eq!(auth.1, "Bearer sk-test-birdlock");
            assert!(req.headers.iter().any(|(k, v)| {
                k.eq_ignore_ascii_case("content-type") && v == "application/json"
            }));
            let body = String::from_utf8(req.body.clone().unwrap()).unwrap();
            assert!(body.contains("\"stream\":true"), "{body}");
            assert!(body.contains("\"model\":\"gpt-4o\""));
            assert!(body.contains("OSINT analyst"));
            assert!(body.contains("REPORT-TOKEN"));
            assert!(!body.contains("sk-test-birdlock"));
            Ok(canned(200, sse))
        });
        let text = ai_analyze(
            "sk-test-birdlock",
            "gpt-4o",
            "https://example.test/v1/",
            "REPORT-TOKEN",
            &client,
        )
        .unwrap();
        assert_eq!(text, "Hello");
    }

    #[test]
    fn ai_errors_are_distinct_and_hide_the_key() {
        let key = "sk-test-birdlock";
        let unauthorized = FnClient(|_: &Request| Ok(canned(401, "nope")));
        let limited = FnClient(|_: &Request| Ok(canned(429, format!("slow down {key}"))));
        let other = FnClient(|_: &Request| Ok(canned(500, format!("boom {key}"))));
        let err401 =
            ai_analyze(key, "m", "https://example.test/v1", "x", &unauthorized).unwrap_err();
        let err429 = ai_analyze(key, "m", "https://example.test/v1", "x", &limited).unwrap_err();
        let err500 = ai_analyze(key, "m", "https://example.test/v1", "x", &other).unwrap_err();
        assert!(err401.contains("401"), "{err401}");
        assert!(err429.contains("429"), "{err429}");
        assert!(err500.contains("500"), "{err500}");
        assert_ne!(err401, err429);
        assert!(!err401.contains(key));
        assert!(!err429.contains(key));
        assert!(!err500.contains(key));
        assert!(err500.contains("[redacted]"));
    }

    #[test]
    fn force_update_rejects_bad_hash_and_does_not_write_dest() {
        let tmp = Tmp::new("bad-hash");
        let dest = tmp.path.join("db.json");
        fs::write(&dest, b"keep-me").unwrap();
        let client = Scripted::new(vec![
            Ok(canned(
                200,
                r#"{"data_url":"https://cdn.test/maigret.json","data_sha256":"0000000000000000000000000000000000000000000000000000000000000000","sites_count":3,"min_maigret_version":"99.0.0"}"#,
            )),
            Ok(canned(200, b"not-the-database")),
        ]);
        let err = force_update(&dest, &client).unwrap_err();
        assert!(err.contains("SHA-256"), "{err}");
        assert_eq!(fs::read(&dest).unwrap(), b"keep-me");
        let seen = client.seen.lock().unwrap();
        assert_eq!(seen[0].url, META_URL);
        assert_eq!(seen[1].url, "https://cdn.test/maigret.json");
    }

    #[test]
    fn force_update_writes_after_hash_matches() {
        let body = br#"{"sites":{"Demo":{"url":"https://example.test/{username}"}}}"#;
        let hash = crate::sha256::sha256_hex(body);
        let meta = format!(
            r#"{{"data_url":"https://cdn.test/maigret.json","data_sha256":"{hash}","sites_count":1,"min_maigret_version":"99.0.0"}}"#
        );
        let client = Scripted::new(vec![Ok(canned(200, meta)), Ok(canned(200, body))]);
        let tmp = Tmp::new("good-hash");
        let dest = tmp.path.join("nested").join("db.json");
        force_update(&dest, &client).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), body);
    }

    #[test]
    fn rfc3339_roundtrip() {
        assert_eq!(format_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_rfc3339(1_700_000_000), "2023-11-14T22:13:20Z");
        for stamp in [0u64, 1, 86_400, 1_700_000_000] {
            let text = format_rfc3339(stamp);
            assert_eq!(parse_rfc3339(&text), Some(stamp), "{text}");
        }
        assert_eq!(
            parse_rfc3339("2023-11-14T22:13:20.123Z"),
            Some(1_700_000_000)
        );
        assert_eq!(
            parse_rfc3339("2023-11-14T23:13:20+01:00"),
            Some(1_700_000_000)
        );
    }

    /// `resolve_db` reads `BIRDLOCK_HOME` itself. This test does not set a
    /// process-global path: it re-executes the harness with `BIRDLOCK_HOME`
    /// pointed at a temp directory so the real `~/.birdlock` is untouched.
    #[test]
    fn resolve_db_uses_birdlock_home() {
        if std::env::var("BIRDLOCK_RESOLVE_DB_TEST").ok().as_deref() == Some("1") {
            resolve_db_home_scenario();
            return;
        }
        let tmp = Tmp::new("home");
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.env("BIRDLOCK_HOME", &tmp.path)
            .env("BIRDLOCK_RESOLVE_DB_TEST", "1")
            .env("RUST_BACKTRACE", "1")
            .current_dir(&tmp.path)
            .arg("--exact")
            .arg("ops::tests::resolve_db_uses_birdlock_home")
            .arg("--test-threads=1");
        let output = cmd.output().expect("re-exec test harness");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && tmp.path.join("_resolved").is_file(),
            "resolve_db child failed\nstatus: {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
            output.status
        );
    }

    fn resolve_db_home_scenario() {
        let home = birdlock_home().unwrap();
        assert_eq!(
            home,
            PathBuf::from(std::env::var_os("BIRDLOCK_HOME").unwrap())
        );
        let state_path = home.join("maigret-update.json");
        let cache = home.join("maigret-data.json");

        let err = resolve_db(None, None, false, &Boom).unwrap_err();
        assert_eq!(err, "no database");
        assert!(!state_path.exists());

        let explicit = home.join("custom.json");
        fs::write(&explicit, b"custom").unwrap();
        assert_eq!(
            resolve_db(Some(&explicit), None, true, &Boom).unwrap(),
            explicit
        );
        let missing = home.join("missing.json");
        let err = resolve_db(Some(&missing), Some(&explicit), true, &Boom).unwrap_err();
        assert!(err.contains(&missing.display().to_string()), "{err}");

        let bundled = home.join("bundled.json");
        fs::write(&bundled, b"bundled-db").unwrap();
        assert_eq!(
            resolve_db(None, Some(&bundled), false, &Boom).unwrap(),
            bundled
        );
        assert!(!state_path.exists());

        assert_eq!(
            resolve_db(None, Some(&bundled), true, &Offline).unwrap(),
            bundled
        );
        let state = fs::read_to_string(&state_path).unwrap();
        assert!(state.contains("last_check_at"), "{state}");
        assert_eq!(fs::read(&bundled).unwrap(), b"bundled-db");
        assert_eq!(
            resolve_db(None, Some(&bundled), true, &Boom).unwrap(),
            bundled
        );

        fs::write(&cache, b"cached-db").unwrap();
        assert_eq!(
            resolve_db(None, Some(&bundled), false, &Boom).unwrap(),
            cache
        );

        fs::write(
            &state_path,
            r#"{"last_check_at":"1970-01-01T00:00:00Z","data_sha256":"old"}"#,
        )
        .unwrap();
        let bad = Scripted::new(vec![
            Ok(canned(
                200,
                r#"{"data_url":"https://cdn.test/db.json","data_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","sites_count":2,"min_maigret_version":"99.0.0"}"#,
            )),
            Ok(canned(200, b"not-the-bytes")),
        ]);
        assert_eq!(resolve_db(None, Some(&bundled), true, &bad).unwrap(), cache);
        assert_eq!(fs::read(&cache).unwrap(), b"cached-db");
        let state = json::parse(&fs::read_to_string(&state_path).unwrap()).unwrap();
        let stamp = state.get("last_check_at").and_then(|v| v.as_str()).unwrap();
        assert!(parse_rfc3339(stamp).unwrap() > 1_600_000_000, "{stamp}");

        let body = br#"{"sites":{"X":1}}"#;
        let hash = crate::sha256::sha256_hex(body);
        fs::write(&state_path, r#"{"last_check_at":"1970-01-01T00:00:00Z"}"#).unwrap();
        let meta = format!(
            r#"{{"data_url":"https://cdn.test/db.json","data_sha256":"{hash}","sites_count":1,"min_maigret_version":"99.0.0"}}"#
        );
        let good = Scripted::new(vec![Ok(canned(200, meta)), Ok(canned(200, body))]);
        assert_eq!(
            resolve_db(None, Some(&bundled), true, &good).unwrap(),
            cache
        );
        assert_eq!(fs::read(&cache).unwrap(), body);
        let state_text = fs::read_to_string(&state_path).unwrap();
        assert!(state_text.contains(&hash), "{state_text}");

        fs::write(
            &state_path,
            format!(r#"{{"last_check_at":"1970-01-01T00:00:00Z","data_sha256":"{hash}"}}"#),
        )
        .unwrap();
        let urls = Mutex::new(Vec::new());
        let hash_for_client = hash.clone();
        let meta_only = FnClient(|req: &Request| {
            urls.lock().unwrap().push(req.url.clone());
            if req.url == META_URL {
                let body = format!(
                    r#"{{"data_url":"https://cdn.test/should-not-download","data_sha256":"{hash_for_client}","sites_count":9,"min_maigret_version":"99.0.0"}}"#
                );
                return Ok(canned(200, body));
            }
            Err(format!("downloaded {}", req.url))
        });
        assert_eq!(
            resolve_db(None, Some(&bundled), true, &meta_only).unwrap(),
            cache
        );
        assert_eq!(urls.lock().unwrap().as_slice(), [META_URL]);
        assert_eq!(fs::read(&cache).unwrap(), body);

        fs::write(home.join("_resolved"), b"ok").unwrap();
    }
}
