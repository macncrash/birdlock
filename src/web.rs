//! Local web UI. Bind 127.0.0.1 unless the caller passes another address.

use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use crate::dossier;
use crate::http::HttpClient;
use crate::maigret_db::MaigretDb;
use crate::maigret_scan::ScanOptions;

const MAX_REQUEST: usize = 64 * 1024;
const USER_AGENT: &str =
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:128.0) Gecko/20100101 Firefox/128.0";

const CSS: &str = "\
body{font-family:ui-sans-serif,system-ui,sans-serif;background:#1b1e22;color:#e8eaed;margin:0}\
main{max-width:42rem;margin:0 auto;padding:2rem 1.25rem;line-height:1.45}\
a{color:#f2d15a}\
label{display:block;margin:1rem 0 .35rem}\
input[type=text]{width:100%;box-sizing:border-box;padding:.55rem .6rem;background:#111;color:#eee;border:1px solid #444;border-radius:4px}\
.checks label{display:flex;gap:.5rem;align-items:center;margin:.45rem 0}\
button{margin-top:1.25rem;padding:.7rem 1.1rem;background:#f2d15a;color:#111;border:0;border-radius:4px;font-weight:600;cursor:pointer}\
li{margin:.35rem 0}\
.error{color:#ffb4a8}\
.muted{color:#a8b0b8}\
";

static NEXT_ID: AtomicU64 = AtomicU64::new(1);
static DOSSIERS: LazyLock<Mutex<HashMap<String, Stored>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub struct WebOptions<'a> {
    pub bind: &'a str,
    pub db_path: &'a Path,
    pub client: &'a dyn HttpClient,
}

struct State<'a> {
    db_path: &'a Path,
    client: &'a dyn HttpClient,
}

struct Response {
    status: u16,
    content_type: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

#[derive(Clone)]
struct Stored {
    username: String,
    hits: Vec<dossier::Hit>,
    txt: Vec<u8>,
    csv: Vec<u8>,
    json: Vec<u8>,
    html: Vec<u8>,
    pdf: Vec<u8>,
    graph: Vec<u8>,
    xmind: Vec<u8>,
    md: Vec<u8>,
}

enum ReadFail {
    Closed,
    Respond(Response),
}

struct Incoming {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

pub fn serve(opts: &WebOptions<'_>) -> Result<(), String> {
    let listener = TcpListener::bind(opts.bind).map_err(|e| format!("bind {}: {e}", opts.bind))?;
    let state = State {
        db_path: opts.db_path,
        client: opts.client,
    };
    let stop = AtomicBool::new(false);
    accept_loop(listener, &state, &stop)
}

fn accept_loop(listener: TcpListener, state: &State<'_>, stop: &AtomicBool) -> Result<(), String> {
    loop {
        if stop.load(Ordering::SeqCst) {
            return Ok(());
        }
        let (mut stream, _) = match listener.accept() {
            Ok(pair) => pair,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("accept: {e}")),
        };
        if stop.load(Ordering::SeqCst) {
            return Ok(());
        }
        let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
        match read_request(&mut stream) {
            Ok(req) => {
                if req.method == "POST"
                    && req.target.split('?').next() == Some("/search")
                    && !form_content_type(&req.headers)
                {
                    let _ = write_response(
                        &mut stream,
                        &plain(
                            415,
                            "POST /search requires application/x-www-form-urlencoded",
                        ),
                    );
                    continue;
                }
                let body = match String::from_utf8(req.body) {
                    Ok(body) => body,
                    Err(_) => {
                        let _ = write_response(&mut stream, &plain(400, "body is not utf-8"));
                        continue;
                    }
                };
                let resp = handle(&req.method, &req.target, &body, state);
                let _ = write_response(&mut stream, &resp);
            }
            Err(ReadFail::Closed) => {}
            Err(ReadFail::Respond(resp)) => {
                let _ = write_response(&mut stream, &resp);
            }
        }
    }
}

fn read_request(stream: &mut TcpStream) -> Result<Incoming, ReadFail> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() >= MAX_REQUEST {
            return Err(ReadFail::Respond(plain(413, "request too large")));
        }
        let space = MAX_REQUEST - buf.len();
        let take = space.min(tmp.len());
        let n = read_some(stream, &mut tmp[..take])?;
        if n == 0 {
            if buf.is_empty() {
                return Err(ReadFail::Closed);
            }
            return Err(ReadFail::Respond(plain(400, "incomplete request")));
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| ReadFail::Respond(plain(400, "headers are not utf-8")))?;
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    if parts.next().is_some() || method.is_empty() || target.is_empty() || version.is_empty() {
        return Err(ReadFail::Respond(plain(400, "bad request line")));
    }
    if version != "HTTP/1.0" && version != "HTTP/1.1" {
        return Err(ReadFail::Respond(plain(
            505,
            "only HTTP/1.0 and HTTP/1.1 are accepted",
        )));
    }
    if method.chars().any(|c| c.is_control() || c == '\u{7f}') {
        return Err(ReadFail::Respond(plain(400, "bad method")));
    }
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(ReadFail::Respond(plain(400, "bad header")));
        };
        if name.is_empty() || name.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(ReadFail::Respond(plain(400, "bad header name")));
        }
        headers.push((name.to_string(), value.trim().to_string()));
    }
    let mut content_length = None;
    for (name, value) in &headers {
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(ReadFail::Respond(plain(
                400,
                "transfer-encoding is not supported",
            )));
        }
        if name.eq_ignore_ascii_case("content-length") {
            let parsed: usize = value
                .parse()
                .map_err(|_| ReadFail::Respond(plain(400, "bad content-length")))?;
            if let Some(prev) = content_length {
                if prev != parsed {
                    return Err(ReadFail::Respond(plain(400, "conflicting content-length")));
                }
            }
            content_length = Some(parsed);
        }
    }
    let body_at = header_end + 4;
    let need = content_length.unwrap_or(0);
    if body_at > MAX_REQUEST || need > MAX_REQUEST - body_at {
        return Err(ReadFail::Respond(plain(413, "request too large")));
    }
    let mut body = buf[body_at..].to_vec();
    while body.len() < need {
        let n = read_some(stream, &mut tmp)?;
        if n == 0 {
            return Err(ReadFail::Respond(plain(400, "truncated body")));
        }
        let room = need - body.len();
        if n > room {
            body.extend_from_slice(&tmp[..room]);
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(need);
    Ok(Incoming {
        method: method.to_string(),
        target: target.to_string(),
        headers,
        body,
    })
}

fn read_some(stream: &mut TcpStream, tmp: &mut [u8]) -> Result<usize, ReadFail> {
    loop {
        match stream.read(tmp) {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::TimedOut || e.kind() == ErrorKind::WouldBlock => {
                return Err(ReadFail::Respond(plain(408, "request timeout")));
            }
            Err(e) => return Err(ReadFail::Respond(plain(400, &format!("read: {e}")))),
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn form_content_type(headers: &[(String, String)]) -> bool {
    let Some((_, value)) = headers
        .iter()
        .rev()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
    else {
        return true;
    };
    value
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .eq_ignore_ascii_case("application/x-www-form-urlencoded")
}

fn write_response(stream: &mut TcpStream, resp: &Response) -> std::io::Result<()> {
    let mut out = Vec::with_capacity(resp.body.len() + 256);
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        resp.status,
        reason(resp.status),
        resp.content_type,
        resp.body.len()
    );
    out.extend_from_slice(head.as_bytes());
    for (name, value) in &resp.headers {
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&resp.body);
    stream.write_all(&out)?;
    stream.flush()
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        302 => "Found",
        400 => "Bad Request",
        404 => "Not Found",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        500 => "Internal Server Error",
        505 => "HTTP Version Not Supported",
        _ => "Error",
    }
}

fn handle(method: &str, path: &str, body: &str, state: &State<'_>) -> Response {
    if forbidden_target(path) {
        return not_found();
    }
    let route = path.split('?').next().unwrap_or(path);
    if method == "GET" && route == "/" {
        return index_page();
    }
    if method == "POST" && route == "/search" {
        return start_search(body, state);
    }
    if method == "GET" {
        if let Some(id) = route.strip_prefix("/results/") {
            return results_page(id);
        }
        if route.starts_with("/reports/") {
            return report_page(route);
        }
    }
    not_found()
}

fn results_page(id: &str) -> Response {
    if !valid_token(id) {
        return not_found();
    }
    let stored = {
        let map = lock_dossiers();
        match map.get(id) {
            Some(stored) => stored.clone(),
            None => return not_found(),
        }
    };
    let mut claimed = String::new();
    let mut count = 0usize;
    for hit in &stored.hits {
        if !hit.status.eq_ignore_ascii_case("claimed") {
            continue;
        }
        count += 1;
        let tags = if hit.tags.is_empty() {
            String::new()
        } else {
            format!(
                " <span class=\"muted\">({})</span>",
                escape(&hit.tags.join(", "))
            )
        };
        let site = escape(&hit.site);
        let link = if safe_http_url(&hit.url) {
            format!("<a href=\"{}\">{}</a>", escape(&hit.url), site)
        } else {
            site
        };
        claimed.push_str(&format!("<li>{link}{tags}</li>"));
    }
    let accounts = if count == 0 {
        "<p>No claimed accounts.</p>".to_string()
    } else {
        format!("<ul>{claimed}</ul>")
    };
    let id_esc = escape(id);
    let links = ["txt", "csv", "json", "html", "pdf", "graph", "xmind", "md"]
        .iter()
        .map(|kind| format!("<a href=\"/reports/{id_esc}/{kind}\">{kind}</a>"))
        .collect::<Vec<_>>()
        .join(" ");
    page(
        200,
        "Results",
        &format!(
            "<main><h1>Results for {}</h1>\
             <p><a href=\"/\">New search</a></p>\
             <p>Downloads: {links}</p>\
             <h2>Claimed accounts</h2>{accounts}</main>",
            escape(&stored.username)
        ),
    )
}

fn report_page(path: &str) -> Response {
    let Some(rest) = path.strip_prefix("/reports/") else {
        return not_found();
    };
    let Some((id, kind)) = rest.split_once('/') else {
        return not_found();
    };
    if rest.matches('/').count() != 1 || !valid_token(id) || !valid_token(kind) {
        return not_found();
    }
    let stored = {
        let map = lock_dossiers();
        match map.get(id) {
            Some(stored) => stored.clone(),
            None => return not_found(),
        }
    };
    let Some((content_type, bytes)) = report_body(&stored, kind) else {
        return not_found();
    };
    let mut resp = Response {
        status: 200,
        content_type: content_type.to_string(),
        headers: vec![(
            "Content-Disposition".into(),
            format!("attachment; filename=\"report.{kind}\""),
        )],
        body: bytes.to_vec(),
    };
    if kind == "graph" {
        resp.headers[0].1 = "attachment; filename=\"graph.html\"".into();
    }
    resp
}

fn report_body<'a>(stored: &'a Stored, kind: &str) -> Option<(&'static str, &'a [u8])> {
    match kind {
        "txt" => Some(("text/plain; charset=utf-8", &stored.txt)),
        "csv" => Some(("text/csv; charset=utf-8", &stored.csv)),
        "json" => Some(("application/json; charset=utf-8", &stored.json)),
        "html" => Some(("text/html; charset=utf-8", &stored.html)),
        "pdf" => Some(("application/pdf", &stored.pdf)),
        "graph" => Some(("text/html; charset=utf-8", &stored.graph)),
        "xmind" => Some(("application/vnd.xmind.workbook", &stored.xmind)),
        "md" => Some(("text/markdown; charset=utf-8", &stored.md)),
        _ => None,
    }
}

fn start_search(body: &str, state: &State<'_>) -> Response {
    let form = parse_form(body);
    let username = form_value(&form, "username")
        .or_else(|| form_value(&form, "usernames"))
        .unwrap_or("")
        .trim()
        .to_string();
    if username.is_empty() || username.chars().any(|c| c.is_control()) {
        return error_page("A username is required.");
    }
    let text = match std::fs::read_to_string(state.db_path) {
        Ok(text) => text,
        Err(e) => return error_page(&format!("could not read database: {e}")),
    };
    let db = match MaigretDb::parse(&text) {
        Ok(db) => db,
        Err(e) => return error_page(&format!("could not parse database: {e}")),
    };
    let all_sites = form_flag(&form, &["all_sites", "all-sites"]);
    let mut parsing = !form_flag(&form, &["disable_parsing", "disable_extracting"]);
    if let Some(value) = form_value(&form, "parsing") {
        parsing = !matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "off" | "no"
        );
    }
    let opts = ScanOptions {
        timeout: Duration::from_secs(30),
        jobs: 20,
        proxy: None,
        user_agent: USER_AGENT.to_string(),
        top: if all_sites { None } else { Some(500) },
        tags: form_tags(&form),
        excluded_tags: Vec::new(),
        names: Vec::new(),
        include_disabled: false,
        parsing,
        recurse: true,
        cookies: Vec::new(),
        dump_dir: None,
    };
    let roots = [(username.clone(), "username".to_string())];
    // The server client is unused until scan accepts one.
    let _ = state.client;
    let found = crate::maigret_scan::search(&db, &roots, &opts);
    let hits = found
        .iter()
        .map(|hit| dossier::Hit {
            username: hit.username.clone(),
            id_type: hit.id_type.clone(),
            site: hit.site.clone(),
            url: hit.url.clone(),
            status: hit.status.as_str().to_string(),
            error: hit.error.clone(),
            tags: hit.tags.clone(),
            rank: hit.rank,
            ids: hit.ids.clone(),
        })
        .collect::<Vec<_>>();
    let stored = Stored {
        username: username.clone(),
        txt: dossier::txt(&username, &hits).into_bytes(),
        csv: dossier::csv(&username, &hits).into_bytes(),
        json: dossier::json(&username, &hits, false).into_bytes(),
        html: dossier::html(&username, &hits).into_bytes(),
        pdf: dossier::pdf(&username, &hits),
        graph: dossier::graph(&username, &hits).into_bytes(),
        xmind: dossier::xmind(&username, &hits),
        md: dossier::markdown(&username, &hits).into_bytes(),
        hits,
    };
    let id = fresh_id();
    lock_dossiers().insert(id.clone(), stored);
    redirect(&format!("/results/{id}"))
}

fn index_page() -> Response {
    page(
        200,
        "Birdlock",
        "<main>\
<h1>Birdlock</h1>\
<p class=\"muted\">Search a local Maigret site list. Nothing is loaded from the network by this page.</p>\
<form method=\"post\" action=\"/search\">\
<label for=\"username\">Username</label>\
<input id=\"username\" name=\"username\" type=\"text\" autocomplete=\"username\" required>\
<label for=\"tags\">Tags (optional)</label>\
<input id=\"tags\" name=\"tags\" type=\"text\" placeholder=\"gaming, coding\">\
<div class=\"checks\">\
<label><input type=\"checkbox\" name=\"all_sites\" value=\"on\"> Search all sites</label>\
<label><input type=\"checkbox\" name=\"disable_parsing\" value=\"on\"> Turn parsing off</label>\
</div>\
<button type=\"submit\">Search</button>\
</form>\
</main>",
    )
}

fn error_page(message: &str) -> Response {
    page(
        200,
        "Search failed",
        &format!(
            "<main><h1>Search failed</h1><p class=\"error\">{}</p><p><a href=\"/\">Back</a></p></main>",
            escape(message)
        ),
    )
}

fn not_found() -> Response {
    page(
        404,
        "Not found",
        "<main><h1>Not found</h1><p><a href=\"/\">Back</a></p></main>",
    )
}

fn page(status: u16, title: &str, inner: &str) -> Response {
    let body = format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>{}</title>\n<style>\n{CSS}\n</style>\n</head>\n<body>\n{inner}\n</body>\n</html>\n",
        escape(title)
    );
    Response {
        status,
        content_type: "text/html; charset=utf-8".into(),
        headers: Vec::new(),
        body: body.into_bytes(),
    }
}

fn plain(status: u16, message: &str) -> Response {
    Response {
        status,
        content_type: "text/plain; charset=utf-8".into(),
        headers: Vec::new(),
        body: message.as_bytes().to_vec(),
    }
}

fn redirect(location: &str) -> Response {
    let body = format!(
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>Redirect</title></head>\
         <body><a href=\"{}\">Results</a></body></html>\n",
        escape(location)
    );
    Response {
        status: 302,
        content_type: "text/html; charset=utf-8".into(),
        headers: vec![("Location".into(), location.to_string())],
        body: body.into_bytes(),
    }
}

fn lock_dossiers() -> std::sync::MutexGuard<'static, HashMap<String, Stored>> {
    DOSSIERS.lock().unwrap_or_else(|poison| poison.into_inner())
}

fn fresh_id() -> String {
    format!("r{}", NEXT_ID.fetch_add(1, Ordering::Relaxed))
}

fn forbidden_target(target: &str) -> bool {
    if target.chars().any(|c| c == '\0' || c == '\r' || c == '\n') {
        return true;
    }
    let path = target.split('?').next().unwrap_or(target);
    if path.chars().any(|c| c.is_control() || c == '\\') {
        return true;
    }
    let mut current = path.to_string();
    for _ in 0..4 {
        if path_is_dangerous(&current) {
            return true;
        }
        let decoded = percent_decode(&current);
        if decoded == current {
            return false;
        }
        current = decoded;
    }
    path_is_dangerous(&current)
}

fn path_is_dangerous(path: &str) -> bool {
    path.contains("..") || path.contains("://") || !path.starts_with('/')
}

fn valid_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn safe_http_url(url: &str) -> bool {
    let rest = if let Some(rest) = url.strip_prefix("https://") {
        rest
    } else if let Some(rest) = url.strip_prefix("http://") {
        rest
    } else {
        return false;
    };
    !rest.is_empty()
        && !url
            .chars()
            .any(|c| c.is_control() || matches!(c, ' ' | '"' | '\'' | '<' | '>' | '\\'))
}

fn parse_form(body: &str) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    for pair in body.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        pairs.push((percent_decode_form(key), percent_decode_form(value)));
    }
    pairs
}

fn form_value<'a>(pairs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    pairs
        .iter()
        .rev()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

fn form_flag(pairs: &[(String, String)], names: &[&str]) -> bool {
    pairs.iter().any(|(key, value)| {
        names.contains(&key.as_str())
            && !matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "0" | "false" | "off" | "no"
            )
    })
}

fn form_tags(pairs: &[(String, String)]) -> Vec<String> {
    let mut tags = Vec::new();
    for (key, value) in pairs {
        if key != "tags" && key != "tag" {
            continue;
        }
        for part in value.split(|c: char| c == ',' || c.is_whitespace()) {
            let part = part.trim();
            if !part.is_empty() {
                tags.push(part.to_string());
            }
        }
    }
    tags
}

fn percent_decode_form(input: &str) -> String {
    percent_decode(&input.replace('+', " "))
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use super::*;
    use crate::http::{Request, Response as HttpResponse};

    struct UnusedClient;

    impl HttpClient for UnusedClient {
        fn execute(&self, request: &Request) -> Result<HttpResponse, String> {
            let _ = request;
            Err("unused".into())
        }
    }

    fn call(path: &Path, method: &str, route: &str, body: &str) -> Response {
        let client = UnusedClient;
        let state = State {
            db_path: path,
            client: &client,
        };
        handle(method, route, body, &state)
    }

    fn text_of(resp: &Response) -> String {
        String::from_utf8_lossy(&resp.body).into_owned()
    }

    #[test]
    fn get_root_contains_a_form() {
        let _listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let resp = call(Path::new("/no/such/birdlock-web.json"), "GET", "/", "");
        assert_eq!(resp.status, 200);
        assert!(resp.content_type.starts_with("text/html"));
        let body = text_of(&resp);
        let lower = body.to_ascii_lowercase();
        assert!(lower.contains("<form"), "{body}");
        assert!(lower.contains("name=\"username\""));
        assert!(lower.contains("name=\"tags\""));
        assert!(lower.contains("name=\"all_sites\""));
        assert!(lower.contains("name=\"disable_parsing\""));
        assert!(lower.contains("action=\"/search\""));
        assert!(!lower.contains("http://") && !lower.contains("https://"));
    }

    #[test]
    fn bad_path_is_404() {
        let resp = call(Path::new("/no/such/birdlock-web.json"), "GET", "/nope", "");
        assert_eq!(resp.status, 404);
        let scheme = call(
            Path::new("/no/such/birdlock-web.json"),
            "GET",
            "http://evil.example/secret",
            "",
        );
        assert_eq!(scheme.status, 404);
        let post_root = call(Path::new("/no/such/birdlock-web.json"), "POST", "/", "");
        assert_eq!(post_root.status, 404);
    }

    #[test]
    fn report_id_with_dotdot_is_404() {
        let missing = Path::new("/no/such/birdlock-web.json");
        for path in [
            "/reports/../txt",
            "/reports/..",
            "/reports/%2e%2e/txt",
            "/reports/%2E%2E/json",
            "/foo/../../etc/passwd",
            "/reports/abc/../../txt",
        ] {
            let resp = call(missing, "GET", path, "");
            assert_eq!(resp.status, 404, "{path}");
        }
    }

    #[test]
    fn missing_database_returns_error_page() {
        let path = Path::new("/no/such/birdlock-web-missing-database.json");
        let expected = std::fs::read_to_string(path)
            .expect_err("missing")
            .to_string();
        let resp = call(path, "POST", "/search", "username=alice&tags=photo");
        assert_eq!(resp.status, 200);
        assert!(resp.content_type.starts_with("text/html"));
        let body = text_of(&resp);
        assert!(body.contains(&expected), "{body}");
        assert!(body.to_ascii_lowercase().contains("<html"), "{body}");
    }

    #[test]
    fn bad_database_json_is_shown() {
        let path = temp_path("bad");
        std::fs::write(&path, b"not-json").unwrap();
        let expected = MaigretDb::parse("not-json").expect_err("parse");
        let resp = call(&path, "POST", "/search", "username=ada");
        let body = text_of(&resp);
        assert_eq!(resp.status, 200);
        assert!(body.contains(&expected), "{body}");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn search_stores_reports_for_download() {
        let path = temp_path("empty");
        std::fs::write(&path, b"{}").unwrap();
        let resp = call(
            &path,
            "POST",
            "/search",
            "username=ada&tags=photo,coding&all_sites=on&disable_parsing=on",
        );
        assert_eq!(resp.status, 302, "{}", text_of(&resp));
        let location = resp
            .headers
            .iter()
            .find(|(name, _)| name == "Location")
            .map(|(_, value)| value.clone())
            .expect("location");
        assert!(location.starts_with("/results/"), "{location}");
        let id = location.trim_start_matches("/results/");
        assert!(valid_token(id), "{id}");
        let page = call(&path, "GET", &location, "");
        assert_eq!(page.status, 200);
        let html = text_of(&page);
        assert!(html.contains("ada"), "{html}");
        assert!(html.contains("No claimed accounts"), "{html}");
        for (kind, content_type) in [
            ("txt", "text/plain"),
            ("csv", "text/csv"),
            ("json", "application/json"),
            ("html", "text/html"),
            ("pdf", "application/pdf"),
            ("graph", "text/html"),
            ("xmind", "application/vnd.xmind.workbook"),
            ("md", "text/markdown"),
        ] {
            let report = call(&path, "GET", &format!("/reports/{id}/{kind}"), "");
            assert_eq!(report.status, 200, "{kind}");
            assert!(
                report.content_type.starts_with(content_type),
                "{kind} {}",
                report.content_type
            );
        }
        let bad_kind = call(&path, "GET", &format!("/reports/{id}/exe"), "");
        assert_eq!(bad_kind.status, 404);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn live_accept_loop_stops_when_the_flag_drops() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_for_thread = Arc::clone(&stop);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let client = UnusedClient;
                let db = Path::new("/no/such/birdlock-web-live.json");
                let state = State {
                    db_path: db,
                    client: &client,
                };
                accept_loop(listener, &state, &stop_for_thread).expect("accept loop");
            });
            let _wake = Wake {
                stop: Arc::clone(&stop),
                addr,
            };
            let ok = exchange(
                addr,
                b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            );
            let ok_text = String::from_utf8_lossy(&ok);
            assert!(ok_text.starts_with("HTTP/1.1 200 "), "{ok_text}");
            assert!(ok_text.to_ascii_lowercase().contains("<form"), "{ok_text}");

            let missing = exchange(
                addr,
                b"GET /reports/../txt HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            );
            let missing_text = String::from_utf8_lossy(&missing);
            assert!(missing_text.starts_with("HTTP/1.1 404 "), "{missing_text}");

            let version = exchange(addr, b"GET / HTTP/2.0\r\nHost: 127.0.0.1\r\n\r\n");
            let version_text = String::from_utf8_lossy(&version);
            assert!(version_text.starts_with("HTTP/1.1 505 "), "{version_text}");

            let proxy = exchange(
                addr,
                b"GET http://evil.example/ HTTP/1.1\r\nHost: evil.example\r\n\r\n",
            );
            let proxy_text = String::from_utf8_lossy(&proxy);
            assert!(proxy_text.starts_with("HTTP/1.1 404 "), "{proxy_text}");
        });
    }

    struct Wake {
        stop: Arc<AtomicBool>,
        addr: std::net::SocketAddr,
    }

    impl Drop for Wake {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            let _ = TcpStream::connect_timeout(&self.addr, Duration::from_secs(2));
        }
    }

    fn exchange(addr: std::net::SocketAddr, request: &[u8]) -> Vec<u8> {
        let mut stream = TcpStream::connect(addr).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        stream.write_all(request).unwrap();
        let _ = stream.shutdown(Shutdown::Write);
        let mut buf = Vec::new();
        let mut tmp = [0u8; 2048];
        loop {
            match stream.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                Err(e) if e.kind() == ErrorKind::TimedOut || e.kind() == ErrorKind::WouldBlock => {
                    break;
                }
                Err(e) => panic!("read response: {e}"),
            }
        }
        buf
    }

    fn temp_path(label: &str) -> PathBuf {
        static N: AtomicU64 = AtomicU64::new(1);
        let n = N.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "birdlock-web-{label}-{}-{n}.json",
            std::process::id()
        ))
    }
}
