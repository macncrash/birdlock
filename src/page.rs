//! Fetch one public page and keep the title, description, names, and links.
//! The HTML itself is not stored.

use std::time::Duration;

use crate::case::{self, Record};
use crate::http::{HttpClient, Request, Response};

const TITLE_MAX: usize = 200;
const DESC_MAX: usize = 500;
const LINK_CAP: usize = 40;
const NAME_CAP: usize = 20;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PageExtract {
    pub title: String,
    pub description: String,
    pub links: Vec<String>,
    pub names: Vec<(String, String)>,
}

pub fn pending(records: &[Record]) -> Vec<String> {
    let have = case::fetched_urls(records);
    case::found_urls(records)
        .into_iter()
        .filter(|url| !have.iter().any(|got| got == url))
        .collect()
}

pub fn fetch(
    http: &dyn HttpClient,
    url: &str,
    timeout: Duration,
    proxy: Option<&str>,
    user_agent: &str,
) -> Record {
    let mut record = Record::new("page", url, "url", "error");
    record.url = url.to_string();
    if !is_web(url) {
        record.detail = format!("refusing non-http url {url}");
        return record;
    }
    let request = Request {
        method: "GET".into(),
        url: url.to_string(),
        headers: Vec::new(),
        body: None,
        timeout,
        proxy: proxy.map(str::to_string),
        redirects: true,
        user_agent: user_agent.to_string(),
    };
    match http.execute(&request) {
        Ok(response) => fill_fetched(&mut record, &response),
        Err(err) => record.detail = one_line(&err),
    }
    record
}

pub fn extract(base_url: &str, body: &str) -> PageExtract {
    let bytes = body.as_bytes();
    let mut title = String::new();
    let mut og_title = String::new();
    let mut description = String::new();
    let mut desc_rank = 0u8;
    let mut links = Vec::new();
    let mut names = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        if ascii_starts_with_ignore_case(&bytes[i..], b"<!--") {
            if let Some(end) = body[i + 4..].find("-->") {
                i = i + 4 + end + 3;
            } else {
                break;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 1;
            continue;
        }
        let name_at = i + 1;
        let mut j = name_at;
        while j < bytes.len() && is_tag_char(bytes[j]) {
            j += 1;
        }
        if j == name_at {
            i += 1;
            continue;
        }
        let tag = body[name_at..j].to_ascii_lowercase();
        let (attrs, after) = parse_attrs(body, j);
        if tag == "script" || tag == "style" || tag == "textarea" {
            i = skip_element(body, after, &tag);
            continue;
        }
        if tag == "title" && title.is_empty() {
            if let Some(close) = find_close(body, after, "title") {
                title = truncate(&clean_text(&body[after..close]), TITLE_MAX);
                i = skip_element(body, after, "title");
                continue;
            }
        }
        if tag == "meta" {
            consider_meta(
                &attrs,
                &mut description,
                &mut desc_rank,
                &mut og_title,
                &mut names,
            );
        }
        if tag == "a" {
            if let Some(href) = attr(&attrs, "href") {
                if let Some(url) = resolve_url(base_url, href) {
                    push_unique(&mut links, url, LINK_CAP);
                }
            }
        }
        i = after;
    }
    if title.is_empty() && !og_title.is_empty() {
        title = truncate(&og_title, TITLE_MAX);
    }
    PageExtract {
        title,
        description: truncate(&description, DESC_MAX),
        links,
        names,
    }
}

fn fill_fetched(record: &mut Record, response: &Response) {
    let extracted = extract(&response.final_url, &response.text());
    record.status = "fetched".into();
    record.name = extracted.title;
    record.url = response.final_url.clone();
    record.detail = extracted.description;
    record.http_status = Some(response.status);
    record.links = extracted.links;
    record.fields = extracted.names;
}

fn consider_meta(
    attrs: &[(String, String)],
    description: &mut String,
    desc_rank: &mut u8,
    og_title: &mut String,
    names: &mut Vec<(String, String)>,
) {
    let content = attr(attrs, "content").unwrap_or("");
    let content = clean_text(content);
    if content.is_empty() {
        return;
    }
    let name = attr(attrs, "name").unwrap_or("");
    let prop = attr(attrs, "property").unwrap_or("");
    let rank = description_rank(name, prop);
    if rank > *desc_rank {
        *desc_rank = rank;
        *description = content.clone();
    }
    if let Some(key) = name_key(name, prop) {
        if key == "og:title" && og_title.is_empty() {
            *og_title = content.clone();
        }
        if names.len() < NAME_CAP && !names.iter().any(|(have, _)| have == key) {
            names.push((key.to_string(), truncate(&content, DESC_MAX)));
        }
    }
}

fn description_rank(name: &str, prop: &str) -> u8 {
    let name = name.to_ascii_lowercase();
    let prop = prop.to_ascii_lowercase();
    if name == "description" {
        3
    } else if prop == "og:description" || name == "og:description" {
        2
    } else if prop == "twitter:description" || name == "twitter:description" {
        1
    } else {
        0
    }
}

fn name_key(name: &str, prop: &str) -> Option<&'static str> {
    let name = name.to_ascii_lowercase();
    let prop = prop.to_ascii_lowercase();
    if name == "author" {
        Some("author")
    } else if prop == "og:title" || name == "og:title" {
        Some("og:title")
    } else if prop == "og:site_name" || name == "og:site_name" {
        Some("og:site_name")
    } else if prop == "profile:username" || name == "profile:username" {
        Some("profile:username")
    } else if prop == "twitter:creator" || name == "twitter:creator" {
        Some("twitter:creator")
    } else {
        None
    }
}

fn resolve_url(base: &str, href: &str) -> Option<String> {
    let href = href.trim();
    if href.is_empty() || href.starts_with('#') || href.chars().any(char::is_whitespace) {
        return None;
    }
    let lower = href.to_ascii_lowercase();
    if lower.starts_with("javascript:")
        || lower.starts_with("mailto:")
        || lower.starts_with("data:")
        || lower.starts_with("tel:")
        || lower.starts_with("blob:")
    {
        return None;
    }
    let href = strip_fragment(href);
    if href.is_empty() {
        return None;
    }
    let absolute = if is_web(&href) {
        href
    } else if let Some(rest) = href.strip_prefix("//") {
        format!("{}://{rest}", scheme_of(base)?)
    } else if href.starts_with('/') {
        format!("{}{href}", origin_of(base)?)
    } else {
        format!("{}{href}", dir_of(base)?)
    };
    if is_web(&absolute) {
        Some(absolute)
    } else {
        None
    }
}

fn scheme_of(url: &str) -> Option<&str> {
    let (scheme, rest) = url.split_once("://")?;
    if scheme.is_empty() || rest.is_empty() {
        return None;
    }
    Some(scheme)
}

fn origin_of(url: &str) -> Option<String> {
    let scheme = scheme_of(url)?;
    let rest = url.split_once("://")?.1;
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    if host.is_empty() {
        return None;
    }
    Some(format!("{scheme}://{host}"))
}

fn dir_of(url: &str) -> Option<String> {
    let origin = origin_of(url)?;
    let rest = url.split_once("://")?.1;
    let path = rest.split(['?', '#']).next().unwrap_or("");
    let path = match path.find('/') {
        Some(at) => &path[at..],
        None => "",
    };
    let dir = if path.is_empty() || path == "/" {
        "/".to_string()
    } else if path.ends_with('/') {
        path.to_string()
    } else {
        match path.rfind('/') {
            Some(at) => path[..=at].to_string(),
            None => "/".to_string(),
        }
    };
    Some(format!("{origin}{dir}"))
}

fn strip_fragment(url: &str) -> String {
    url.split('#').next().unwrap_or(url).to_string()
}

fn parse_attrs(body: &str, mut j: usize) -> (Vec<(String, String)>, usize) {
    let bytes = body.as_bytes();
    let mut attrs = Vec::new();
    while j < bytes.len() && bytes[j] != b'>' {
        if bytes[j].is_ascii_whitespace() || bytes[j] == b'/' {
            j += 1;
            continue;
        }
        let start = j;
        while j < bytes.len()
            && bytes[j] != b'>'
            && bytes[j] != b'='
            && bytes[j] != b'/'
            && !bytes[j].is_ascii_whitespace()
        {
            j += 1;
        }
        if j == start {
            j += 1;
            continue;
        }
        let name = body[start..j].to_ascii_lowercase();
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        let mut value = String::new();
        if j < bytes.len() && bytes[j] == b'=' {
            j += 1;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && (bytes[j] == b'"' || bytes[j] == b'\'') {
                let quote = bytes[j];
                j += 1;
                let value_at = j;
                while j < bytes.len() && bytes[j] != quote {
                    j += 1;
                }
                value = decode_entities(&body[value_at..j]);
                if j < bytes.len() {
                    j += 1;
                }
            } else {
                let value_at = j;
                while j < bytes.len() && !bytes[j].is_ascii_whitespace() && bytes[j] != b'>' {
                    j += 1;
                }
                value = decode_entities(&body[value_at..j]);
            }
        }
        attrs.push((name, value));
    }
    if j < bytes.len() && bytes[j] == b'>' {
        j += 1;
    }
    (attrs, j)
}

fn find_close(body: &str, from: usize, tag: &str) -> Option<usize> {
    let bytes = body.as_bytes();
    let needle = format!("</{tag}");
    let needle = needle.as_bytes();
    let mut i = from;
    while i < bytes.len() {
        if bytes[i] == b'<' && ascii_starts_with_ignore_case(&bytes[i..], needle) {
            let mut k = i + needle.len();
            while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                k += 1;
            }
            if k < bytes.len() && bytes[k] == b'>' {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn skip_element(body: &str, from: usize, tag: &str) -> usize {
    match find_close(body, from, tag) {
        Some(start) => match body[start..].find('>') {
            Some(end) => start + end + 1,
            None => body.len(),
        },
        None => body.len(),
    }
}

fn attr<'a>(attrs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

fn clean_text(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut stripped = String::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            if let Some(end) = raw[i..].find('>') {
                i += end + 1;
                stripped.push(' ');
                continue;
            }
        }
        let ch = raw[i..].chars().next().unwrap_or('\u{FFFD}');
        stripped.push(ch);
        i += ch.len_utf8();
    }
    one_line(&decode_entities(&stripped))
}

fn decode_entities(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find('&') {
        out.push_str(&rest[..start]);
        rest = &rest[start..];
        if let Some(end) = rest.find(';') {
            let entity = &rest[..=end];
            if let Some(ch) = entity_char(entity) {
                out.push(ch);
                rest = &rest[end + 1..];
                continue;
            }
        }
        out.push('&');
        rest = &rest[1..];
    }
    out.push_str(rest);
    out
}

fn entity_char(entity: &str) -> Option<char> {
    match entity {
        "&amp;" => Some('&'),
        "&lt;" => Some('<'),
        "&gt;" => Some('>'),
        "&quot;" => Some('"'),
        "&apos;" | "&#39;" => Some('\''),
        "&nbsp;" => Some(' '),
        _ => {
            let inner = entity.strip_prefix("&#")?.strip_suffix(';')?;
            let code =
                if let Some(hex) = inner.strip_prefix('x').or_else(|| inner.strip_prefix('X')) {
                    u32::from_str_radix(hex, 16).ok()?
                } else {
                    inner.parse().ok()?
                };
            let ch = char::from_u32(code)?;
            if ch.is_control() && ch != '\n' && ch != '\t' {
                None
            } else {
                Some(ch)
            }
        }
    }
}

fn truncate(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        text.chars().take(max).collect()
    }
}

fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn push_unique(out: &mut Vec<String>, value: String, cap: usize) {
    if out.len() >= cap || out.iter().any(|item| item == &value) {
        return;
    }
    out.push(value);
}

fn is_tag_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
}

fn is_web(url: &str) -> bool {
    let url = url.trim().to_ascii_lowercase();
    url.starts_with("https://") || url.starts_with("http://")
}

fn ascii_starts_with_ignore_case(hay: &[u8], needle: &[u8]) -> bool {
    hay.len() >= needle.len() && hay[..needle.len()].eq_ignore_ascii_case(needle)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::case::Record;
    use crate::http::{HttpClient, Request, Response};

    const HTML: &str = r##"
        <html><head>
        <title>Hello &amp; Co</title>
        <meta content="A small &quot;page&quot;" name="description">
        <meta property="og:site_name" content="Example">
        <meta name="author" content="Ada">
        <meta property="og:description" content="ignored because description won">
        <script>var x = "<a href=\"https://evil.example/no\">";</script>
        <!-- <a href="https://evil.example/comment"> -->
        </head><body>
        <a href="/about">About</a>
        <a href="https://other.example/x#frag">Other</a>
        <a href="#top">Top</a>
        <a href="mailto:a@b.c">Mail</a>
        <a href="javascript:alert(1)">Js</a>
        <a href="data:text/plain,hi">Data</a>
        <a href="../c">Up</a>
        <a href="//cdn.example/a">Cdn</a>
        <a href="rel">Rel</a>
        </body></html>
    "##;

    #[test]
    fn extract_title_names_and_links() {
        let page = extract("https://example.com/dir/page", HTML);
        assert_eq!(page.title, "Hello & Co");
        assert_eq!(page.description, "A small \"page\"");
        assert_eq!(
            page.names,
            vec![
                ("og:site_name".into(), "Example".into()),
                ("author".into(), "Ada".into()),
            ]
        );
        assert_eq!(
            page.links,
            vec![
                "https://example.com/about".to_string(),
                "https://other.example/x".to_string(),
                "https://example.com/dir/../c".to_string(),
                "https://cdn.example/a".to_string(),
                "https://example.com/dir/rel".to_string(),
            ]
        );
    }

    #[test]
    fn title_falls_back_to_og_title_and_caps_links() {
        let mut html = String::from(r#"<meta property="og:title" content="From the tag">"#);
        for n in 0..45 {
            html.push_str(&format!(r#"<a href="/p{n}">x</a>"#));
        }
        let page = extract("https://example.com/a/b", &html);
        assert_eq!(page.title, "From the tag");
        assert_eq!(page.links.len(), 40);
        assert_eq!(page.links[0], "https://example.com/p0");
        assert!(page
            .names
            .iter()
            .any(|(k, v)| k == "og:title" && v == "From the tag"));
    }

    #[test]
    fn pending_skips_urls_already_fetched() {
        let mut found = Record::new("account", "jane", "user", "found");
        found.url = "https://example.com/jane".into();
        let mut other = Record::new("account", "jane", "user", "found");
        other.url = "https://example.com/other".into();
        let mut page = Record::new("page", "https://example.com/jane", "url", "fetched");
        page.url = "https://example.com/jane".into();
        assert_eq!(
            pending(&[found, other, page]),
            vec!["https://example.com/other".to_string()]
        );
    }

    struct Fixed {
        status: u16,
        final_url: String,
        body: String,
        err: Option<String>,
    }

    impl HttpClient for Fixed {
        fn execute(&self, _request: &Request) -> Result<Response, String> {
            if let Some(err) = &self.err {
                return Err(err.clone());
            }
            Ok(Response {
                status: self.status,
                final_url: self.final_url.clone(),
                headers: Vec::new(),
                cookies: Vec::new(),
                body: self.body.as_bytes().to_vec(),
            })
        }
    }

    #[test]
    fn fetch_records_the_page_and_not_the_html() {
        let client = Fixed {
            status: 200,
            final_url: "https://example.com/landed".into(),
            body: "<title>Landed</title><a href=\"/next\">n</a>".into(),
            err: None,
        };
        let record = fetch(
            &client,
            "https://example.com/start",
            Duration::from_secs(5),
            None,
            "test",
        );
        assert_eq!(record.status, "fetched");
        assert_eq!(record.subject, "https://example.com/start");
        assert_eq!(record.url, "https://example.com/landed");
        assert_eq!(record.name, "Landed");
        assert_eq!(record.http_status, Some(200));
        assert_eq!(record.links, vec!["https://example.com/next".to_string()]);
        assert!(!record.detail.contains('<'));
        assert!(!record.name.contains('<'));

        let denied = fetch(
            &client,
            "file:///etc/passwd",
            Duration::from_secs(5),
            None,
            "test",
        );
        assert_eq!(denied.status, "error");
        assert!(denied.detail.contains("refusing"));

        let broken = Fixed {
            status: 0,
            final_url: String::new(),
            body: String::new(),
            err: Some("connection failed".into()),
        };
        let failed = fetch(
            &broken,
            "https://example.com/",
            Duration::from_secs(5),
            None,
            "test",
        );
        assert_eq!(failed.status, "error");
        assert_eq!(failed.detail, "connection failed");
    }
}
