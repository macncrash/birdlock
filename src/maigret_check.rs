//! Decide claimed / available / unknown / illegal the way Maigret's checker does.

use crate::maigret_db::MaigretSite;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Claim {
    Claimed,
    Available,
    Unknown,
    Illegal,
}

impl Claim {
    pub fn as_str(self) -> &'static str {
        match self {
            Claim::Claimed => "claimed",
            Claim::Available => "available",
            Claim::Unknown => "unknown",
            Claim::Illegal => "illegal",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub status: Claim,
    pub error: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Probe {
    pub display_url: String,
    pub url: String,
    pub method: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
    pub follow_redirects: bool,
}

/// `re.search` semantics. A site with no regex accepts every name.
/// A name that fails the regex is not requested.
/// A pattern that does not compile accepts every name.
pub fn username_ok(site: &MaigretSite, username: &str) -> bool {
    let Some(source) = site.regex_check.as_deref() else {
        return true;
    };
    if source.is_empty() {
        return true;
    }
    match crate::re::compile(source) {
        Ok(pattern) => crate::re::is_match(&pattern, username),
        Err(_) => true,
    }
}

pub fn probe(site: &MaigretSite, username: &str, user_agent: &str) -> Probe {
    let quoted = quote_path(username);
    let display_url = collapse_slashes(&py_format(
        &site.url,
        &[
            ("urlMain", site.url_main.as_str()),
            ("urlSubpath", site.url_subpath.as_str()),
            ("username", quoted.as_str()),
        ],
    ));
    let mut url = if let Some(template) = &site.url_probe {
        collapse_slashes(&py_format(
            template,
            &[
                ("urlMain", site.url_main.as_str()),
                ("urlSubpath", site.url_subpath.as_str()),
                ("username", username),
            ],
        ))
    } else {
        display_url.clone()
    };
    for (key, value) in &site.get_params {
        url.push('&');
        url.push_str(key);
        url.push('=');
        url.push_str(value);
    }

    let method = request_method(site);
    let mut headers = Vec::new();
    if !user_agent.is_empty() {
        headers.push(("User-Agent".to_string(), user_agent.to_string()));
    }
    headers.push(("Connection".to_string(), "close".to_string()));
    for (key, value) in &site.headers {
        if let Some(slot) = headers.iter_mut().find(|(name, _)| name == key) {
            slot.1 = value.clone();
        } else {
            headers.push((key.clone(), value.clone()));
        }
    }

    let mut body = None;
    // Maigret attaches a body only on POST. JSON is the default. A site that
    // already set form encoding is sent as a form, matching aiohttp's split.
    if method == "POST" && !site.payload.is_empty() {
        let form = headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("Content-Type")
                && value == "application/x-www-form-urlencoded"
        });
        if form {
            body = Some(form_body(&site.payload, username));
        } else {
            let pairs = site
                .payload
                .iter()
                .map(|(key, value)| {
                    (
                        key.clone(),
                        crate::json::Value::String(py_format(
                            value,
                            &[("username", username)],
                        )),
                    )
                })
                .collect();
            body = Some(crate::json::stringify(&crate::json::Value::Object(pairs)));
            if !headers
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("Content-Type"))
            {
                headers.push(("Content-Type".to_string(), "application/json".to_string()));
            }
        }
    }

    Probe {
        display_url,
        url,
        method,
        headers,
        body,
        follow_redirects: site.check_type != "response_url",
    }
}

/// Judge a finished response. `follow_redirects` was already applied by the client.
pub fn judge(site: &MaigretSite, http_status: u16, body: &str) -> Verdict {
    if let Some(error) = detect_error(site, http_status, body) {
        return Verdict {
            status: Claim::Unknown,
            error: Some(error),
        };
    }
    let claimed = match site.check_type.as_str() {
        "message" => presence_detected(site, body) && !absence_detected(site, body),
        "status_code" => (200..300).contains(&http_status),
        "response_url" => (200..300).contains(&http_status) && presence_detected(site, body),
        other => {
            return Verdict {
                status: Claim::Unknown,
                error: Some(format!(
                    "Unknown check type '{other}' for site '{}'",
                    site.name
                )),
            };
        }
    };
    Verdict {
        status: if claimed {
            Claim::Claimed
        } else {
            Claim::Available
        },
        error: None,
    }
}

fn request_method(site: &MaigretSite) -> String {
    if !site.method.is_empty() {
        site.method.to_ascii_uppercase()
    } else if site.check_type == "status_code" && site.head_only {
        "HEAD".to_string()
    } else {
        "GET".to_string()
    }
}

fn form_body(payload: &[(String, String)], username: &str) -> String {
    let mut out = String::new();
    for (index, (key, value)) in payload.iter().enumerate() {
        if index > 0 {
            out.push('&');
        }
        push_form(&mut out, key);
        out.push('=');
        let filled = py_format(value, &[("username", username)]);
        push_form(&mut out, &filled);
    }
    out
}

fn push_form(out: &mut String, text: &str) {
    for byte in text.bytes() {
        if byte == b' ' {
            out.push('+');
        } else if is_unreserved(byte) {
            out.push(byte as char);
        } else {
            push_percent(out, byte);
        }
    }
}

fn quote_path(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if is_unreserved(byte) || byte == b'/' {
            out.push(byte as char);
        } else {
            push_percent(&mut out, byte);
        }
    }
    out
}

fn is_unreserved(byte: u8) -> bool {
    matches!(
        byte,
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~'
    )
}

fn push_percent(out: &mut String, byte: u8) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.push('%');
    out.push(HEX[(byte >> 4) as usize] as char);
    out.push(HEX[(byte & 0x0f) as usize] as char);
}

/// Python `str.format` for the fields Maigret passes, including `{{` / `}}`.
fn py_format(template: &str, fields: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while !rest.is_empty() {
        if let Some(tail) = rest.strip_prefix("{{") {
            out.push('{');
            rest = tail;
            continue;
        }
        if let Some(tail) = rest.strip_prefix("}}") {
            out.push('}');
            rest = tail;
            continue;
        }
        if rest.starts_with('{') {
            if let Some(end) = rest[1..].find('}') {
                let name = &rest[1..1 + end];
                if let Some((_, value)) = fields.iter().find(|(key, _)| *key == name) {
                    out.push_str(value);
                    rest = &rest[1 + end + 1..];
                    continue;
                }
            }
        }
        let ch = rest.chars().next().unwrap();
        out.push(ch);
        rest = &rest[ch.len_utf8()..];
    }
    out
}

/// Collapse slash runs that are not the scheme separator. `://` stays.
fn collapse_slashes(url: &str) -> String {
    let bytes = url.as_bytes();
    let mut out = String::with_capacity(url.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'/' {
            let scheme = i > 0 && bytes[i - 1] == b':';
            out.push('/');
            i += 1;
            if !scheme {
                while i < bytes.len() && bytes[i] == b'/' {
                    i += 1;
                }
            }
        } else {
            let ch = url[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn detect_error(site: &MaigretSite, http_status: u16, body: &str) -> Option<String> {
    for (flag, message) in &site.errors {
        if body.contains(flag) {
            return Some(error_text("Site-specific", message));
        }
    }
    if let Some(error) = common_error(body) {
        return Some(error);
    }
    if http_status == 403 && !site.ignore403 {
        return Some(error_text(
            "Access denied",
            "403 status code, use proxy/vpn",
        ));
    }
    // LinkedIn uses 999 for a normal not-found. It is not a server error.
    if http_status != 999 && http_status >= 500 {
        return Some(error_text("Server", &format!("{http_status} status code")));
    }
    None
}

fn error_text(kind: &str, desc: &str) -> String {
    if desc.is_empty() {
        format!("{kind} error")
    } else {
        format!("{kind} error: {desc}")
    }
}

/// Markers from maigret/errors.py `COMMON_ERRORS`, first match wins.
fn common_error(body: &str) -> Option<String> {
    const ERRORS: &[(&str, &str, &str)] = &[
        (
            "<title>Attention Required! | Cloudflare</title>",
            "Captcha",
            "Cloudflare",
        ),
        (
            "<title>Just a moment</title>",
            "Bot protection",
            "Cloudflare challenge page",
        ),
        (
            "Please stand by, while we are checking your browser",
            "Bot protection",
            "Cloudflare",
        ),
        (
            "<span data-translate=\"checking_browser\">Checking your browser before accessing</span>",
            "Bot protection",
            "Cloudflare",
        ),
        (
            "This website is using a security service to protect itself from online attacks.",
            "Access denied",
            "Cloudflare",
        ),
        ("<title>Доступ ограничен</title>", "Censorship", "Rostelecom"),
        (
            "document.getElementById('validate_form_submit').disabled=true",
            "Captcha",
            "Mail.ru",
        ),
        (
            "Verifying your browser, please wait...<br>DDoS Protection by</font> Blazingfast.io",
            "Bot protection",
            "Blazingfast",
        ),
        (
            "404</h1><p class=\"error-card__description\">Мы&nbsp;не&nbsp;нашли страницу",
            "Resolving",
            "MegaFon 404 page",
        ),
        (
            "Доступ к информационному ресурсу ограничен на основании Федерального закона",
            "Censorship",
            "MGTS",
        ),
        ("Incapsula incident ID", "Bot protection", "Incapsula"),
        (
            "<title>Client Challenge</title>",
            "Bot protection",
            "Anti-bot challenge",
        ),
        ("<title>DDoS-Guard</title>", "Bot protection", "DDoS-Guard"),
        (
            "Сайт заблокирован хостинг-провайдером",
            "Site-specific",
            "Site is disabled (Beget)",
        ),
        (
            "Generated by cloudfront (CloudFront)",
            "Request blocked",
            "Cloudflare",
        ),
        (
            "/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page",
            "Just a moment: bot redirect challenge",
            "Cloudflare",
        ),
    ];
    for (flag, kind, desc) in ERRORS {
        if body.contains(flag) {
            return Some(error_text(kind, desc));
        }
    }
    None
}

fn presence_detected(site: &MaigretSite, body: &str) -> bool {
    // Maigret only inspects markers when the body is non-empty.
    if body.is_empty() {
        return false;
    }
    if site.presence.is_empty() {
        return true;
    }
    site.presence
        .iter()
        .any(|flag| marker_hits(body, flag, site))
}

fn absence_detected(site: &MaigretSite, body: &str) -> bool {
    site.absence
        .iter()
        .any(|flag| marker_hits(body, flag, site))
}

/// `{urlMain}` and `{urlSubpath}` are filled from the site. `{username}` matches
/// a non-empty span: `judge` is not given the account name.
fn marker_hits(body: &str, marker: &str, site: &MaigretSite) -> bool {
    let pattern = subst_marker(marker, site);
    let parts: Vec<&str> = pattern.split("{username}").collect();
    parts_in_order(body, &parts)
}

fn subst_marker(template: &str, site: &MaigretSite) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while !rest.is_empty() {
        if let Some(tail) = rest.strip_prefix("{urlMain}") {
            out.push_str(&site.url_main);
            rest = tail;
        } else if let Some(tail) = rest.strip_prefix("{urlSubpath}") {
            out.push_str(&site.url_subpath);
            rest = tail;
        } else {
            let ch = rest.chars().next().unwrap();
            out.push(ch);
            rest = &rest[ch.len_utf8()..];
        }
    }
    out
}

fn parts_in_order(hay: &str, parts: &[&str]) -> bool {
    fn rec(hay: &str, parts: &[&str], gap: bool) -> bool {
        if parts.is_empty() {
            return true;
        }
        let part = parts[0];
        let rest = &parts[1..];
        if part.is_empty() {
            if gap && hay.is_empty() {
                return false;
            }
            let next = if gap {
                let skip = hay.chars().next().unwrap().len_utf8();
                &hay[skip..]
            } else {
                hay
            };
            return rec(next, rest, !rest.is_empty());
        }
        let mut from = if gap {
            if hay.is_empty() {
                return false;
            }
            hay.chars().next().unwrap().len_utf8()
        } else {
            0
        };
        while let Some(rel) = hay[from..].find(part) {
            let at = from + rel;
            let after = at + part.len();
            if rec(&hay[after..], rest, !rest.is_empty()) {
                return true;
            }
            let step = hay[at..]
                .chars()
                .next()
                .map(|ch| ch.len_utf8())
                .unwrap_or(1);
            from = at + step;
        }
        false
    }
    rec(hay, parts, false)
}

#[cfg(test)]
mod tests {
    use super::{judge, probe, username_ok, Claim, Verdict};
    use crate::maigret_db::MaigretSite;

    fn sample(name: &str) -> MaigretSite {
        MaigretSite {
            name: name.into(),
            url_main: "https://example.com".into(),
            url: "https://example.com/{username}".into(),
            url_probe: None,
            url_subpath: String::new(),
            check_type: "message".into(),
            presence: Vec::new(),
            absence: Vec::new(),
            regex_check: None,
            headers: Vec::new(),
            errors: Vec::new(),
            tags: Vec::new(),
            rank: 1,
            disabled: false,
            ignore403: false,
            id_type: "username".into(),
            method: String::new(),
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

    fn plain(status: Claim) -> Verdict {
        Verdict {
            status,
            error: None,
        }
    }

    #[test]
    fn message_claimed_and_absent() {
        let mut site = sample("Msg");
        site.presence = vec!["nope".into(), "profile".into()];
        site.absence = vec!["not found".into(), "gone".into()];
        assert_eq!(judge(&site, 200, "hello profile"), plain(Claim::Claimed));
        assert_eq!(
            judge(&site, 200, "profile not found"),
            plain(Claim::Available)
        );
        assert_eq!(judge(&site, 200, "hello"), plain(Claim::Available));
    }

    #[test]
    fn empty_presence_is_claimed() {
        let mut site = sample("Empty");
        assert_eq!(judge(&site, 200, "any page"), plain(Claim::Claimed));
        site.absence = vec!["missing".into()];
        assert_eq!(judge(&site, 200, "missing page"), plain(Claim::Available));
    }

    #[test]
    fn status_code_200_vs_404() {
        let mut site = sample("Code");
        site.check_type = "status_code".into();
        site.presence = vec!["not-in-body".into()];
        site.absence = vec!["ok".into()];
        assert_eq!(judge(&site, 200, ""), plain(Claim::Claimed));
        assert_eq!(judge(&site, 299, "ok"), plain(Claim::Claimed));
        assert_eq!(judge(&site, 300, "ok"), plain(Claim::Available));
        assert_eq!(judge(&site, 404, "ok"), plain(Claim::Available));
    }

    #[test]
    fn response_url_needs_presence() {
        let mut site = sample("Go");
        site.check_type = "response_url".into();
        site.presence = vec!["profile".into()];
        assert_eq!(judge(&site, 200, "profile"), plain(Claim::Claimed));
        assert_eq!(judge(&site, 200, "missing"), plain(Claim::Available));
        assert_eq!(judge(&site, 302, "profile"), plain(Claim::Available));
        assert_eq!(judge(&site, 404, "profile"), plain(Claim::Available));
    }

    #[test]
    fn forbidden_unknown_unless_ignored() {
        let mut site = sample("Gate");
        site.presence = vec!["profile".into()];
        let denied = judge(&site, 403, "profile");
        assert_eq!(denied.status, Claim::Unknown);
        assert_eq!(
            denied.error.as_deref(),
            Some("Access denied error: 403 status code, use proxy/vpn")
        );
        site.ignore403 = true;
        assert_eq!(judge(&site, 403, "profile"), plain(Claim::Claimed));
        site.check_type = "status_code".into();
        assert_eq!(judge(&site, 403, "profile"), plain(Claim::Available));
    }

    #[test]
    fn server_error_and_999() {
        let mut site = sample("Srv");
        site.presence = vec!["profile".into()];
        let err = judge(&site, 500, "profile");
        assert_eq!(err.status, Claim::Unknown);
        assert_eq!(err.error.as_deref(), Some("Server error: 500 status code"));
        assert_eq!(
            judge(&site, 503, "profile").error.as_deref(),
            Some("Server error: 503 status code")
        );
        site.check_type = "status_code".into();
        assert_eq!(judge(&site, 999, "profile"), plain(Claim::Available));
        site.check_type = "message".into();
        assert_eq!(judge(&site, 999, "profile"), plain(Claim::Claimed));
    }

    #[test]
    fn cloudflare_title_is_unknown() {
        let mut site = sample("Cf");
        site.presence = vec!["Attention".into()];
        let body = "<title>Attention Required! | Cloudflare</title>";
        let v = judge(&site, 200, body);
        assert_eq!(v.status, Claim::Unknown);
        assert_eq!(v.error.as_deref(), Some("Captcha error: Cloudflare"));
        assert_eq!(
            judge(&site, 403, body).error.as_deref(),
            Some("Captcha error: Cloudflare")
        );
        let challenge = judge(&site, 200, "<title>Just a moment</title>");
        assert_eq!(challenge.status, Claim::Unknown);
        assert_eq!(
            challenge.error.as_deref(),
            Some("Bot protection error: Cloudflare challenge page")
        );
        site.errors = vec![("Cloudflare".into(), "local block".into())];
        assert_eq!(
            judge(&site, 200, body).error.as_deref(),
            Some("Site-specific error: local block")
        );
    }

    #[test]
    fn unknown_check_type() {
        let mut site = sample("Example");
        site.check_type = "dns".into();
        site.presence = vec!["profile".into()];
        let v = judge(&site, 200, "profile");
        assert_eq!(v.status, Claim::Unknown);
        assert_eq!(
            v.error.as_deref(),
            Some("Unknown check type 'dns' for site 'Example'")
        );
    }

    #[test]
    fn regex_accepts_and_rejects() {
        let mut site = sample("Re");
        site.regex_check = Some(r"^[a-z0-9_]{3,15}$".into());
        assert!(username_ok(&site, "good_name"));
        assert!(!username_ok(&site, "Bad"));
        assert!(!username_ok(&site, "no"));
        site.regex_check = Some(r"abc".into());
        assert!(username_ok(&site, "zzabczz"));
        assert!(!username_ok(&site, "ab"));
        site.regex_check = Some(r"^[a-z]{3,8}(?<!xxx)$".into());
        assert!(username_ok(&site, "abcd"));
        assert!(!username_ok(&site, "abxxx"));
        site.regex_check = None;
        assert!(username_ok(&site, "Bad"));
        site.regex_check = Some(String::new());
        assert!(username_ok(&site, "Bad"));
        site.regex_check = Some("(".into());
        assert!(username_ok(&site, "Bad"));
    }

    #[test]
    fn presence_username_is_substituted() {
        let mut site = sample("Shop");
        site.url_main = "https://shop.test".into();
        site.url_subpath = "/a".into();
        site.presence = vec!["{urlMain}{urlSubpath}/user/{username}/ok".into()];
        site.absence = vec!["missing {username}".into()];
        assert_eq!(
            judge(&site, 200, "see https://shop.test/a/user/ada/ok"),
            plain(Claim::Claimed)
        );
        assert_eq!(
            judge(&site, 200, "see https://shop.test/a/user/ü/ok"),
            plain(Claim::Claimed)
        );
        assert_eq!(
            judge(
                &site,
                200,
                "see https://shop.test/a/user/ada/ok missing ada"
            ),
            plain(Claim::Available)
        );
        assert_eq!(
            judge(&site, 200, "see https://shop.test/a/user//ok"),
            plain(Claim::Available)
        );
        assert_eq!(
            judge(&site, 200, "see {urlMain}{urlSubpath}/user/ada/ok"),
            plain(Claim::Available)
        );
        site.presence = vec![r#""routePath":"\/{username}"#.into()];
        site.absence.clear();
        assert_eq!(
            judge(&site, 200, r#""routePath":"\/ada""#),
            plain(Claim::Claimed)
        );
        assert_eq!(
            judge(&site, 200, r#""routePath":"\/"#),
            plain(Claim::Available)
        );
    }

    #[test]
    fn probe_url_encoding_and_redirects() {
        let mut site = sample("Ex");
        site.url_main = "https://ex.test/".into();
        site.url_subpath = "/app/".into();
        site.url = "{urlMain}{urlSubpath}/u/{username}".into();
        site.url_probe = Some("{urlMain}/probe/{username}".into());
        site.get_params = vec![("x".into(), "1".into()), ("y".into(), "2".into())];
        let p = probe(&site, "a b/c", "Agent/1");
        assert_eq!(p.display_url, "https://ex.test/app/u/a%20b/c");
        assert_eq!(p.url, "https://ex.test/probe/a b/c&x=1&y=2");
        assert!(!p.url.contains('?'));
        assert!(p.follow_redirects);
        assert_eq!(p.method, "GET");
        assert_eq!(
            p.headers,
            vec![
                ("User-Agent".into(), "Agent/1".into()),
                ("Connection".into(), "close".into()),
            ]
        );
        assert_eq!(p.body, None);

        site.check_type = "response_url".into();
        assert!(!probe(&site, "a b/c", "Agent/1").follow_redirects);

        site.check_type = "message".into();
        site.url = "{urlMain}".into();
        site.url_probe = None;
        site.get_params.clear();
        site.url_main = "http://x//y".into();
        assert_eq!(probe(&site, "a", "Agent/1").display_url, "http://x/y");
        assert_eq!(probe(&site, "a", "Agent/1").url, "http://x/y");

        site.url = "https://ex.test/{username}".into();
        site.url_main = "https://ex.test".into();
        let encoded = probe(&site, "ü@a+b", "Agent/1");
        assert_eq!(encoded.display_url, "https://ex.test/%C3%BC%40a%2Bb");
        assert_eq!(encoded.url, "https://ex.test/%C3%BC%40a%2Bb");

        site.url =
            r#"https://camas.github.io/reddit-search/#{{"author":"{username}","resultSize":100}}"#
                .into();
        let braces = probe(&site, "ada", "Agent/1");
        assert_eq!(
            braces.display_url,
            r#"https://camas.github.io/reddit-search/#{"author":"ada","resultSize":100}"#
        );
    }

    #[test]
    fn probe_method_headers_and_body() {
        let mut site = sample("Post");
        site.check_type = "status_code".into();
        site.head_only = true;
        assert_eq!(probe(&site, "ada", "UA").method, "HEAD");

        site.method = "post".into();
        site.payload = vec![
            ("username".into(), "{username}".into()),
            ("q".into(), "a b".into()),
        ];
        site.headers = vec![("Accept".into(), "*/*".into())];
        let p = probe(&site, "ada/x", "");
        assert_eq!(p.method, "POST");
        assert_eq!(
            p.body.as_deref(),
            Some(r#"{"username":"ada/x","q":"a b"}"#)
        );
        assert_eq!(
            p.headers,
            vec![
                ("Connection".into(), "close".into()),
                ("Accept".into(), "*/*".into()),
                ("Content-Type".into(), "application/json".into()),
            ]
        );

        site.headers = vec![(
            "Content-Type".into(),
            "application/x-www-form-urlencoded".into(),
        )];
        let form = probe(&site, "ada/x", "");
        assert_eq!(form.body.as_deref(), Some("username=ada%2Fx&q=a+b"));

        site.method = "put".into();
        site.headers = vec![("Content-Type".into(), "application/json".into())];
        site.payload = vec![("q".into(), "{{user:{username}}}".into())];
        let p = probe(&site, "ada", "UA");
        assert_eq!(p.method, "PUT");
        assert_eq!(p.body, None);
        assert!(p
            .headers
            .iter()
            .any(|(k, v)| k == "User-Agent" && v == "UA"));
        assert_eq!(
            p.headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("Content-Type"))
                .count(),
            1
        );
        assert_eq!(
            p.headers
                .iter()
                .find(|(k, _)| k == "Content-Type")
                .map(|(_, v)| v.as_str()),
            Some("application/json")
        );

        site.headers = vec![
            ("User-Agent".into(), "SiteAgent".into()),
            ("Connection".into(), "keep-alive".into()),
        ];
        site.payload.clear();
        site.method.clear();
        site.head_only = false;
        let p = probe(&site, "ada", "Default");
        assert_eq!(p.method, "GET");
        assert_eq!(p.body, None);
        assert_eq!(
            p.headers,
            vec![
                ("User-Agent".into(), "SiteAgent".into()),
                ("Connection".into(), "keep-alive".into()),
            ]
        );
    }
}
