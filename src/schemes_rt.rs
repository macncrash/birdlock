//! Runtime for socid-extractor schemes: JSON/HTML evaluation, helpers, postprocess.
#![allow(dead_code)]

use super::schemes_ent::ENT;
use super::schemes_rex;

use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug)]
pub enum V {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<V>),
    Obj(Vec<(String, V)>),
    Node(usize),
    Match(Vec<Option<String>>),
}

pub struct Scheme {
    pub name: &'static str,
    pub flags: &'static [&'static str],
    pub regex: Option<&'static str>,
    pub kind: u8,
    /// Regex and BeautifulSoup both apply. HTML fields overwrite regex fields.
    pub also_html: bool,
    pub transforms: &'static [&'static str],
    pub fields: &'static [(&'static str, &'static str)],
}

pub const KIND_NAMED: u8 = 0;
pub const KIND_JSON: u8 = 1;
pub const KIND_TEXT: u8 = 2;
pub const KIND_HTML: u8 = 3;

pub enum Attempt {
    Next,
    Done(Vec<(String, String)>),
}

struct Node {
    tag: String,
    attrs: Vec<(String, String)>,
    children: Vec<usize>,
    text: String,
    is_text: bool,
    parent: usize,
}

struct Doc {
    nodes: Vec<Node>,
}

struct Env<'a> {
    root: &'a V,
    binds: Vec<(String, V)>,
    page: &'a str,
    doc: Option<&'a Doc>,
}

enum E {
    Str(String),
    Num(String),
    Sym(String),
    List(Vec<E>),
}

pub fn try_scheme(page: &str, scheme: &Scheme) -> Attempt {
    if !scheme.flags.iter().all(|f| page.contains(f)) {
        return Attempt::Next;
    }
    match scheme.kind {
        KIND_HTML => {
            let doc = parse_html(page);
            let root = V::Node(0);
            let fields = map_fields(&root, scheme.fields, page, Some(&doc));
            Attempt::Done(finish(scheme.name, fields))
        }
        KIND_NAMED => {
            let Some(re) = scheme.regex else {
                return Attempt::Next;
            };
            let Some(caps) = schemes_rex::search(page, re) else {
                return Attempt::Next;
            };
            let mut fields = named_fields(&caps);
            overlay_html(page, scheme, &mut fields);
            Attempt::Done(finish(scheme.name, fields))
        }
        KIND_JSON | KIND_TEXT => {
            let Some(re) = scheme.regex else {
                return Attempt::Next;
            };
            let Some(caps) = schemes_rex::search(page, re) else {
                return Attempt::Next;
            };
            let Some(g1) = caps.get(1) else {
                return Attempt::Next;
            };
            let mut cur = V::Str(g1.to_string());
            for step in scheme.transforms {
                cur = match eval_sexp(&cur, step, page, None) {
                    Ok(v) => v,
                    Err(()) => V::Obj(Vec::new()),
                };
            }
            if scheme.kind == KIND_JSON {
                let V::Str(ref s) = cur else {
                    return Attempt::Next;
                };
                let Ok(parsed) = crate::json::parse(s) else {
                    return Attempt::Next;
                };
                let val = from_json(&parsed);
                if is_empty_obj(&val) {
                    return Attempt::Next;
                }
                let mut fields = map_fields(&val, scheme.fields, page, None);
                overlay_html(page, scheme, &mut fields);
                Attempt::Done(finish(scheme.name, fields))
            } else {
                let mut fields = map_fields(&cur, scheme.fields, page, None);
                overlay_html(page, scheme, &mut fields);
                Attempt::Done(finish(scheme.name, fields))
            }
        }
        _ => Attempt::Next,
    }
}

fn named_fields(caps: &schemes_rex::Caps<'_>) -> Vec<(String, String)> {
    let mut vals: Vec<(String, String)> = Vec::new();
    for (name, idx) in caps.names() {
        let Some(got) = caps.get(*idx) else {
            continue;
        };
        if name.ends_with("_raw") {
            let base = &name[..name.len() - 4];
            if !field_truthy(&vals, base) {
                set_field(&mut vals, base, got);
            }
        } else if !field_truthy(&vals, name) {
            set_field(&mut vals, name, got);
        }
    }
    vals
}

fn field_truthy(vals: &[(String, String)], key: &str) -> bool {
    vals.iter().any(|(k, v)| k == key && !v.is_empty())
}

fn set_field(vals: &mut Vec<(String, String)>, key: &str, val: &str) {
    if let Some(slot) = vals.iter_mut().find(|(k, _)| k == key) {
        slot.1 = val.to_string();
    } else {
        vals.push((key.to_string(), val.to_string()));
    }
}

fn map_fields(root: &V, fields: &[(&str, &str)], page: &str, doc: Option<&Doc>) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (name, expr) in fields {
        match eval_sexp(root, expr, page, doc) {
            Ok(v) => out.push(((*name).to_string(), field_string(&v))),
            Err(()) => {}
        }
    }
    out
}

fn field_string(v: &V) -> String {
    match v {
        V::Null => String::new(),
        V::Arr(a) if a.is_empty() => String::new(),
        V::Obj(o) if o.is_empty() => String::new(),
        V::Bool(true) => "True".into(),
        V::Bool(false) => "False".into(),
        V::Num(n) => n.clone(),
        V::Str(s) => s.clone(),
        other => py_repr(other),
    }
}

fn is_empty_obj(v: &V) -> bool {
    matches!(v, V::Obj(o) if o.is_empty())
}

pub fn finish(name: &str, mut fields: Vec<(String, String)>) -> Vec<(String, String)> {
    postprocess(&mut fields);
    let mut out = Vec::new();
    for (k, v) in fields {
        let v = html_unescape(&v);
        if v.is_empty() {
            continue;
        }
        out.push((k, v));
    }
    if !out.is_empty() {
        out.push(("_extractor".into(), name.to_string()));
    }
    out
}

fn postprocess(fields: &mut Vec<(String, String)>) {
    strip_bare_gravatar(fields);
    gravatar(fields);
    email_usernames(fields);
    yandex_email(fields);
    normalize_dates(fields);
}

fn upsert(fields: &mut Vec<(String, String)>, key: &str, val: String) {
    if let Some(slot) = fields.iter_mut().find(|(k, _)| k == key) {
        slot.1 = val;
    } else {
        fields.push((key.to_string(), val));
    }
}

fn get_field<'a>(fields: &'a [(String, String)], key: &str) -> Option<&'a str> {
    fields.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

fn strip_bare_gravatar(fields: &mut Vec<(String, String)>) {
    for key in ["gravatar_url", "image"] {
        if get_field(fields, key).is_some_and(bare_gravatar) {
            upsert(fields, key, String::new());
        }
    }
}

fn bare_gravatar(url: &str) -> bool {
    let t = url.trim();
    let t = t.strip_suffix('/').unwrap_or(t);
    matches!(
        t.to_ascii_lowercase().as_str(),
        "http://gravatar.com" | "https://gravatar.com" | "http://www.gravatar.com" | "https://www.gravatar.com"
    )
}

fn gravatar_hash(url: &str) -> String {
    let lower = url.to_ascii_lowercase();
    let Some(i) = lower.find("gravatar.com/avatar/") else {
        return String::new();
    };
    let rest: Vec<char> = lower[i + "gravatar.com/avatar/".len()..].chars().collect();
    let hex_at = |n: usize| n < rest.len() && rest[n].is_ascii_hexdigit();
    if rest.len() >= 64 && (0..64).all(hex_at) && (rest.len() == 64 || !hex_at(64)) {
        return rest[..64].iter().collect();
    }
    if rest.len() >= 32 && (0..32).all(hex_at) && (rest.len() == 32 || !hex_at(32)) {
        return rest[..32].iter().collect();
    }
    String::new()
}

fn valid_gravatar_hash(v: &str) -> bool {
    (v.len() == 32 || v.len() == 64) && v.chars().all(|c| c.is_ascii_hexdigit())
}

fn gravatar(fields: &mut Vec<(String, String)>) {
    let Some(image) = get_field(fields, "image").map(|s| s.to_string()) else {
        return;
    };
    let hash = gravatar_hash(&image);
    let mut username = get_field(fields, "username").unwrap_or("").to_string();
    if !hash.is_empty() && username == hash {
        username.clear();
    }
    if !valid_gravatar_hash(&hash) {
        return;
    }
    upsert(fields, "gravatar_url", format!("https://gravatar.com/{hash}"));
    let key = if hash.len() == 32 {
        "gravatar_email_md5_hash"
    } else {
        "gravatar_email_sha256_hash"
    };
    upsert(fields, key, hash);
    if !username.is_empty() {
        upsert(fields, "gravatar_username", username);
    }
}

fn email_usernames(fields: &mut Vec<(String, String)>) {
    let snap: Vec<(String, String)> = fields.clone();
    for (k, v) in snap {
        if v.is_empty() || "'[{\"".contains(v.chars().next().unwrap()) {
            continue;
        }
        if k.contains("email") && v.contains('@') {
            let user = v.split('@').next().unwrap_or("").to_string();
            upsert(fields, &format!("{k}_username"), user);
        }
    }
}

fn yandex_email(fields: &mut Vec<(String, String)>) {
    let has = get_field(fields, "yandex_uid").is_some() || get_field(fields, "yandex_public_id").is_some();
    if !has {
        return;
    }
    if let Some(user) = get_field(fields, "username") {
        if !user.is_empty() {
            upsert(fields, "email", format!("{user}@yandex.ru"));
        }
    }
}

fn normalize_dates(fields: &mut Vec<(String, String)>) {
    for key in ["created_at", "updated_at", "latest_activity_at", "birthday"] {
        let Some(v) = get_field(fields, key).map(|s| s.to_string()) else {
            continue;
        };
        let t = v.trim();
        if t.is_empty() || t.contains("UTC") || is_iso_date(t) || t.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        if let Some(norm) = parse_human_date(t) {
            upsert(fields, key, norm);
        }
    }
}

fn is_iso_date(t: &str) -> bool {
    let b = t.as_bytes();
    b.len() >= 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[..4].iter().all(|c| c.is_ascii_digit())
        && b[5..7].iter().all(|c| c.is_ascii_digit())
        && b[8..10].iter().all(|c| c.is_ascii_digit())
}

fn parse_human_date(t: &str) -> Option<String> {
    let parts: Vec<&str> = t.split_whitespace().collect();
    if parts.len() == 3 && parts[2].len() == 4 && parts[1].ends_with(',') {
        let mon = month_index(parts[0])?;
        let day: u32 = parts[1].trim_end_matches(',').parse().ok()?;
        let year: i32 = parts[2].parse().ok()?;
        return Some(format!("{year:04}-{mon:02}-{day:02} 00:00:00 UTC"));
    }
    if parts.len() == 3 && parts[2].len() == 4 {
        let day: u32 = parts[0].parse().ok()?;
        let mon = month_index(parts[1])?;
        let year: i32 = parts[2].parse().ok()?;
        return Some(format!("{year:04}-{mon:02}-{day:02} 00:00:00 UTC"));
    }
    // RFC-822-ish: "Thu, 14 Jan 2016 00:00:00 GMT"
    if parts.len() >= 5 && parts[0].ends_with(',') {
        let day: u32 = parts[1].parse().ok()?;
        let mon = month_index(parts[2])?;
        let year: i32 = parts[3].parse().ok()?;
        let hms = parts.get(4).copied().unwrap_or("00:00:00");
        let bits: Vec<&str> = hms.split(':').collect();
        if bits.len() == 3 {
            let hh: u32 = bits[0].parse().ok()?;
            let mm: u32 = bits[1].parse().ok()?;
            let ss: u32 = bits[2].parse().ok()?;
            return Some(format!("{year:04}-{mon:02}-{day:02} {hh:02}:{mm:02}:{ss:02} UTC"));
        }
    }
    None
}

fn month_index(name: &str) -> Option<u32> {
    const FULL: [&str; 12] = [
        "january", "february", "march", "april", "may", "june", "july", "august", "september",
        "october", "november", "december",
    ];
    const SHORT: [&str; 12] = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ];
    let n = name.to_ascii_lowercase();
    FULL.iter().position(|m| *m == n).or_else(|| SHORT.iter().position(|m| *m == n)).map(|i| i as u32 + 1)
}

pub fn generic_fallback(page: &str) -> Vec<(String, String)> {
    let doc = parse_html(page);
    let mut title = meta_content(&doc, "property", "og:title");
    let mut image = meta_content(&doc, "property", "og:image");
    let mut description = meta_content(&doc, "property", "og:description")
        .or_else(|| meta_content(&doc, "name", "description"));
    if let Some((t, i, d)) = jsonld_profile(&doc) {
        if title.is_none() {
            title = t;
        }
        if image.is_none() {
            image = i;
        }
        if description.is_none() {
            description = d;
        }
    }
    let mut out = Vec::new();
    if let Some(v) = title.filter(|s| !s.is_empty()) {
        out.push(("title".into(), v));
    }
    if let Some(v) = image.filter(|s| !s.is_empty()) {
        out.push(("image".into(), v));
    }
    if let Some(v) = description.filter(|s| !s.is_empty()) {
        out.push(("description".into(), v));
    }
    if !out.is_empty() {
        out.push(("_extractor".into(), "generic".into()));
    }
    out
}

fn meta_content(doc: &Doc, attr: &str, val: &str) -> Option<String> {
    let id = find_first(doc, 0, |d, id| d.nodes[id].tag == "meta" && attr_eq(&d.nodes[id], attr, val))?;
    attr_get(&doc.nodes[id], "content")
}

fn jsonld_profile(doc: &Doc) -> Option<(Option<String>, Option<String>, Option<String>)> {
    let scripts = find_all(doc, 0, |d, id| {
        d.nodes[id].tag == "script" && attr_eq(&d.nodes[id], "type", "application/ld+json")
    });
    for id in scripts {
        let raw = node_all_text(doc, id);
        let Ok(parsed) = crate::json::parse(raw.trim()) else {
            continue;
        };
        let val = from_json(&parsed);
        if let Some(hit) = jsonld_walk(&val) {
            return Some(hit);
        }
    }
    None
}

fn jsonld_walk(v: &V) -> Option<(Option<String>, Option<String>, Option<String>)> {
    match v {
        V::Arr(a) => {
            for item in a {
                if let Some(hit) = jsonld_walk(item) {
                    return Some(hit);
                }
            }
            None
        }
        V::Obj(_) if is_profile_page(v) => {
            let main = get_key(v, "mainEntity").unwrap_or(V::Null);
            let title = first_str(&[get_key(v, "name"), get_key(v, "headline"), get_key(&main, "name")]);
            let image = first_image(&[get_key(v, "image"), get_key(&main, "image")]);
            let description = first_str(&[get_key(v, "description"), get_key(&main, "description")]);
            Some((title, image, description))
        }
        _ => None,
    }
}

fn is_profile_page(v: &V) -> bool {
    match get_key(v, "@type") {
        Some(V::Str(s)) => s == "ProfilePage",
        Some(V::Arr(a)) => a.iter().any(|x| matches!(x, V::Str(s) if s == "ProfilePage")),
        _ => false,
    }
}

fn first_str(cands: &[Option<V>]) -> Option<String> {
    for c in cands {
        if let Some(V::Str(s)) = c {
            if !s.is_empty() {
                return Some(s.clone());
            }
        }
    }
    None
}

fn first_image(cands: &[Option<V>]) -> Option<String> {
    for c in cands {
        match c {
            Some(V::Str(s)) if !s.is_empty() => return Some(s.clone()),
            Some(V::Obj(_)) => {
                if let Some(V::Str(s)) = get_key(c.as_ref().unwrap(), "url") {
                    if !s.is_empty() {
                        return Some(s);
                    }
                }
            }
            Some(V::Arr(a)) => {
                if let Some(hit) = first_image(&[a.first().cloned()]) {
                    return Some(hit);
                }
            }
            _ => {}
        }
    }
    None
}

fn from_json(v: &crate::json::Value) -> V {
    match v {
        crate::json::Value::Null => V::Null,
        crate::json::Value::Bool(b) => V::Bool(*b),
        crate::json::Value::Number(n) => V::Num(n.clone()),
        crate::json::Value::String(s) => V::Str(s.clone()),
        crate::json::Value::Array(a) => V::Arr(a.iter().map(from_json).collect()),
        crate::json::Value::Object(o) => V::Obj(o.iter().map(|(k, v)| (k.clone(), from_json(v))).collect()),
    }
}

fn truthy(v: &V) -> bool {
    match v {
        V::Null => false,
        V::Bool(b) => *b,
        V::Num(n) => n.parse::<f64>().map(|f| f != 0.0).unwrap_or(true),
        V::Str(s) => !s.is_empty(),
        V::Arr(a) => !a.is_empty(),
        V::Obj(o) => !o.is_empty(),
        V::Node(_) | V::Match(_) => true,
    }
}

fn py_repr(v: &V) -> String {
    match v {
        V::Null => "None".into(),
        V::Bool(true) => "True".into(),
        V::Bool(false) => "False".into(),
        V::Num(n) => n.clone(),
        V::Str(s) => py_str(s),
        V::Arr(a) => {
            let parts: Vec<String> = a.iter().map(py_repr).collect();
            format!("[{}]", parts.join(", "))
        }
        V::Obj(o) => {
            let parts: Vec<String> = o.iter().map(|(k, v)| format!("{}: {}", py_str(k), py_repr(v))).collect();
            format!("{{{}}}", parts.join(", "))
        }
        V::Node(_) => "None".into(),
        V::Match(g) => py_repr(&V::Str(g.first().and_then(|s| s.clone()).unwrap_or_default())),
    }
}

fn py_str(s: &str) -> String {
    let mut out = String::from("'");
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 32 => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('\'');
    out
}

fn html_unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let b = s.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'&' {
            let ch = s[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if let Some((text, n)) = read_entity(&s[i..]) {
            out.push_str(&text);
            i += n;
        } else {
            out.push('&');
            i += 1;
        }
    }
    out
}

fn read_entity(s: &str) -> Option<(String, usize)> {
    let b = s.as_bytes();
    if b.len() < 3 || b[0] != b'&' {
        return None;
    }
    if b[1] == b'#' {
        let hex = b.get(2).map(|c| *c == b'x' || *c == b'X').unwrap_or(false);
        let start = if hex { 3 } else { 2 };
        let mut j = start;
        while j < b.len() && j - start < 8 && b[j].is_ascii_hexdigit() && (hex || b[j].is_ascii_digit()) {
            j += 1;
        }
        if j == start {
            return None;
        }
        let digits = &s[start..j];
        let cp = if hex {
            u32::from_str_radix(digits, 16).ok()?
        } else {
            digits.parse().ok()?
        };
        let mut n = j;
        if b.get(j) == Some(&b';') {
            n += 1;
        }
        let ch = char::from_u32(cp).unwrap_or('\u{FFFD}');
        return Some((ch.to_string(), n));
    }
    let mut j = 1;
    while j < b.len() && j < 48 && (b[j].is_ascii_alphanumeric() || b[j] == b';') {
        if b[j] == b';' {
            j += 1;
            break;
        }
        j += 1;
    }
    if j == 1 {
        return None;
    }
    let name = &s[1..j];
    if let Some(rep) = lookup_entity(name) {
        return Some((rep.to_string(), j));
    }
    if let Some(stripped) = name.strip_suffix(';') {
        if let Some(rep) = lookup_entity(stripped) {
            return Some((rep.to_string(), j));
        }
    }
    None
}

fn lookup_entity(name: &str) -> Option<&'static str> {
    ENT.binary_search_by_key(&name, |&(k, _)| k).ok().map(|i| ENT[i].1)
}

fn eval_sexp(root: &V, src: &str, page: &str, doc: Option<&Doc>) -> Result<V, ()> {
    let expr = parse_e(src)?;
    let mut env = Env {
        root,
        binds: Vec::new(),
        page,
        doc,
    };
    eval(&expr, &mut env)
}

fn eval(e: &E, env: &mut Env<'_>) -> Result<V, ()> {
    match e {
        E::Str(s) => Ok(V::Str(s.clone())),
        E::Num(n) => Ok(V::Num(n.clone())),
        E::Sym(s) => match s.as_str() {
            "root" => Ok(env.root.clone()),
            "null" => Ok(V::Null),
            "true" => Ok(V::Bool(true)),
            "false" => Ok(V::Bool(false)),
            _ => Err(()),
        },
        E::List(xs) => {
            if xs.is_empty() {
                return Err(());
            }
            let E::Sym(op) = &xs[0] else {
                return Err(());
            };
            eval_op(op, &xs[1..], env)
        }
    }
}

fn eval_op(op: &str, args: &[E], env: &mut Env<'_>) -> Result<V, ()> {
    match op {
        "var" => {
            let name = lit_str(&args[0])?;
            env.binds.iter().rev().find(|(k, _)| k == &name).map(|(_, v)| v.clone()).ok_or(())
        }
        "get" => {
            let obj = eval(&args[0], env)?;
            let key = as_key(&eval(&args[1], env)?)?;
            get_key_owned(&obj, &key).ok_or(())
        }
        "getd" => {
            let obj = eval(&args[0], env)?;
            let key = as_key(&eval(&args[1], env)?)?;
            let default = eval(&args[2], env)?;
            match &obj {
                V::Obj(o) => {
                    if let Some((_, v)) = o.iter().find(|(k, _)| k == &key) {
                        Ok(v.clone())
                    } else {
                        Ok(default)
                    }
                }
                _ => Err(()),
            }
        }
        "idx" => {
            let obj = eval(&args[0], env)?;
            let key = as_key(&eval(&args[1], env)?)?;
            index_str(&obj, &key)
        }
        "at" => {
            let obj = eval(&args[0], env)?;
            let n = as_i64(&eval(&args[1], env)?)?;
            index_at(&obj, n)
        }
        "or" => {
            let a = eval(&args[0], env)?;
            if truthy(&a) {
                Ok(a)
            } else {
                eval(&args[1], env)
            }
        }
        "and" => {
            let a = eval(&args[0], env)?;
            if !truthy(&a) {
                Ok(a)
            } else {
                eval(&args[1], env)
            }
        }
        "if" => {
            let c = eval(&args[0], env)?;
            if truthy(&c) {
                eval(&args[1], env)
            } else {
                eval(&args[2], env)
            }
        }
        "not" => Ok(V::Bool(!truthy(&eval(&args[0], env)?))),
        "eq" => Ok(V::Bool(values_eq(&eval(&args[0], env)?, &eval(&args[1], env)?))),
        "ne" => Ok(V::Bool(!values_eq(&eval(&args[0], env)?, &eval(&args[1], env)?))),
        "in" => {
            let n = eval(&args[0], env)?;
            let h = eval(&args[1], env)?;
            Ok(V::Bool(op_in(&n, &h)?))
        }
        "notin" => {
            let n = eval(&args[0], env)?;
            let h = eval(&args[1], env)?;
            Ok(V::Bool(!op_in(&n, &h)?))
        }
        "add" => add_v(&eval(&args[0], env)?, &eval(&args[1], env)?),
        "replace" => {
            let s = eval_string(&args[0], env)?;
            let a = eval_string(&args[1], env)?;
            let b = eval_string(&args[2], env)?;
            if a.is_empty() {
                return Ok(V::Str(s));
            }
            Ok(V::Str(s.replace(&a, &b)))
        }
        "strip" => Ok(V::Str(stringish(&eval(&args[0], env)?, env)?.trim().to_string())),
        "stripchars" => {
            let s = eval_string(&args[0], env)?;
            let c = eval_string(&args[1], env)?;
            Ok(V::Str(trim_chars(&s, &c, true, true)))
        }
        "lstripchars" => {
            let s = eval_string(&args[0], env)?;
            let c = eval_string(&args[1], env)?;
            Ok(V::Str(trim_chars(&s, &c, true, false)))
        }
        "rstripchars" => {
            let s = eval_string(&args[0], env)?;
            let c = eval_string(&args[1], env)?;
            Ok(V::Str(trim_chars(&s, &c, false, true)))
        }
        "split" => {
            let s = eval_string(&args[0], env)?;
            let sep = eval_string(&args[1], env)?;
            Ok(V::Arr(s.split(&sep).map(|p| V::Str(p.to_string())).collect()))
        }
        "rsplit" => {
            let s = eval_string(&args[0], env)?;
            let sep = eval_string(&args[1], env)?;
            let n = eval(&args[2], env)?;
            let max = if matches!(n, V::Null) { None } else { Some(as_i64(&n)? as usize) };
            Ok(V::Arr(rsplit_owned(&s, &sep, max)))
        }
        "join" => {
            let list = eval(&args[0], env)?;
            let sep = eval_string(&args[1], env)?;
            let V::Arr(a) = list else { return Err(()) };
            let mut parts = Vec::new();
            for item in a {
                let V::Str(s) = item else { return Err(()) };
                parts.push(s);
            }
            Ok(V::Str(parts.join(&sep)))
        }
        "lower" => Ok(V::Str(eval_string(&args[0], env)?.to_lowercase())),
        "upper" => Ok(V::Str(eval_string(&args[0], env)?.to_uppercase())),
        "isdigit" => {
            let s = eval_string(&args[0], env)?;
            Ok(V::Bool(!s.is_empty() && s.chars().all(|c| c.is_numeric())))
        }
        "startswith" => {
            let s = eval_string(&args[0], env)?;
            let p = eval_string(&args[1], env)?;
            Ok(V::Bool(s.starts_with(&p)))
        }
        "len" => {
            let v = eval(&args[0], env)?;
            let n = match v {
                V::Str(s) => s.chars().count(),
                V::Arr(a) => a.len(),
                V::Obj(o) => o.len(),
                _ => return Err(()),
            };
            Ok(V::Num(n.to_string()))
        }
        "items" => {
            let V::Obj(o) = eval(&args[0], env)? else { return Err(()) };
            Ok(V::Arr(o.into_iter().map(|(k, v)| V::Arr(vec![V::Str(k), v])).collect()))
        }
        "values" => {
            let V::Obj(o) = eval(&args[0], env)? else { return Err(()) };
            Ok(V::Arr(o.into_iter().map(|(_, v)| v).collect()))
        }
        "keys" => {
            let V::Obj(o) = eval(&args[0], env)? else { return Err(()) };
            Ok(V::Arr(o.into_iter().map(|(k, _)| V::Str(k)).collect()))
        }
        "list" => {
            let mut a = Vec::new();
            for e in args {
                a.push(eval(e, env)?);
            }
            Ok(V::Arr(a))
        }
        "obj" => {
            let mut o = Vec::new();
            let mut i = 0;
            while i + 1 < args.len() {
                let k = eval_string(&args[i], env)?;
                let v = eval(&args[i + 1], env)?;
                o.push((k, v));
                i += 2;
            }
            Ok(V::Obj(o))
        }
        "merge" => {
            let V::Obj(mut a) = eval(&args[0], env)? else { return Err(()) };
            let V::Obj(b) = eval(&args[1], env)? else { return Err(()) };
            for (k, v) in b {
                if let Some(slot) = a.iter_mut().find(|(kk, _)| kk == &k) {
                    slot.1 = v;
                } else {
                    a.push((k, v));
                }
            }
            Ok(V::Obj(a))
        }
        "listcomp" => eval_listcomp(args, env, false),
        "first" => eval_listcomp(args, env, true),
        "let" => {
            let name = lit_str(&args[0])?;
            let val = eval(&args[1], env)?;
            env.binds.push((name, val));
            let body = eval(&args[2], env);
            env.binds.pop();
            body
        }
        "loads" => {
            let s = eval_string(&args[0], env)?;
            let v = crate::json::parse(&s).map_err(|_| ())?;
            Ok(from_json(&v))
        }
        "dumps" => Ok(V::Str(dumps(&eval(&args[0], env)?))),
        "unescape" => Ok(V::Str(html_unescape(&eval_string(&args[0], env)?))),
        "rawdecode" => raw_decode(&eval_string(&args[0], env)?),
        "strv" => Ok(V::Str(py_str_value(&eval(&args[0], env)?, env))),
        "intv" => intv(&eval(&args[0], env)?),
        "isa" => {
            let v = eval(&args[0], env)?;
            let t = lit_str(&args[1])?;
            Ok(V::Bool(isa(&v, &t)))
        }
        "listify" => listify(&eval(&args[0], env)?),
        "search" => {
            let pat = eval_string(&args[0], env)?;
            let text = stringish(&eval(&args[1], env)?, env)?;
            Ok(match schemes_rex::search(&text, &pat) {
                Some(caps) => {
                    let mut groups = Vec::new();
                    for i in 0..caps.group_len() {
                        groups.push(caps.get(i).map(|s| s.to_string()));
                    }
                    V::Match(groups)
                }
                None => V::Null,
            })
        }
        "mgroup" => {
            let m = eval(&args[0], env)?;
            let n = as_i64(&eval(&args[1], env)?)? as usize;
            let V::Match(g) = m else { return Err(()) };
            Ok(g.get(n).cloned().flatten().map(V::Str).unwrap_or(V::Null))
        }
        "call" => {
            let name = lit_str(&args[0])?;
            let mut vals = Vec::new();
            for a in &args[1..] {
                vals.push(eval(a, env)?);
            }
            call_builtin(&name, &vals, env)
        }
        "hfind" | "hfind_all" | "hfinds" => eval_hfind(op, args, env),
        "htext" => Ok(V::Str(node_all_text(env.doc.ok_or(())?, node_id(&eval(&args[0], env)?)?))),
        "hgettext" => {
            let id = node_id(&eval(&args[0], env)?)?;
            let sep = eval_string(&args[1], env)?;
            Ok(V::Str(node_text_join(env.doc.ok_or(())?, id, &sep)))
        }
        "hattr" => hattr(&eval(&args[0], env)?, &eval_string(&args[1], env)?, env, false, None),
        "hattr_req" => hattr(&eval(&args[0], env)?, &eval_string(&args[1], env)?, env, true, None),
        "hattrd" => {
            let n = eval(&args[0], env)?;
            let k = eval_string(&args[1], env)?;
            let d = eval(&args[2], env)?;
            hattr(&n, &k, env, false, Some(d))
        }
        "hcontents" => {
            let id = node_id(&eval(&args[0], env)?)?;
            let doc = env.doc.ok_or(())?;
            Ok(V::Arr(doc.nodes[id].children.iter().copied().map(V::Node).collect()))
        }
        "hnext" => {
            let id = node_id(&eval(&args[0], env)?)?;
            let doc = env.doc.ok_or(())?;
            next_sib(doc, id).map(V::Node).ok_or(())
        }
        _ => Err(()),
    }
}

fn eval_listcomp(args: &[E], env: &mut Env<'_>, first_only: bool) -> Result<V, ()> {
    let var = lit_str(&args[0])?;
    let iter = eval(&args[1], env)?;
    let items = iter_items(iter)?;
    let map_e = &args[2];
    let filt = &args[3];
    let default = if first_only { Some(eval(&args[4], env)?) } else { None };
    let mut out = Vec::new();
    for item in items {
        env.binds.push((var.clone(), item));
        let keep = match eval(filt, env) {
            Ok(v) => truthy(&v),
            Err(()) => {
                env.binds.pop();
                return Err(());
            }
        };
        if keep {
            let mapped = eval(map_e, env)?;
            env.binds.pop();
            if first_only {
                return Ok(mapped);
            }
            out.push(mapped);
        } else {
            env.binds.pop();
        }
    }
    if first_only {
        Ok(default.unwrap_or(V::Null))
    } else {
        Ok(V::Arr(out))
    }
}

fn iter_items(v: V) -> Result<Vec<V>, ()> {
    match v {
        V::Arr(a) => Ok(a),
        V::Obj(o) => Ok(o.into_iter().map(|(k, _)| V::Str(k)).collect()),
        V::Str(s) => Ok(s.chars().map(|c| V::Str(c.to_string())).collect()),
        _ => Err(()),
    }
}

fn eval_hfind(op: &str, args: &[E], env: &mut Env<'_>) -> Result<V, ()> {
    let doc = env.doc.ok_or(())?;
    let start = node_id(&eval(&args[0], env)?)?;
    let tag = eval_string(&args[1], env)?;
    let (attr, val, text) = if op == "hfinds" {
        (None, None, Some(eval_string(&args[2], env)?))
    } else if args.len() >= 4 {
        (Some(eval_string(&args[2], env)?), Some(eval_string(&args[3], env)?), None)
    } else {
        (None, None, None)
    };
    let pred = |d: &Doc, id: usize| -> bool {
        let n = &d.nodes[id];
        if n.is_text || n.tag.is_empty() {
            return false;
        }
        if !tag.is_empty() && n.tag != tag.to_ascii_lowercase() {
            return false;
        }
        if let (Some(a), Some(v)) = (&attr, &val) {
            if !attr_match(n, a, v) {
                return false;
            }
        }
        if let Some(t) = &text {
            let direct = direct_text(d, id);
            if direct != *t && direct.trim() != t.trim() {
                return false;
            }
        }
        true
    };
    if op == "hfind_all" {
        Ok(V::Arr(find_all(doc, start, pred).into_iter().map(V::Node).collect()))
    } else {
        Ok(find_first(doc, start, pred).map(V::Node).unwrap_or(V::Null))
    }
}

fn hattr(node: &V, key: &str, env: &Env<'_>, required: bool, default: Option<V>) -> Result<V, ()> {
    let id = match node {
        V::Null => {
            return if required { Err(()) } else { Ok(default.unwrap_or(V::Null)) };
        }
        V::Node(id) => *id,
        _ => return Err(()),
    };
    let doc = env.doc.ok_or(())?;
    if let Some(v) = attr_get(&doc.nodes[id], key) {
        Ok(V::Str(v))
    } else if required {
        Err(())
    } else {
        Ok(default.unwrap_or(V::Null))
    }
}

fn node_id(v: &V) -> Result<usize, ()> {
    match v {
        V::Node(id) => Ok(*id),
        _ => Err(()),
    }
}

fn eval_string(e: &E, env: &mut Env<'_>) -> Result<String, ()> {
    match eval(e, env)? {
        V::Str(s) => Ok(s),
        _ => Err(()),
    }
}

fn stringish(v: &V, env: &Env<'_>) -> Result<String, ()> {
    match v {
        V::Str(s) => Ok(s.clone()),
        V::Node(0) => Ok(env.page.to_string()),
        V::Node(id) => Ok(node_all_text(env.doc.ok_or(())?, *id)),
        V::Num(n) => Ok(n.clone()),
        V::Bool(true) => Ok("True".into()),
        V::Bool(false) => Ok("False".into()),
        V::Null => Ok("None".into()),
        other => Ok(py_repr(other)),
    }
}

fn py_str_value(v: &V, env: &Env<'_>) -> String {
    stringish(v, env).unwrap_or_else(|_| "None".into())
}

fn lit_str(e: &E) -> Result<String, ()> {
    match e {
        E::Str(s) => Ok(s.clone()),
        _ => Err(()),
    }
}

fn as_key(v: &V) -> Result<String, ()> {
    match v {
        V::Str(s) => Ok(s.clone()),
        V::Num(n) => Ok(n.clone()),
        _ => Err(()),
    }
}

fn as_i64(v: &V) -> Result<i64, ()> {
    match v {
        V::Num(n) => n.parse().map_err(|_| ()),
        V::Str(s) => s.trim().parse().map_err(|_| ()),
        V::Bool(true) => Ok(1),
        V::Bool(false) => Ok(0),
        _ => Err(()),
    }
}

fn get_key_owned(obj: &V, key: &str) -> Option<V> {
    match obj {
        V::Obj(o) => o.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone()).or(Some(V::Null)),
        _ => None,
    }
}

fn get_key(obj: &V, key: &str) -> Option<V> {
    match obj {
        V::Obj(o) => o.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone()),
        _ => None,
    }
}

fn index_str(obj: &V, key: &str) -> Result<V, ()> {
    match obj {
        V::Obj(o) => o.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone()).ok_or(()),
        V::Arr(a) => {
            let i = key.parse::<i64>().map_err(|_| ())?;
            index_at(&V::Arr(a.clone()), i)
        }
        _ => Err(()),
    }
}

fn index_at(obj: &V, n: i64) -> Result<V, ()> {
    let V::Arr(a) = obj else { return Err(()) };
    let i = if n < 0 { a.len() as i64 + n } else { n };
    if i < 0 {
        return Err(());
    }
    a.get(i as usize).cloned().ok_or(())
}

fn index_any(obj: &V, key: &V) -> Option<V> {
    match (obj, key) {
        (V::Obj(o), V::Str(k)) => o.iter().find(|(kk, _)| kk == k).map(|(_, v)| v.clone()),
        (V::Obj(o), V::Num(k)) => o.iter().find(|(kk, _)| kk == k).map(|(_, v)| v.clone()),
        (V::Arr(a), V::Num(n)) => n.parse::<i64>().ok().and_then(|i| {
            let i = if i < 0 { a.len() as i64 + i } else { i };
            if i < 0 { None } else { a.get(i as usize).cloned() }
        }),
        (V::Arr(a), V::Str(s)) => s.parse::<i64>().ok().and_then(|i| a.get(i as usize).cloned()),
        _ => None,
    }
}

fn op_in(needle: &V, hay: &V) -> Result<bool, ()> {
    match hay {
        V::Str(h) => {
            let V::Str(n) = needle else { return Err(()) };
            Ok(h.contains(n))
        }
        V::Arr(a) => Ok(a.iter().any(|x| values_eq(x, needle))),
        V::Obj(o) => {
            let k = match needle {
                V::Str(s) => s.clone(),
                V::Num(n) => n.clone(),
                _ => return Err(()),
            };
            Ok(o.iter().any(|(kk, _)| kk == &k))
        }
        _ => Err(()),
    }
}

fn values_eq(a: &V, b: &V) -> bool {
    match (a, b) {
        (V::Null, V::Null) => true,
        (V::Bool(x), V::Bool(y)) => x == y,
        (V::Num(x), V::Num(y)) => x == y,
        (V::Str(x), V::Str(y)) => x == y,
        (V::Arr(x), V::Arr(y)) => x.len() == y.len() && x.iter().zip(y).all(|(p, q)| values_eq(p, q)),
        (V::Obj(x), V::Obj(y)) => {
            x.len() == y.len()
                && x.iter().all(|(k, v)| y.iter().any(|(kk, vv)| k == kk && values_eq(v, vv)))
        }
        _ => false,
    }
}

fn add_v(a: &V, b: &V) -> Result<V, ()> {
    match (a, b) {
        (V::Str(x), V::Str(y)) => Ok(V::Str(format!("{x}{y}"))),
        (V::Arr(x), V::Arr(y)) => {
            let mut o = x.clone();
            o.extend(y.clone());
            Ok(V::Arr(o))
        }
        (V::Num(x), V::Num(y)) => {
            if let (Ok(i), Ok(j)) = (x.parse::<i64>(), y.parse::<i64>()) {
                return Ok(V::Num((i + j).to_string()));
            }
            Err(())
        }
        _ => Err(()),
    }
}

fn trim_chars(s: &str, chars: &str, left: bool, right: bool) -> String {
    let set: Vec<char> = chars.chars().collect();
    let mut cs: Vec<char> = s.chars().collect();
    if left {
        while cs.first().is_some_and(|c| set.contains(c)) {
            cs.remove(0);
        }
    }
    if right {
        while cs.last().is_some_and(|c| set.contains(c)) {
            cs.pop();
        }
    }
    cs.into_iter().collect()
}

fn rsplit_owned(s: &str, sep: &str, max: Option<usize>) -> Vec<V> {
    if sep.is_empty() {
        let parts: Vec<&str> = s.split_whitespace().collect();
        return parts.into_iter().map(|p| V::Str(p.to_string())).collect();
    }
    let parts: Vec<&str> = s.split(sep).collect();
    if parts.is_empty() {
        return vec![V::Str(s.to_string())];
    }
    let Some(max) = max else {
        return parts.into_iter().map(|p| V::Str(p.to_string())).collect();
    };
    // Python rsplit(sep, 0) does not split.
    if max == 0 {
        return vec![V::Str(s.to_string())];
    }
    if parts.len() <= max {
        return parts.into_iter().map(|p| V::Str(p.to_string())).collect();
    }
    // Python rsplit(sep, maxsplit): at most maxsplit splits from the right, so maxsplit+1 pieces.
    let keep_right = max;
    if parts.len() <= keep_right {
        return parts.into_iter().map(|p| V::Str(p.to_string())).collect();
    }
    let split_at = parts.len() - keep_right;
    let mut out = Vec::new();
    out.push(V::Str(parts[..split_at].join(sep)));
    for p in &parts[split_at..] {
        out.push(V::Str((*p).to_string()));
    }
    out
}

fn intv(v: &V) -> Result<V, ()> {
    match v {
        V::Bool(true) => Ok(V::Num("1".into())),
        V::Bool(false) => Ok(V::Num("0".into())),
        V::Num(n) => {
            if let Ok(i) = n.parse::<i64>() {
                return Ok(V::Num(i.to_string()));
            }
            let f: f64 = n.parse().map_err(|_| ())?;
            Ok(V::Num((f as i64).to_string()))
        }
        V::Str(s) => {
            let t = s.trim();
            let i: i64 = t.parse().map_err(|_| ())?;
            Ok(V::Num(i.to_string()))
        }
        _ => Err(()),
    }
}

fn isa(v: &V, t: &str) -> bool {
    matches!(
        (v, t),
        (V::Arr(_), "list") | (V::Obj(_), "dict") | (V::Str(_), "str") | (V::Num(_), "int") | (V::Bool(_), "bool")
    )
}

fn listify(v: &V) -> Result<V, ()> {
    match v {
        V::Arr(a) => Ok(V::Arr(a.clone())),
        V::Obj(o) => Ok(V::Arr(o.iter().map(|(k, _)| V::Str(k.clone())).collect())),
        V::Str(s) => Ok(V::Arr(s.chars().map(|c| V::Str(c.to_string())).collect())),
        _ => Err(()),
    }
}

fn dumps(v: &V) -> String {
    let mut out = String::new();
    write_json(&mut out, v);
    out
}

fn write_json(out: &mut String, v: &V) {
    match v {
        V::Null => out.push_str("null"),
        V::Bool(true) => out.push_str("true"),
        V::Bool(false) => out.push_str("false"),
        V::Num(n) => out.push_str(n),
        V::Str(s) => write_json_str(out, s),
        V::Arr(a) => {
            out.push('[');
            for (i, item) in a.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_json(out, item);
            }
            out.push(']');
        }
        V::Obj(o) => {
            out.push('{');
            for (i, (k, val)) in o.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_json_str(out, k);
                out.push_str(": ");
                write_json(out, val);
            }
            out.push('}');
        }
        V::Node(_) | V::Match(_) => out.push_str("null"),
    }
}

fn write_json_str(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c if (c as u32) > 0x7f => {
                let mut buf = [0u16; 2];
                for u in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{u:04x}"));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn raw_decode(s: &str) -> Result<V, ()> {
    let trim = s.trim_start();
    let end = json_value_end(trim).ok_or(())?;
    let parsed = crate::json::parse(&trim[..end]).map_err(|_| ())?;
    Ok(from_json(&parsed))
}

fn json_value_end(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    if b.is_empty() {
        return None;
    }
    fn skip_str(b: &[u8], mut i: usize) -> Option<usize> {
        i += 1;
        while i < b.len() {
            if b[i] == b'\\' {
                i += 2;
                continue;
            }
            if b[i] == b'"' {
                return Some(i + 1);
            }
            i += 1;
        }
        None
    }
    fn walk(b: &[u8], i: usize) -> Option<usize> {
        if i >= b.len() {
            return None;
        }
        match b[i] {
            b'"' => skip_str(b, i),
            b'{' | b'[' => {
                let close = if b[i] == b'{' { b'}' } else { b']' };
                let mut j = i + 1;
                loop {
                    while j < b.len() && b[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if j < b.len() && b[j] == close {
                        return Some(j + 1);
                    }
                    if b[i] == b'{' {
                        j = skip_str(b, j)?;
                        while j < b.len() && b[j].is_ascii_whitespace() {
                            j += 1;
                        }
                        if j >= b.len() || b[j] != b':' {
                            return None;
                        }
                        j += 1;
                        while j < b.len() && b[j].is_ascii_whitespace() {
                            j += 1;
                        }
                    }
                    j = walk(b, j)?;
                    while j < b.len() && b[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if j < b.len() && b[j] == b',' {
                        j += 1;
                        continue;
                    }
                    if j < b.len() && b[j] == close {
                        return Some(j + 1);
                    }
                    return None;
                }
            }
            b't' => s_starts(b, i, "true"),
            b'f' => s_starts(b, i, "false"),
            b'n' => s_starts(b, i, "null"),
            b'-' | b'0'..=b'9' => {
                let mut j = i + 1;
                while j < b.len() && matches!(b[j], b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-') {
                    j += 1;
                }
                Some(j)
            }
            _ => None,
        }
    }
    fn s_starts(b: &[u8], i: usize, lit: &str) -> Option<usize> {
        if b[i..].starts_with(lit.as_bytes()) {
            Some(i + lit.len())
        } else {
            None
        }
    }
    walk(b, 0)
}

fn parse_e(src: &str) -> Result<E, ()> {
    let mut p = Sexp { s: src, i: 0 };
    let e = p.parse()?;
    p.skip();
    if p.i != p.s.len() {
        return Err(());
    }
    Ok(e)
}

struct Sexp<'a> {
    s: &'a str,
    i: usize,
}

impl<'a> Sexp<'a> {
    fn parse(&mut self) -> Result<E, ()> {
        self.skip();
        match self.peek() {
            Some('(') => {
                self.bump();
                let mut xs = Vec::new();
                loop {
                    self.skip();
                    if self.peek() == Some(')') {
                        self.bump();
                        break;
                    }
                    if self.peek().is_none() {
                        return Err(());
                    }
                    xs.push(self.parse()?);
                }
                Ok(E::List(xs))
            }
            Some('"') => Ok(E::Str(self.parse_str()?)),
            Some(c) if c == '-' || c.is_ascii_digit() => Ok(E::Num(self.parse_num()?)),
            Some(_) => Ok(E::Sym(self.parse_sym()?)),
            None => Err(()),
        }
    }
    fn parse_str(&mut self) -> Result<String, ()> {
        self.bump();
        let mut out = String::new();
        while let Some(c) = self.bump() {
            match c {
                '"' => return Ok(out),
                '\\' => {
                    let e = self.bump().ok_or(())?;
                    match e {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => {
                            let hex = &self.s.get(self.i..self.i + 4).ok_or(())?;
                            let cp = u32::from_str_radix(hex, 16).map_err(|_| ())?;
                            out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
                            self.i += 4;
                        }
                        other => out.push(other),
                    }
                }
                c => out.push(c),
            }
        }
        Err(())
    }
    fn parse_num(&mut self) -> Result<String, ()> {
        let start = self.i;
        if self.peek() == Some('-') {
            self.bump();
        }
        while matches!(self.peek(), Some('0'..='9')) {
            self.bump();
        }
        if self.peek() == Some('.') {
            self.bump();
            while matches!(self.peek(), Some('0'..='9')) {
                self.bump();
            }
        }
        Ok(self.s[start..self.i].to_string())
    }
    fn parse_sym(&mut self) -> Result<String, ()> {
        let start = self.i;
        while let Some(c) = self.peek() {
            if c.is_ascii_whitespace() || "()\"".contains(c) {
                break;
            }
            self.bump();
        }
        if start == self.i {
            return Err(());
        }
        Ok(self.s[start..self.i].to_string())
    }
    fn skip(&mut self) {
        while matches!(self.peek(), Some(c) if c.is_whitespace()) {
            self.bump();
        }
    }
    fn peek(&self) -> Option<char> {
        self.s[self.i..].chars().next()
    }
    fn bump(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.i += c.len_utf8();
        Some(c)
    }
}

fn overlay_html(page: &str, scheme: &Scheme, fields: &mut Vec<(String, String)>) {
    if !scheme.also_html {
        return;
    }
    let doc = parse_html(page);
    let root = V::Node(0);
    for (k, v) in map_fields(&root, scheme.fields, page, Some(&doc)) {
        set_field(fields, &k, &v);
    }
}

fn parse_html(page: &str) -> Doc {
    let mut nodes = vec![Node {
        tag: String::new(),
        attrs: Vec::new(),
        children: Vec::new(),
        text: String::new(),
        is_text: false,
        parent: 0,
    }];
    let bytes = page.as_bytes();
    let mut stack = vec![0usize];
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            let next = bytes.get(i + 1).copied();
            if next == Some(b'!') && page[i..].starts_with("<!--") {
                if let Some(rel) = page[i + 4..].find("-->") {
                    i = i + 4 + rel + 3;
                } else {
                    break;
                }
                continue;
            }
            if next == Some(b'!') || next == Some(b'?') {
                if let Some(rel) = page[i..].find('>') {
                    i += rel + 1;
                } else {
                    break;
                }
                continue;
            }
            let name_start = next.is_some_and(|c| c.is_ascii_alphabetic() || c == b'/');
            if !name_start {
                i = push_text(&mut nodes, &mut stack, page, i, i + 1);
                continue;
            }
            if next == Some(b'/') {
                let gt = page[i..].find('>').map(|p| i + p).unwrap_or(bytes.len());
                let raw_name = page[i + 2..gt].split_whitespace().next().unwrap_or("");
                let name = raw_name.trim_end_matches('>').to_ascii_lowercase();
                while stack.len() > 1 {
                    let top = stack.pop().unwrap();
                    if nodes[top].tag == name {
                        break;
                    }
                }
                i = (gt + 1).min(bytes.len());
                continue;
            }
            let Some(rel) = page[i..].find('>') else {
                break;
            };
            let end = i + rel;
            let self_close = end > i && bytes[end - 1] == b'/';
            let inner_end = if self_close && end > i + 1 { end - 1 } else { end };
            let (tag, attrs) = parse_tag_inner(&page[i + 1..inner_end]);
            let tag_l = tag.to_ascii_lowercase();
            let parent = *stack.last().unwrap();
            let id = push_node(
                &mut nodes,
                parent,
                Node {
                    tag: tag_l.clone(),
                    attrs,
                    children: Vec::new(),
                    text: String::new(),
                    is_text: false,
                    parent,
                },
            );
            i = end + 1;
            if tag_l.is_empty() {
                continue;
            }
            let raw = tag_l == "script" || tag_l == "style";
            let void = self_close || is_void(&tag_l);
            if raw && !self_close {
                let close = format!("</{}", tag_l);
                let lower_rest = page[i..].to_ascii_lowercase();
                if let Some(rel_close) = lower_rest.find(&close) {
                    let text = page[i..i + rel_close].to_string();
                    if !text.is_empty() {
                        push_text_node(&mut nodes, id, text);
                    }
                    i += rel_close;
                    if let Some(gt) = page[i..].find('>') {
                        i += gt + 1;
                    }
                } else if i < bytes.len() {
                    push_text_node(&mut nodes, id, page[i..].to_string());
                    i = bytes.len();
                }
            } else if !void {
                stack.push(id);
            }
            continue;
        }
        let rel = page[i..].find('<').unwrap_or(bytes.len() - i);
        i = push_text(&mut nodes, &mut stack, page, i, i + rel);
    }
    Doc { nodes }
}

fn push_node(nodes: &mut Vec<Node>, parent: usize, node: Node) -> usize {
    let id = nodes.len();
    nodes.push(node);
    nodes[parent].children.push(id);
    id
}

fn push_text_node(nodes: &mut Vec<Node>, parent: usize, text: String) {
    push_node(
        nodes,
        parent,
        Node {
            tag: String::new(),
            attrs: Vec::new(),
            children: Vec::new(),
            text,
            is_text: true,
            parent,
        },
    );
}

fn push_text(nodes: &mut Vec<Node>, stack: &mut Vec<usize>, page: &str, from: usize, to: usize) -> usize {
    if to > from {
        let parent = *stack.last().unwrap();
        push_text_node(nodes, parent, html_unescape(&page[from..to]));
    }
    to
}

fn is_void(tag: &str) -> bool {
    matches!(
        tag,
        "area" | "base" | "br" | "col" | "embed" | "hr" | "img" | "input" | "link" | "meta" | "param"
            | "source" | "track" | "wbr"
    )
}

fn parse_tag_inner(inner: &str) -> (String, Vec<(String, String)>) {
    let bytes = inner.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let start = i;
    while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'/' {
        i += 1;
    }
    let tag = inner[start..i].to_string();
    let mut attrs = Vec::new();
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let ns = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' && bytes[i] != b'/' {
            i += 1;
        }
        if ns == i {
            i += 1;
            continue;
        }
        let name = inner[ns..i].to_ascii_lowercase();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let val = if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let q = bytes[i];
                i += 1;
                let vs = i;
                while i < bytes.len() && bytes[i] != q {
                    i += 1;
                }
                let v = html_unescape(&inner[vs..i]);
                if i < bytes.len() {
                    i += 1;
                }
                v
            } else {
                let vs = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                html_unescape(&inner[vs..i])
            }
        } else {
            String::new()
        };
        attrs.push((name, val));
    }
    (tag, attrs)
}

fn find_all(doc: &Doc, start: usize, pred: impl Fn(&Doc, usize) -> bool) -> Vec<usize> {
    let mut out = Vec::new();
    let mut stack: Vec<usize> = doc.nodes[start].children.iter().copied().rev().collect();
    let mut ordered = Vec::new();
    while let Some(id) = stack.pop() {
        ordered.push(id);
        if !doc.nodes[id].is_text {
            for &c in doc.nodes[id].children.iter().rev() {
                stack.push(c);
            }
        }
    }
    for id in ordered {
        if pred(doc, id) {
            out.push(id);
        }
    }
    out
}

fn find_first(doc: &Doc, start: usize, pred: impl Fn(&Doc, usize) -> bool) -> Option<usize> {
    find_all(doc, start, pred).into_iter().next()
}

fn attr_get(n: &Node, key: &str) -> Option<String> {
    let key = key.to_ascii_lowercase();
    n.attrs.iter().find(|(k, _)| k == &key).map(|(_, v)| v.clone())
}

fn attr_eq(n: &Node, key: &str, val: &str) -> bool {
    attr_get(n, key).as_deref() == Some(val)
}

fn attr_match(n: &Node, key: &str, val: &str) -> bool {
    let Some(have) = attr_get(n, key) else {
        return false;
    };
    if key.eq_ignore_ascii_case("class") {
        if have == val {
            return true;
        }
        let tokens: Vec<&str> = have.split_whitespace().collect();
        if !val.split_whitespace().any(|t| !tokens.contains(&t)) && val.split_whitespace().next().is_some()
        {
            return true;
        }
        return false;
    }
    have == val
}

fn node_all_text(doc: &Doc, id: usize) -> String {
    let mut s = String::new();
    append_text(doc, id, &mut s);
    s
}

fn append_text(doc: &Doc, id: usize, s: &mut String) {
    if doc.nodes[id].is_text {
        s.push_str(&doc.nodes[id].text);
        return;
    }
    for &c in &doc.nodes[id].children {
        append_text(doc, c, s);
    }
}

fn node_text_join(doc: &Doc, id: usize, sep: &str) -> String {
    let mut parts = Vec::new();
    collect_bits(doc, id, &mut parts);
    parts.join(sep)
}

fn collect_bits(doc: &Doc, id: usize, parts: &mut Vec<String>) {
    if doc.nodes[id].is_text {
        parts.push(doc.nodes[id].text.clone());
        return;
    }
    for &c in &doc.nodes[id].children {
        collect_bits(doc, c, parts);
    }
}

fn direct_text(doc: &Doc, id: usize) -> String {
    let mut s = String::new();
    for &c in &doc.nodes[id].children {
        if doc.nodes[c].is_text {
            s.push_str(&doc.nodes[c].text);
        }
    }
    s
}

fn next_sib(doc: &Doc, id: usize) -> Option<usize> {
    if id == 0 || id >= doc.nodes.len() {
        return None;
    }
    let parent = doc.nodes[id].parent;
    let kids = &doc.nodes[parent].children;
    let pos = kids.iter().position(|&c| c == id)?;
    kids.get(pos + 1).copied()
}

fn call_builtin(name: &str, args: &[V], env: &Env<'_>) -> Result<V, ()> {
    match name {
        "parse_datetime" => parse_datetime_v(args.first().unwrap_or(&V::Null)),
        "parse_datetime_str" => parse_datetime_str_v(args.first().unwrap_or(&V::Null)),
        "safe_deep_get" => Ok(safe_deep_get(args)),
        "get_yandex_profile_pic" => Ok(V::Str(yandex_pic(&arg_text(args.first().unwrap_or(&V::Null), env)))),
        "decode_ya_str" => Ok(V::Str(decode_ya_str(&arg_text(args.first().unwrap_or(&V::Null), env)))),
        "enrich_link" => Ok(V::Str(enrich_link(&arg_text(args.first().unwrap_or(&V::Null), env)))),
        "extract_digits" => Ok(V::Str(extract_digits(&arg_text(args.first().unwrap_or(&V::Null), env)))),
        "extract_facebook_uid" => Ok(re_group(r"graph.facebook.com/(\w+)/picture", &arg_text(args.first().unwrap_or(&V::Null), env), 1)
            .map(V::Str)
            .unwrap_or(V::Null)),
        "imgur_profile_avatar_url" => {
            let u = arg_text(args.first().unwrap_or(&V::Null), env);
            if u.is_empty() {
                Ok(V::Str(String::new()))
            } else {
                Ok(V::Str(format!("https://imgur.com/user/{u}/avatar")))
            }
        }
        "check_empty_object" => {
            let v = args.first().cloned().unwrap_or(V::Null);
            if truthy(&v) || matches!(v, V::Bool(_)) {
                Ok(v)
            } else {
                Ok(V::Null)
            }
        }
        "extract_next_data" => Ok(extract_next_data(&arg_text(args.first().unwrap_or(&V::Null), env))),
        "next_data_page_props" => Ok(V::Str(next_data_page_props(args))),
        "lnk_bio_next_props" => Ok(lnk_bio_next_props(args.first().unwrap_or(&V::Null))),
        "extract_periscope_uid" => {
            let text = arg_text(args.first().unwrap_or(&V::Null), env);
            re_group(r#""userId":"([\w\d]*)"}"#, &text, 1).map(V::Str).ok_or(())
        }
        "get_ucoz_email" => {
            let text = arg_text(args.first().unwrap_or(&V::Null), env);
            if text != "Адрес скрыт" {
                Ok(V::Str(text))
            } else {
                Ok(V::Str(String::new()))
            }
        }
        "_gh_handle_for" => Ok(gh_handle_for(args.first().unwrap_or(&V::Null), &arg_text(args.get(1).unwrap_or(&V::Null), env))),
        "_yt_social_username" => Ok(yt_social_username(args.first().unwrap_or(&V::Null), &arg_text(args.get(1).unwrap_or(&V::Null), env))),
        "_yt_redirect_urls" => Ok(yt_redirect_urls(args.first().unwrap_or(&V::Null))),
        "_yt_find_about" => Ok(yt_find_about(args.first().unwrap_or(&V::Null))),
        "_meta" => Ok(meta_call(args, env)),
        "_meta_re" => Ok(meta_re_call(args, env)),
        "_search_group" => Ok(search_group_call(args, env)),
        "_wikidot_field" => Ok(wikidot_field(args, env)),
        "_fl_ld" => Ok(fl_ld(args, env)),
        "_lens_attr" => Ok(lens_attr(args)),
        "_bio_site_links" => Ok(bio_site_links(args.first().unwrap_or(&V::Null))),
        "_bio_site_social_value" => Ok(bio_site_social_value(
            args.first().unwrap_or(&V::Null),
            &arg_text(args.get(1).unwrap_or(&V::Null), env),
        )),
        "_bio_site_section" => Ok(bio_site_section(
            args.first().unwrap_or(&V::Null),
            &arg_text(args.get(1).unwrap_or(&V::Null), env),
        )),
        "_bio_site_social_handles" => Ok(V::Arr(bio_handles(args.first().unwrap_or(&V::Null)))),
        "_faceit_current_game" => Ok(faceit_current_game(args.first().unwrap_or(&V::Null))),
        "_faceit_streaming_links" => Ok(faceit_streaming(args.first().unwrap_or(&V::Null))),
        "_paragraph_fullname" => Ok(paragraph_fullname(args.first().unwrap_or(&V::Null))),
        "_habr_profile" => Ok(V::Str(habr_profile(&arg_text(args.first().unwrap_or(&V::Null), env)))),
        "_xenforo_profile" => Ok(V::Str(xenforo_profile(&arg_text(args.first().unwrap_or(&V::Null), env)))),
        "_phpbb_profile" => Ok(V::Str(phpbb_profile(&arg_text(args.first().unwrap_or(&V::Null), env)))),
        "_nodebb_profile" => Ok(V::Str(nodebb_profile(&arg_text(args.first().unwrap_or(&V::Null), env)))),
        "_discourse_html_profile" => Ok(V::Str(discourse_profile(&arg_text(args.first().unwrap_or(&V::Null), env)))),
        "_gitea_profile" => Ok(V::Str(gitea_profile(&arg_text(args.first().unwrap_or(&V::Null), env)))),
        "_bbpress_profile" => Ok(V::Str(bbpress_profile(&arg_text(args.first().unwrap_or(&V::Null), env)))),
        "_buddypress_profile" => Ok(V::Str(buddypress_profile(&arg_text(args.first().unwrap_or(&V::Null), env)))),
        "_vanilla_profile" => Ok(V::Str(vanilla_profile(&arg_text(args.first().unwrap_or(&V::Null), env)))),
        "_snapchat_profile" => Ok(V::Str(snapchat_profile(&arg_text(args.first().unwrap_or(&V::Null), env)))),
        "_patreon_rsc_bootstrap" => Ok(V::Str(patreon_bootstrap(&arg_text(args.first().unwrap_or(&V::Null), env)))),
        "_patreon_user" => Ok(patreon_user(args.first().unwrap_or(&V::Null))),
        "_virgool_user_row_from_chunk" => virgool_user_row(&arg_text(args.first().unwrap_or(&V::Null), env)),
        "_virgool_social" => Ok(virgool_social(args.first().unwrap_or(&V::Null), &arg_text(args.get(1).unwrap_or(&V::Null), env))),
        "_virgool_links" => Ok(V::Arr(virgool_links(args.first().unwrap_or(&V::Null)))),
        "_flarum_user" => Ok(V::Str(flarum_user(args, env))),
        "_sc_value" => Ok(sc_value(args, env)),
        "get_ucoz_uid_node" | "get_ucoz_userlink" | "get_ucoz_domain" | "get_ucoz_image" => Err(()),
        _ => Err(()),
    }
}

fn arg_text(v: &V, env: &Env<'_>) -> String {
    match v {
        V::Str(s) => s.clone(),
        V::Num(n) => n.clone(),
        V::Bool(true) => "True".into(),
        V::Bool(false) => "False".into(),
        V::Node(0) => env.page.to_string(),
        V::Node(id) => env.doc.map(|d| node_all_text(d, *id)).unwrap_or_default(),
        _ => String::new(),
    }
}

fn re_group(pat: &str, text: &str, group: usize) -> Option<String> {
    schemes_rex::search(text, pat)?.get(group).map(|s| s.to_string())
}

fn findall_whole(pattern: &str, text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    let mut guard = 0;
    while !rest.is_empty() && guard < 10_000 {
        guard += 1;
        let Some(caps) = schemes_rex::search(rest, pattern) else {
            break;
        };
        let Some(whole) = caps.get(0) else {
            break;
        };
        let start = whole.as_ptr() as usize - rest.as_ptr() as usize;
        let end = start + whole.len();
        out.push(whole.to_string());
        if end == 0 {
            let ch = rest.chars().next().unwrap();
            rest = &rest[ch.len_utf8()..];
        } else if end <= rest.len() {
            rest = &rest[end..];
        } else {
            break;
        }
    }
    out
}

fn percent_unquote(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(h) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(h);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn strip_tags(fragment: &str) -> String {
    let mut out = String::new();
    let mut i = 0;
    let b = fragment.as_bytes();
    while i < b.len() {
        if b[i] == b'<' {
            if let Some(rel) = fragment[i..].find('>') {
                i += rel + 1;
                continue;
            }
        }
        let ch = fragment[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    html_unescape(&out)
}

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn digits_only(value: &str) -> Option<String> {
    let d: String = value.chars().filter(|c| c.is_ascii_digit()).collect();
    if d.is_empty() {
        None
    } else {
        Some(d)
    }
}

fn opt_str(v: Option<String>) -> V {
    match v {
        Some(s) if !s.is_empty() => V::Str(s),
        _ => V::Null,
    }
}

fn dumps_keep(pairs: Vec<(&str, V)>) -> String {
    dumps(&V::Obj(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect()))
}

fn dumps_truthy_v(pairs: Vec<(&str, V)>) -> String {
    let o = pairs
        .into_iter()
        .filter(|(_, v)| truthy(v))
        .map(|(k, v)| (k.to_string(), v))
        .collect();
    dumps(&V::Obj(o))
}

fn safe_deep_get(args: &[V]) -> V {
    if args.is_empty() {
        return V::Null;
    }
    let mut keys = &args[1..];
    let mut default = V::Null;
    if let Some(last) = keys.last() {
        if matches!(last, V::Arr(_) | V::Obj(_)) {
            default = last.clone();
            keys = &keys[..keys.len() - 1];
        }
    }
    let mut cur = args[0].clone();
    for k in keys {
        match index_any(&cur, k) {
            Some(v) => cur = v,
            None => return default,
        }
    }
    cur
}

fn yandex_pic(default_avatar_id: &str) -> String {
    if default_avatar_id.is_empty() {
        return "https://avatars.mds.yandex.net/get-yapic/0/0-0/islands-300".into();
    }
    let id = default_avatar_id.replace("user_avatar/yapic/", "");
    format!("https://avatars.mds.yandex.net/get-yapic/{id}/islands-200")
}

fn decode_ya_str(val: &str) -> String {
    let mut bytes = Vec::new();
    for c in val.chars() {
        if c as u32 > 255 {
            return val.to_string();
        }
        bytes.push(c as u8);
    }
    String::from_utf8(bytes).unwrap_or_else(|_| val.to_string())
}

fn enrich_link(html_url: &str) -> String {
    let fixed = html_url.trim_start_matches('/');
    if !fixed.is_empty() && !fixed.starts_with("http") {
        format!("https://{fixed}")
    } else {
        fixed.to_string()
    }
}

fn extract_digits(text: &str) -> String {
    re_group(r"\d+", text, 0).unwrap_or_default()
}

fn extract_next_data(html: &str) -> V {
    let Some(raw) = re_group(
        r#"<script id="__NEXT_DATA__" type="application/json"[^>]*>([\s\S]+?)</script>"#,
        html,
        1,
    ) else {
        return V::Obj(Vec::new());
    };
    crate::json::parse(&raw).map(|v| from_json(&v)).unwrap_or(V::Obj(Vec::new()))
}

fn next_data_page_props(args: &[V]) -> String {
    if args.is_empty() {
        return "{}".into();
    }
    let data = match &args[0] {
        V::Str(s) => extract_next_data(s),
        other => other.clone(),
    };
    let mut keys = vec![V::Str("props".into()), V::Str("pageProps".into())];
    keys.extend(args[1..].iter().cloned());
    let mut cur = data;
    for k in &keys {
        match index_any(&cur, k) {
            Some(v) => cur = v,
            None => return "{}".into(),
        }
    }
    match cur {
        V::Str(s) => s,
        other => dumps(&other),
    }
}

fn lnk_bio_next_props(next_data: &V) -> V {
    let V::Obj(_) = next_data else {
        return V::Obj(Vec::new());
    };
    let pp = get_key(next_data, "props")
        .and_then(|p| get_key(&p, "pageProps"))
        .unwrap_or(V::Null);
    let V::Obj(_) = &pp else {
        return V::Obj(Vec::new());
    };
    for key in ["profile", "user", "account", "data"] {
        if let Some(v) = get_key(&pp, key) {
            if matches!(v, V::Obj(_))
                && ["username", "displayName", "name", "links", "bio"]
                    .iter()
                    .any(|k| get_key(&v, k).is_some_and(|x| truthy(&x)))
            {
                return v;
            }
        }
    }
    pp
}

fn gh_handle_for(accounts: &V, provider: &str) -> V {
    let V::Arr(list) = accounts else {
        return V::Null;
    };
    for acc in list {
        let Some(V::Str(p)) = get_key(acc, "provider") else {
            continue;
        };
        if p != provider {
            continue;
        }
        let url = match get_key(acc, "url") {
            Some(V::Str(s)) => s,
            _ => String::new(),
        };
        let url = url.split('?').next().unwrap_or("").split('#').next().unwrap_or("").trim_end_matches('/');
        let handle = url.rsplit('/').next().unwrap_or("").trim_start_matches('@');
        if handle.is_empty() {
            return V::Null;
        }
        if provider == "bluesky" {
            return V::Str(handle.trim_end_matches(".bsky.social").to_string());
        }
        return V::Str(handle.to_string());
    }
    V::Null
}

fn yt_redirect_urls(data: &V) -> V {
    let dumped = dumps(data);
    let mut urls = Vec::new();
    for u in schemes_rex::findall_group1(r#"youtube\.com/redirect\?[^"]*?q=([^"&]+)"#, &dumped) {
        let decoded = percent_unquote(&u);
        if decoded.contains("youtube.com") || decoded.contains("google.com") {
            continue;
        }
        if !urls.contains(&decoded) {
            urls.push(decoded);
        }
    }
    V::Arr(urls.into_iter().map(V::Str).collect())
}

fn yt_find_about(data: &V) -> V {
    let mut stack = vec![data.clone()];
    while let Some(node) = stack.pop() {
        match node {
            V::Obj(o) => {
                if let Some((_, about)) = o.iter().find(|(k, v)| k == "aboutChannelViewModel" && matches!(v, V::Obj(_)))
                {
                    return about.clone();
                }
                for (_, v) in o {
                    stack.push(v);
                }
            }
            V::Arr(a) => {
                for v in a {
                    stack.push(v);
                }
            }
            _ => {}
        }
    }
    V::Obj(Vec::new())
}

fn strip_http_host(url: &str) -> String {
    let rest = if let Some(r) = url.strip_prefix("https://") {
        r
    } else if let Some(r) = url.strip_prefix("http://") {
        r
    } else {
        return url.to_string();
    };
    if let Some(r) = rest.strip_prefix("www.") {
        return r.to_string();
    }
    let b = rest.as_bytes();
    if b.len() >= 3 && b[0].is_ascii_lowercase() && b[1].is_ascii_lowercase() && b[2] == b'.' {
        return rest[3..].to_string();
    }
    rest.to_string()
}

fn yt_social_username(data: &V, domain: &str) -> V {
    let Some(V::Arr(urls)) = get_key(data, "_all_redirect_urls") else {
        return V::Null;
    };
    for u in urls {
        let V::Str(url) = u else {
            continue;
        };
        if !url.to_lowercase().contains(&domain.to_lowercase()) {
            continue;
        }
        let stripped = strip_http_host(&url);
        let path: Vec<&str> = stripped.split('/').collect();
        if path.len() >= 2 && !path[1].is_empty() {
            let username = path[1].trim_end_matches('/');
            if !username.is_empty() && username != "invite" {
                return V::Str(username.to_string());
            }
        }
        if url.contains("invite") && path.len() >= 3 {
            return V::Str(path[2].trim_end_matches('/').to_string());
        }
    }
    V::Null
}

fn doc_of<'a>(env: &'a Env<'a>) -> Option<&'a Doc> {
    env.doc
}

fn node_arg(v: &V) -> Option<usize> {
    match v {
        V::Node(id) => Some(*id),
        _ => None,
    }
}

fn meta_call(args: &[V], env: &Env<'_>) -> V {
    let Some(doc) = doc_of(env) else {
        return V::Null;
    };
    let start = node_arg(args.first().unwrap_or(&V::Null)).unwrap_or(0);
    let prop = arg_text(args.get(1).unwrap_or(&V::Null), env);
    let attr = if args.len() >= 3 {
        arg_text(&args[2], env)
    } else {
        "content".into()
    };
    let tag_attr = if args.len() >= 4 {
        arg_text(&args[3], env)
    } else {
        "property".into()
    };
    let Some(id) = find_first(doc, start, |d, id| d.nodes[id].tag == "meta" && attr_eq(&d.nodes[id], &tag_attr, &prop))
    else {
        return V::Null;
    };
    attr_get(&doc.nodes[id], &attr).map(V::Str).unwrap_or(V::Null)
}

fn meta_re_call(args: &[V], env: &Env<'_>) -> V {
    if args.len() < 3 {
        return V::Null;
    }
    let prop = arg_text(&args[1], env);
    let pattern = arg_text(&args[2], env);
    let group = if args.len() >= 4 {
        as_i64(&args[3]).unwrap_or(1) as usize
    } else {
        1
    };
    let tag_attr = if args.len() >= 5 {
        arg_text(&args[4], env)
    } else {
        "property".into()
    };
    let val = meta_call(&[args[0].clone(), V::Str(prop), V::Str("content".into()), V::Str(tag_attr)], env);
    let V::Str(text) = val else {
        return V::Null;
    };
    if text.is_empty() {
        return V::Null;
    }
    re_group(&pattern, &text, group).map(V::Str).unwrap_or(V::Null)
}

fn search_group_call(args: &[V], env: &Env<'_>) -> V {
    if args.len() < 2 {
        return V::Null;
    }
    let pattern = arg_text(&args[0], env);
    let text = match &args[1] {
        V::Null => String::new(),
        other => arg_text(other, env),
    };
    let group = if args.len() >= 3 {
        as_i64(&args[2]).unwrap_or(1) as usize
    } else {
        1
    };
    re_group(&pattern, &text, group).map(V::Str).unwrap_or(V::Null)
}

fn wikidot_field(args: &[V], env: &Env<'_>) -> V {
    let Some(doc) = doc_of(env) else {
        return V::Null;
    };
    let start = node_arg(args.first().unwrap_or(&V::Null)).unwrap_or(0);
    let label = arg_text(args.get(1).unwrap_or(&V::Null), env);
    let Some(box_id) = find_first(doc, start, |d, id| attr_match(&d.nodes[id], "class", "profile-box")) else {
        return V::Null;
    };
    for dt in find_all(doc, box_id, |d, id| d.nodes[id].tag == "dt") {
        let text = collapse_ws(&node_all_text(doc, dt));
        if text.trim_end_matches(':').trim() != label.trim() {
            continue;
        }
        let mut sib = next_sib(doc, dt);
        while let Some(id) = sib {
            if doc.nodes[id].is_text {
                if doc.nodes[id].text.trim().is_empty() {
                    sib = next_sib(doc, id);
                    continue;
                }
                break;
            }
            if doc.nodes[id].tag == "dd" {
                let t = text_strip_join(doc, id, " ");
                return if t.is_empty() { V::Null } else { V::Str(t) };
            }
            break;
        }
    }
    V::Null
}

fn text_strip_join(doc: &Doc, id: usize, sep: &str) -> String {
    let mut parts = Vec::new();
    collect_stripped(doc, id, &mut parts);
    parts.join(sep)
}

fn collect_stripped(doc: &Doc, id: usize, parts: &mut Vec<String>) {
    if doc.nodes[id].is_text {
        let t = doc.nodes[id].text.split_whitespace().collect::<Vec<_>>().join(" ");
        if !t.is_empty() {
            parts.push(t);
        }
        return;
    }
    for &c in &doc.nodes[id].children {
        collect_stripped(doc, c, parts);
    }
}

fn fl_ld(args: &[V], env: &Env<'_>) -> V {
    let Some(doc) = doc_of(env) else {
        return V::Null;
    };
    let start = node_arg(args.first().unwrap_or(&V::Null)).unwrap_or(0);
    let Some(tag) = find_first(doc, start, |d, id| {
        d.nodes[id].tag == "script" && attr_eq(&d.nodes[id], "type", "application/ld+json")
    }) else {
        return V::Null;
    };
    let raw = node_all_text(doc, tag);
    let Ok(parsed) = crate::json::parse(raw.trim()) else {
        return V::Null;
    };
    let mut data = from_json(&parsed);
    for k in args.iter().skip(1) {
        let V::Str(key) = k else {
            return V::Null;
        };
        match &data {
            V::Obj(_) => data = get_key(&data, key).unwrap_or(V::Null),
            _ => return V::Null,
        }
    }
    if truthy(&data) {
        data
    } else {
        V::Null
    }
}

fn lens_attr(args: &[V]) -> V {
    let Some(V::Arr(attrs)) = args.first() else {
        return V::Null;
    };
    if attrs.is_empty() {
        return V::Null;
    }
    let wanted: Vec<String> = args.iter().skip(1).map(|k| arg_text_simple(k).to_lowercase()).collect();
    for a in attrs {
        let Some(V::Str(key)) = get_key(a, "key") else {
            continue;
        };
        if !wanted.iter().any(|w| w == &key.to_lowercase()) {
            continue;
        }
        if let Some(v) = get_key(a, "value") {
            if truthy(&v) {
                return v;
            }
        }
    }
    V::Null
}

fn arg_text_simple(v: &V) -> String {
    match v {
        V::Str(s) => s.clone(),
        V::Num(n) => n.clone(),
        _ => String::new(),
    }
}

fn bio_site_section(profile: &V, section_type: &str) -> V {
    let Some(V::Arr(body)) = get_key(profile, "body") else {
        return V::Obj(Vec::new());
    };
    for item in body {
        if get_key(&item, "type").as_ref().and_then(|v| match v {
            V::Str(s) => Some(s.as_str()),
            _ => None,
        }) == Some(section_type)
        {
            return get_key(&item, "section").filter(|v| matches!(v, V::Obj(_))).unwrap_or(V::Obj(Vec::new()));
        }
    }
    V::Obj(Vec::new())
}

fn bio_handles(profile: &V) -> Vec<V> {
    match get_key(&bio_site_section(profile, "section_social"), "handles") {
        Some(V::Arr(a)) => a,
        _ => Vec::new(),
    }
}

fn bio_site_links(profile: &V) -> V {
    let mut urls = Vec::new();
    for handle in bio_handles(profile) {
        if let Some(V::Str(u)) = get_key(&handle, "url") {
            if !u.is_empty() {
                urls.push(V::Str(u));
            }
        }
    }
    let links = bio_site_section(profile, "section_links");
    if let Some(V::Arr(list)) = get_key(&links, "links") {
        for link in list {
            if let Some(V::Str(u)) = get_key(&link, "url") {
                if !u.is_empty() {
                    urls.push(V::Str(u));
                }
            }
        }
    }
    V::Arr(urls)
}

fn bio_site_social_value(profile: &V, provider: &str) -> V {
    for handle in bio_handles(profile) {
        if get_key(&handle, "type").as_ref().and_then(|v| match v {
            V::Str(s) => Some(s.as_str()),
            _ => None,
        }) == Some(provider)
        {
            return get_key(&handle, "value").unwrap_or(V::Null);
        }
    }
    V::Null
}

fn faceit_current_game(profile: &V) -> V {
    let games = get_key(profile, "games").unwrap_or(V::Obj(Vec::new()));
    if let Some(V::Str(flag)) = get_key(profile, "flag") {
        if let Some(g) = get_key(&games, &flag) {
            if matches!(g, V::Obj(_)) {
                return g;
            }
        }
    }
    if let V::Obj(o) = games {
        for (_, game) in o {
            if matches!(game, V::Obj(_)) {
                return game;
            }
        }
    }
    V::Obj(Vec::new())
}

fn faceit_streaming(profile: &V) -> V {
    let Some(V::Obj(streaming)) = get_key(profile, "streaming") else {
        return V::Obj(Vec::new());
    };
    let mut links = Vec::new();
    for (platform, handle) in streaming {
        if truthy(&handle) {
            let key = platform.strip_suffix("_id").unwrap_or(&platform).to_string();
            links.push((key, handle));
        }
    }
    V::Obj(links)
}

fn paragraph_fullname(blog: &V) -> V {
    let user = get_key(blog, "user").unwrap_or(V::Obj(Vec::new()));
    let mut shown = get_key(&user, "displayName")
        .and_then(|d| get_key(&d, "fullName"))
        .and_then(|v| match v {
            V::Str(s) => Some(s),
            _ => None,
        })
        .unwrap_or_default();
    shown = shown.trim().to_string();
    let wallet = get_key(&user, "wallet_address")
        .and_then(|v| match v {
            V::Str(s) => Some(s),
            _ => None,
        })
        .unwrap_or_default();
    if shown.to_lowercase() == wallet.trim().to_lowercase() {
        shown.clear();
    }
    if !shown.is_empty() {
        return V::Str(shown);
    }
    match get_key(blog, "name") {
        Some(V::Str(s)) if !s.is_empty() => V::Str(s),
        _ => V::Null,
    }
}

fn slice_after(page: &str, whole: &str) -> String {
    let start = whole.as_ptr() as usize - page.as_ptr() as usize + whole.len();
    if start <= page.len() {
        page[start..].to_string()
    } else {
        String::new()
    }
}

fn habr_profile(page: &str) -> String {
    let Some(m) = schemes_rex::search(page, r"window\.__PINIA_STATE__\s*=\s*") else {
        return "{}".into();
    };
    let Some(whole) = m.get(0) else {
        return "{}".into();
    };
    let rest = slice_after(page, whole);
    let Ok(store) = raw_decode(&rest) else {
        return "{}".into();
    };
    let refs = get_key(&store, "users")
        .and_then(|u| get_key(&u, "authorRefs"))
        .unwrap_or(V::Obj(Vec::new()));
    if let V::Obj(o) = refs {
        for (k, v) in o {
            if k != "__ALIAS_STORE__" && matches!(v, V::Obj(_)) {
                return dumps(&v);
            }
        }
    }
    "{}".into()
}

fn xenforo_profile(page: &str) -> String {
    if let Some(caps) = schemes_rex::search(page, r#"og:url"\s+content="[^"]*/members/([^/"]+)\.(\d+)/"#) {
        let username = caps.get(1).map(percent_unquote);
        let uid = caps.get(2).map(|s| s.to_string());
        return xenforo_body(page, uid, username);
    }
    if page.contains("memberHeader") {
        let uid = re_group(r#"data-user-id="(\d+)""#, page, 1);
        return xenforo_body(page, uid, None);
    }
    "{}".into()
}

fn xenforo_body(page: &str, uid: Option<String>, username: Option<String>) -> String {
    let times = schemes_rex::findall_group1(r#"<time[^>]*datetime="([^"]+)""#, page);
    let posts = re_group(r#"search/member\?user_id=\d+"[^>]*>\s*([\d,.\s]+?)\s*<"#, page, 1)
        .as_deref()
        .and_then(digits_only);
    let points = re_group(r#"/trophies"[^>]*>\s*([\d,.\s]+?)\s*<"#, page, 1)
        .as_deref()
        .and_then(digits_only);
    dumps_keep(vec![
        ("uid", opt_str(uid)),
        ("username", opt_str(username)),
        (
            "image",
            opt_str(re_group(r#"<img[^>]+src="([^"]*/avatars/[^"]+)""#, page, 1)),
        ),
        ("created_at", opt_str(times.first().cloned())),
        ("latest_activity_at", opt_str(times.get(1).cloned())),
        ("posts_count", opt_str(posts)),
        ("xenforo_points", opt_str(points)),
    ])
}

const PHPBB_MEMBER: &str =
    r#"<a href="[^"]*memberlist\.php\?mode=viewprofile(?:&amp;|&)u=(\d+)[^"]*"[^>]*>([^<]+)</a>"#;

fn phpbb_profile(page: &str) -> String {
    let posts = findall_whole(r#"<dl class="postprofile[^"]*">[\s\S]*?</dl>"#, page);
    if !posts.is_empty() {
        let mut names = Vec::new();
        let mut uids = Vec::new();
        for block in &posts {
            let name = re_group(r#"<dt class="author">[^<]*<(?:a|span)[^>]*>([^<]+)<"#, block, 1)
                .map(|s| strip_tags(&s).trim().to_string());
            if !names.iter().any(|n| n == &name) {
                names.push(name);
            }
            if let Some(uid) = re_group(PHPBB_MEMBER, block, 1) {
                if !uids.contains(&uid) {
                    uids.push(uid);
                }
            }
        }
        if names.iter().any(|n| n.is_none()) || names.len() != 1 || uids.len() != 1 {
            return "{}".into();
        }
        return dumps_keep(vec![
            ("uid", V::Str(uids.pop().unwrap())),
            ("username", opt_str(names.pop().unwrap())),
        ]);
    }
    if let Some(listing) = re_group(r#"<table[^>]*id="memberlist"[\s\S]*?</table>"#, page, 0) {
        let rows: Vec<String> = findall_whole(r#"<tr[^>]*>[\s\S]*?</tr>"#, &listing)
            .into_iter()
            .filter(|row| schemes_rex::search(row, PHPBB_MEMBER).is_some())
            .collect();
        if rows.len() != 1 {
            return "{}".into();
        }
        let row = &rows[0];
        let caps = schemes_rex::search(row, PHPBB_MEMBER);
        let uid = caps.as_ref().and_then(|c| c.get(1)).map(|s| s.to_string());
        let username = caps.as_ref().and_then(|c| c.get(2)).map(|s| s.trim().to_string());
        let created = re_group(r#"<td>\s*([^<]*?)\s*</td>"#, row, 1);
        let posts_count = re_group(r#"<td class="posts">\s*(?:<a[^>]*>)?\s*([\d,.\s]+?)\s*<"#, row, 1)
            .as_deref()
            .and_then(digits_only);
        let website = re_group(r#"<td class="info">[\s\S]*?<a[^>]*href="([^"]+)""#, row, 1);
        return dumps_keep(vec![
            ("uid", opt_str(uid)),
            ("username", opt_str(username)),
            ("created_at", opt_str(created)),
            ("posts_count", opt_str(posts_count)),
            ("website", opt_str(website)),
        ]);
    }
    let details = re_group(
        r#"<dl class="left-box details profile-details">[\s\S]*?<dd>([\s\S]*?)</dd>"#,
        page,
        1,
    );
    let uid = re_group(r#"href="[^"]*search\.php\?author_id=(\d+)"#, page, 1);
    if details.is_none() || uid.is_none() {
        return "{}".into();
    }
    let uid = uid.unwrap();
    let activity_pat = format!(r#"<dl class="details">(?:(?!</dl>)[\s\S])*?author_id={uid}"#);
    let activity = re_group(&activity_pat, page, 0);
    let created = activity.as_ref().and_then(|a| re_group(r#"<dd>\s*([^<]*?)\s*</dd>"#, a, 1));
    let posts_count = activity
        .as_ref()
        .and_then(|a| re_group(r#"<dd>\s*([\d,.\s]+?)\s*(?:\||<)"#, a, 1))
        .as_deref()
        .and_then(digits_only);
    let username = details.as_deref().and_then(|d| {
        let t = strip_tags(d);
        let t = t.trim();
        if t.is_empty() {
            None
        } else {
            Some(t.to_string())
        }
    });
    dumps_keep(vec![
        ("uid", V::Str(uid)),
        ("username", opt_str(username)),
        ("created_at", opt_str(created)),
        ("posts_count", opt_str(posts_count)),
    ])
}

fn nodebb_profile(page: &str) -> String {
    let Ok(parsed) = crate::json::parse(page.trim()) else {
        return "{}".into();
    };
    let data = from_json(&parsed);
    let V::Obj(_) = &data else {
        return "{}".into();
    };
    if !get_key(&data, "uid").is_some_and(|v| truthy(&v)) || !get_key(&data, "username").is_some_and(|v| truthy(&v)) {
        return "{}".into();
    }
    for key in ["userslug", "joindate", "postcount", "icon:bgColor", "email:confirmed"] {
        if get_key(&data, key).is_none() {
            return "{}".into();
        }
    }
    dumps(&data)
}

fn flarum_user(args: &[V], env: &Env<'_>) -> String {
    let page = arg_text(args.first().unwrap_or(&V::Null), env);
    let Ok(parsed) = crate::json::parse(page.trim()) else {
        return "{}".into();
    };
    let doc = from_json(&parsed);
    let V::Obj(_) = &doc else {
        return "{}".into();
    };
    let url = if args.len() >= 2 { arg_text(&args[1], env) } else { String::new() };
    let wanted = query_one(&url, "filter[q]");
    let Some(wanted) = wanted else {
        return "{}".into();
    };
    let data = get_key(&doc, "data").unwrap_or(V::Null);
    let candidates: Vec<V> = match data {
        V::Arr(a) => a,
        V::Obj(_) => vec![data],
        _ => Vec::new(),
    };
    for user in candidates {
        if get_key(&user, "type").and_then(|v| match v {
            V::Str(s) => Some(s),
            _ => None,
        }) != Some("users".into())
        {
            continue;
        }
        let Some(V::Obj(_)) = get_key(&user, "attributes") else {
            continue;
        };
        let attrs = get_key(&user, "attributes").unwrap();
        if let Some(V::Str(name)) = get_key(&attrs, "username") {
            if name.eq_ignore_ascii_case(&wanted) {
                return dumps(&user);
            }
        }
    }
    "{}".into()
}

fn query_one(url: &str, key: &str) -> Option<String> {
    let q = url.split_once('?')?.1.split('#').next().unwrap_or("");
    for pair in q.split('&') {
        let mut it = pair.splitn(2, '=');
        let k = percent_unquote(it.next().unwrap_or(""));
        let v = percent_unquote(it.next().unwrap_or(""));
        if k == key && !v.is_empty() {
            return Some(v);
        }
    }
    None
}

fn discourse_profile(page: &str) -> String {
    let mut username = re_group(r#"<link rel="canonical" href="[^"]*/u/([^"/?#]+)"#, page, 1).map(|s| html_unescape(&s));
    if username.is_none() && schemes_rex::search(page, r"<title>\s*Profile - ").is_some() {
        username = re_group(r#"/user_avatar/[^/"]+/([^/"]+)/"#, page, 1).map(|s| html_unescape(&s));
    }
    let Some(username) = username.filter(|s| !s.is_empty()) else {
        return "{}".into();
    };
    let bio = re_group(r#"property="og:description" content="([^"]*)""#, page, 1).map(|s| html_unescape(&s));
    let image = re_group(r#"property="og:image" content="([^"]+)""#, page, 1).map(|s| html_unescape(&s));
    if bio.as_ref().map(|s| s.is_empty()).unwrap_or(true) && image.as_ref().map(|s| s.is_empty()).unwrap_or(true) {
        return "{}".into();
    }
    dumps_keep(vec![
        ("username", V::Str(username)),
        ("bio", opt_str(bio)),
        ("image", opt_str(image)),
    ])
}

fn gitea_profile(page: &str) -> String {
    let Some(caps) = schemes_rex::search(
        page,
        r#"<a[^>]*href="[^"]*/([^/"?]+)\?tab=followers"[^>]*>([\s\S]*?)</a>"#,
    ) else {
        return "{}".into();
    };
    let username = html_unescape(caps.get(1).unwrap_or(""));
    let count_frag = caps.get(2).unwrap_or("");
    let following = re_group(
        &format!(
            r#"<a[^>]*href="[^"]*/{}\?tab=following"[^>]*>([\s\S]*?)</a>"#,
            regex_escape(caps.get(1).unwrap_or(""))
        ),
        page,
        1,
    );
    let og = |prop: &str| -> Option<String> {
        let pat = format!(r#"<meta property="og:{prop}" content="([^"]*)""#);
        re_group(&pat, page, 1).map(|s| html_unescape(&s).trim().to_string()).filter(|s| !s.is_empty())
    };
    let mut image = og("image");
    if image.as_ref().is_some_and(|u| {
        schemes_rex::search(u, r"https?://(?:localhost|127\.0\.0\.1|\[::1\])(?:[:/]|$)").is_some()
    }) {
        image = None;
    }
    let title = og("title");
    let fullname = title.filter(|t| t != &username);
    dumps_keep(vec![
        ("username", V::Str(username)),
        ("fullname", opt_str(fullname)),
        ("image", opt_str(image)),
        (
            "created_at",
            opt_str(re_group(
                r#"Joined on\s*<(?:relative-time|absolute-date)\b[^>]*?\s(?:datetime|date)="([^"]+)""#,
                page,
                1,
            )),
        ),
        ("follower_count", opt_str(count_number(count_frag))),
        ("following_count", opt_str(following.as_deref().and_then(count_number))),
    ])
}

fn count_number(fragment: &str) -> Option<String> {
    let plain = strip_tags(fragment);
    let number = re_group(r"(\d[\d,.\s]*)", &plain, 1)?;
    digits_only(&number)
}

fn regex_escape(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if "\\.^$|?*+()[]{}".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

fn bbpress_profile(page: &str) -> String {
    let avatar = re_group(r#"(<div[^>]*id=["']bbp-user-avatar["'][\s\S]*?</a>)"#, page, 1);
    let text = |fragment: &str| -> Option<String> {
        let plain = strip_tags(fragment).replace('<', " ");
        let t = collapse_ws(&plain);
        if t.is_empty() {
            None
        } else {
            Some(t)
        }
    };
    let paras = |cls: &str| -> Vec<String> {
        let pat = format!(
            r#"<p[^>]*class=["'][^"']*\b{cls}\b[^"']*["'][^>]*>([\s\S]*?)</p>"#
        );
        schemes_rex::findall_group1(&pat, page)
            .into_iter()
            .filter_map(|f| text(&f))
            .collect()
    };
    let tail = |value: &str| -> String {
        if value.contains(':') {
            value.rsplit(':').next().unwrap_or(value).trim().to_string()
        } else {
            value.to_string()
        }
    };
    let count = |cls: &str| -> Option<String> {
        let joined = paras(cls).join(" ");
        let found = schemes_rex::findall_group1(r"([\d][\d,.\u{00a0}\s]*)\s*$", &joined);
        found.last().and_then(|s| digits_only(s))
    };
    let roles = paras("bbp-user-forum-role");
    let ages: Vec<String> = roles.iter().filter(|p| p.chars().any(|c| c.is_ascii_digit())).map(|p| tail(p)).collect();
    let names: Vec<String> = roles
        .iter()
        .filter(|p| !p.chars().any(|c| c.is_ascii_digit()))
        .map(|p| tail(p))
        .collect();
    let heading = re_group(r"<h2[^>]*entry-title[^>]*>\s*(@[\s\S]*?)</h2>", page, 1).and_then(|s| text(&s));
    let sources = schemes_rex::findall_group1(
        r#"(?:data-lazy-)?src=["']([^"']+)["']"#,
        avatar.as_deref().unwrap_or(""),
    );
    let image = sources.into_iter().find(|s| !s.starts_with("data:"));
    let username = heading
        .as_deref()
        .map(|h| h.trim_start_matches('@').to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| re_group(r#"href=["'][^"']*/users/([^/"'?#]+)"#, avatar.as_deref().unwrap_or(""), 1));
    let fullname = re_group(r#"title=["']([^"']+)["']"#, avatar.as_deref().unwrap_or(""), 1)
        .map(|s| html_unescape(&s).trim().to_string())
        .filter(|s| !s.is_empty());
    dumps_truthy_v(vec![
        ("username", opt_str(username)),
        ("fullname", opt_str(fullname)),
        ("image", opt_str(image.map(|s| html_unescape(&s)))),
        ("created_ago", opt_str(ages.first().cloned())),
        ("created_at", opt_str(paras("bbp-user-member-since").first().map(|p| tail(p)))),
        ("role", opt_str(names.first().cloned())),
        ("topics_count", opt_str(count("bbp-user-topic-count"))),
        ("replies_count", opt_str(count("bbp-user-reply-count"))),
        ("bio", opt_str(paras("bbp-user-description").first().cloned())),
    ])
}

fn buddypress_profile(page: &str) -> String {
    let header = re_group(r#"(<div[^>]*id=["']item-header[\s\S]{0,4000})"#, page, 1).unwrap_or_default();
    let username = re_group(
        r#"rel=["']canonical["'][^>]*href=["'][^"']*/members/([^/"'?#]+)"#,
        page,
        1,
    )
    .or_else(|| re_group(r#"property=["']og:url["'][^>]*content=["'][^"']*/members/([^/"'?#]+)"#, page, 1))
    .or_else(|| {
        re_group(
            r#"id=["']item-header-avatar["'][\s\S]{0,400}?href=["'][^"']*/members/([^/"'?#]+)"#,
            page,
            1,
        )
    });
    let Some(username) = username else {
        return "{}".into();
    };
    let mut ids = Vec::new();
    for id in schemes_rex::findall_group1(r#"class=["'][^"']*\buser-(\d+)-avatar"#, page) {
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    let uid = if ids.len() == 1 {
        ids.pop()
    } else {
        re_group(r#"data-bp-item-id=["'](\d+)"#, &header, 1)
            .or_else(|| re_group(r#"data-bb-user-id=["'](\d+)"#, &header, 1))
    };
    let title = re_group(r"<title[^>]*>([\s\S]{0,200}?)</title>", page, 1)
        .map(|s| html_unescape(&s).trim().to_string())
        .unwrap_or_default();
    let fullname = re_group(r#"property=["']og:title["'][^>]*content=["']([^"']+)"#, page, 1).or_else(|| {
        let parts: Vec<&str> = title.split(|c: char| "–—·•|-".contains(c)).collect();
        // split on the separators with surrounding space is closer; fall back to the title head
        let head = schemes_rex::search(&title, r"^(.*?)(?:\s+[\u{2013}\u{2014}\u{00b7}\u{2022}|-]\s+)")
            .and_then(|c| c.get(1).map(|s| s.to_string()))
            .unwrap_or_else(|| parts.first().copied().unwrap_or("").trim().to_string());
        if head.is_empty() {
            None
        } else {
            Some(head)
        }
    });
    let mut image = re_group(
        r#"id=["']item-header-avatar["'][\s\S]{0,500}?<img[^>]*\ssrc=["']([^"']+)"#,
        page,
        1,
    )
    .map(|s| html_unescape(&s))
    .unwrap_or_default();
    if image.starts_with("//") {
        image = format!("https:{image}");
    }
    dumps_truthy_v(vec![
        ("uid", opt_str(uid)),
        ("username", V::Str(username)),
        ("fullname", opt_str(fullname.map(|s| html_unescape(&s).trim().to_string()).filter(|s| !s.is_empty()))),
        ("image", opt_str((!image.is_empty()).then_some(image))),
        ("latest_activity_at", opt_str(re_group(r#"data-livestamp=["']([^"']+)"#, page, 1))),
    ])
}

fn vanilla_profile(page: &str) -> String {
    if !page.contains("Section-Profile") {
        return "{}".into();
    }
    let text = |fragment: &str| -> Option<String> {
        let t = collapse_ws(&strip_tags(fragment));
        if t.is_empty() {
            None
        } else {
            Some(t)
        }
    };
    let field = |cls: &str| -> Option<String> {
        re_group(
            &format!(r#"<dd[^>]*class=["'][^"']*\b{cls}\b[^"']*["'][^>]*>([\s\S]{{0,300}}?)</dd>"#),
            page,
            1,
        )
    };
    let stamp = |cls: &str| -> Option<String> {
        re_group(
            &format!(
                r#"<dd[^>]*class=["'][^"']*\b{cls}\b[^"']*["'][^>]*>[\s\S]{{0,200}}?<time[^>]*datetime=["']([^"']+)"#
            ),
            page,
            1,
        )
    };
    let digits = |cls: &str| -> Option<String> { field(cls).as_deref().and_then(|f| text(f)).as_deref().and_then(digits_only) };
    let username = re_group(r#"itemprop=["']name["'][^>]*>([^<]{1,60})"#, page, 1)
        .and_then(|s| text(&s))
        .or_else(|| re_group(r"<h1[^>]*>([\s\S]{0,60}?)(?:<span|</h1>)", page, 1).and_then(|s| text(&s)));
    let Some(username) = username else {
        return "{}".into();
    };
    dumps_truthy_v(vec![
        ("username", V::Str(username)),
        (
            "image",
            opt_str(
                re_group(
                    r#"class=["'][^"']*(?:ProfilePhotoLarge|ProfilePhoto|PhotoWrap)[^"']*["'][\s\S]{0,300}?<img[^>]*\ssrc=["']([^"']+)"#,
                    page,
                    1,
                )
                .map(|s| html_unescape(&s)),
            ),
        ),
        ("created_at", opt_str(stamp("Joined"))),
        ("latest_activity_at", opt_str(stamp("LastActive"))),
        ("visits_count", opt_str(digits("Visits"))),
        ("points", opt_str(digits("Points"))),
        ("role", opt_str(field("Roles").as_deref().and_then(text))),
    ])
}

fn snapchat_profile(page: &str) -> String {
    let meta = |pat: &str| -> Option<String> { re_group(pat, page, 1).map(|s| html_unescape(&s)) };
    for raw in schemes_rex::findall_group1(
        r#"<script[^>]+type="application/ld\+json"[^>]*>([\s\S]*?)</script>"#,
        page,
    ) {
        let Ok(parsed) = crate::json::parse(raw.trim()) else {
            continue;
        };
        let data = from_json(&parsed);
        if get_key(&data, "@type").and_then(|v| match v {
            V::Str(s) => Some(s),
            _ => None,
        }) != Some("ProfilePage".into())
        {
            continue;
        }
        let person = get_key(&data, "mainEntity").unwrap_or(V::Obj(Vec::new()));
        let ident = get_key(&person, "identifier").unwrap_or(V::Obj(Vec::new()));
        let username = get_key(&person, "alternateName").or_else(|| get_key(&ident, "value"));
        return dumps_keep(vec![
            ("username", username.unwrap_or(V::Null)),
            ("fullname", get_key(&person, "name").unwrap_or(V::Null)),
            (
                "bio",
                opt_str(
                    meta(r#"<meta[^>]+name="description"[^>]+content="([^"]*)""#)
                        .or_else(|| meta(r#"<meta[^>]+property="og:description"[^>]+content="([^"]*)""#)),
                ),
            ),
            ("url", get_key(&person, "url").unwrap_or(V::Null)),
            ("image", opt_str(meta(r#"<meta[^>]+property="og:image"[^>]+content="([^"]+)""#))),
            ("snapcode_image", get_key(&person, "image").unwrap_or(V::Null)),
        ]);
    }
    "{}".into()
}

fn patreon_bootstrap(page: &str) -> String {
    let chunks = schemes_rex::findall_group1(
        r#"self\.__next_f\.push\(\[1,("(?:[^"\\]|\\.)*")\]\)"#,
        page,
    );
    let mut rsc = String::new();
    for c in chunks {
        if let Ok(v) = crate::json::parse(&c) {
            if let crate::json::Value::String(s) = v {
                rsc.push_str(&s);
            }
        }
    }
    let marker = match rsc.find("\"pageBootstrap\":") {
        Some(m) => m,
        None => return "{}".into(),
    };
    let Some(start) = rsc[marker + "\"pageBootstrap\":".len()..].find('{').map(|p| marker + "\"pageBootstrap\":".len() + p)
    else {
        return "{}".into();
    };
    let bytes = rsc.as_bytes();
    let mut depth = 0i32;
    let mut in_string = false;
    let mut escaped = false;
    for i in start..bytes.len() {
        let char = bytes[i] as char;
        if in_string {
            if escaped {
                escaped = false;
            } else if char == '\\' {
                escaped = true;
            } else if char == '"' {
                in_string = false;
            }
        } else if char == '"' {
            in_string = true;
        } else if char == '{' {
            depth += 1;
        } else if char == '}' {
            depth -= 1;
            if depth == 0 {
                return patreon_deref(&rsc, &rsc[start..i + 1]);
            }
        }
    }
    "{}".into()
}

fn patreon_deref(rsc: &str, obj: &str) -> String {
    let raw = rsc.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    let b = obj.as_bytes();
    while i < b.len() {
        if b[i] == b'"' && i + 1 < b.len() && b[i + 1] == b'$' {
            let start = i + 2;
            let mut j = start;
            while j < b.len() && b[j].is_ascii_hexdigit() {
                j += 1;
            }
            if j < b.len() && b[j] == b'"' && j > start {
                let id = &obj[start..j];
                if let Some(text) = patreon_row(raw, id) {
                    out.push_str(&dumps(&V::Str(text)));
                    i = j + 1;
                    continue;
                }
            }
        }
        out.push(b[i] as char);
        i += 1;
    }
    out
}

fn patreon_row(raw: &[u8], id: &str) -> Option<String> {
    let needle = format!("\n{id}:T");
    let from = 0;
    let pos = loop {
        if from >= raw.len() {
            return None;
        }
        let window = &raw[from..];
        if window.starts_with(format!("{id}:T").as_bytes()) && (from == 0 || raw[from - 1] == b'\n') {
            break from + id.len() + 2;
        }
        if let Some(p) = window.windows(needle.len()).position(|w| w == needle.as_bytes()) {
            break from + p + needle.len();
        }
        return None;
    };
    let mut k = pos;
    while k < raw.len() && raw[k].is_ascii_hexdigit() {
        k += 1;
    }
    if k >= raw.len() || raw[k] != b',' {
        return None;
    }
    let length = usize::from_str_radix(std::str::from_utf8(&raw[pos..k]).ok()?, 16).ok()?;
    let start = k + 1;
    let end = start.saturating_add(length).min(raw.len());
    Some(String::from_utf8_lossy(&raw[start..end]).into_owned())
}

fn patreon_user(bootstrap: &V) -> V {
    let Some(V::Arr(included)) = get_key(bootstrap, "campaign").and_then(|c| get_key(&c, "included")) else {
        return V::Obj(Vec::new());
    };
    for item in included {
        if get_key(&item, "type").and_then(|v| match v {
            V::Str(s) => Some(s),
            _ => None,
        }) == Some("user".into())
        {
            return item;
        }
    }
    V::Obj(Vec::new())
}

fn virgool_rows(chunk: &str) -> Vec<(String, V)> {
    let mut rows = Vec::new();
    for line in chunk.split('\n') {
        let Some((rid, body)) = line.split_once(':') else {
            continue;
        };
        let body = body.trim();
        if body.is_empty() {
            continue;
        }
        if let Ok(v) = crate::json::parse(body) {
            rows.push((rid.trim().to_string(), from_json(&v)));
        }
    }
    rows
}

fn virgool_user_row(chunk: &str) -> Result<V, ()> {
    let rows = virgool_rows(chunk);
    let mut user_row = None;
    for (_, value) in &rows {
        if matches!(value, V::Obj(_)) && get_key(value, "followersCount").is_some() && get_key(value, "username").is_some()
        {
            user_row = Some(value.clone());
            break;
        }
    }
    let Some(V::Obj(obj)) = user_row else {
        return Err(());
    };
    let mut resolved = obj.clone();
    for (key, value) in &obj {
        if let V::Str(s) = value {
            if s.len() > 1 && s.starts_with('$') {
                let r = &s[1..];
                if let Some((_, v)) = rows.iter().find(|(id, _)| id == r) {
                    if let Some(slot) = resolved.iter_mut().find(|(k, _)| k == key) {
                        slot.1 = v.clone();
                    }
                }
            }
        }
    }
    Ok(V::Obj(resolved))
}

fn virgool_socials(user_row: &V) -> Vec<(String, String)> {
    let Some(socials) = get_key(user_row, "socials") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    match socials {
        V::Obj(o) => {
            for (platform, handle) in o {
                if truthy(&handle) {
                    out.push((platform.to_lowercase(), arg_text_simple(&handle)));
                }
            }
        }
        V::Arr(a) => {
            for item in a {
                let platform = get_key(&item, "type").or_else(|| get_key(&item, "platform"));
                let url = get_key(&item, "url").or_else(|| get_key(&item, "handle"));
                if let (Some(p), Some(u)) = (platform, url) {
                    if truthy(&p) && truthy(&u) {
                        out.push((arg_text_simple(&p).to_lowercase(), arg_text_simple(&u)));
                    }
                }
            }
        }
        _ => {}
    }
    out
}

fn virgool_social(user_row: &V, platform: &str) -> V {
    virgool_socials(user_row)
        .into_iter()
        .find(|(p, _)| p == &platform.to_lowercase())
        .map(|(_, h)| V::Str(h))
        .unwrap_or(V::Null)
}

fn virgool_links(user_row: &V) -> Vec<V> {
    let canonical = [
        ("twitter", "https://twitter.com/{}"),
        ("linkedin", "https://www.linkedin.com/in/{}"),
        ("instagram", "https://www.instagram.com/{}"),
        ("github", "https://github.com/{}"),
        ("telegram", "https://t.me/{}"),
    ];
    let mut links = Vec::new();
    for (platform, handle) in virgool_socials(user_row) {
        if handle.starts_with("http://") || handle.starts_with("https://") {
            links.push(V::Str(handle));
        } else if let Some((_, fmt)) = canonical.iter().find(|(p, _)| *p == platform) {
            links.push(V::Str(fmt.replace("{}", &handle)));
        } else {
            links.push(V::Str(handle));
        }
    }
    links
}

fn sc_value(args: &[V], env: &Env<'_>) -> V {
    let Some(doc) = doc_of(env) else {
        return V::Null;
    };
    let start = node_arg(args.first().unwrap_or(&V::Null)).unwrap_or(0);
    let label = arg_text(args.get(1).unwrap_or(&V::Null), env);
    let strip = if args.len() >= 3 { arg_text(&args[2], env) } else { String::new() };
    for entry in find_all(doc, start, |d, id| d.nodes[id].tag == "p" && attr_match(&d.nodes[id], "class", "entry")) {
        let Some(label_tag) = find_first(doc, entry, |d, id| d.nodes[id].tag == "span" && attr_match(&d.nodes[id], "class", "label"))
        else {
            continue;
        };
        if collapse_ws(&node_all_text(doc, label_tag)) != label {
            continue;
        }
        let Some(value_tag) = find_first(doc, entry, |d, id| {
            d.nodes[id].tag == "strong" && attr_match(&d.nodes[id], "class", "value")
        }) else {
            continue;
        };
        let mut text = collapse_ws(&text_strip_join(doc, value_tag, " "));
        if !strip.is_empty() {
            text = text.trim_start_matches(strip.as_str()).to_string();
        }
        return if text.is_empty() { V::Null } else { V::Str(text) };
    }
    V::Null
}

fn parse_datetime_v(v: &V) -> Result<V, ()> {
    if !truthy(v) {
        return Ok(V::Str(String::new()));
    }
    let s = match v {
        V::Str(s) => s.clone(),
        V::Num(n) => n.clone(),
        V::Bool(true) => "True".into(),
        _ => return Err(()),
    };
    if s.len() < 10 {
        let n: i64 = s.parse().map_err(|_| ())?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
        return Ok(V::Str(fmt_unix(now - n)));
    }
    if s.len() == 10 && !s.contains('-') {
        let t: i64 = s.parse().map_err(|_| ())?;
        return Ok(V::Str(fmt_unix(t)));
    }
    if s.len() == 10 && s.as_bytes().get(4) == Some(&b'-') {
        return Ok(V::Str(format!("{s} 00:00:00 UTC")));
    }
    if s.len() == 13 && s.chars().all(|c| c.is_ascii_digit()) {
        let t: i64 = s.parse().map_err(|_| ())?;
        let ms = &s[s.len() - 3..];
        let base = fmt_unix(t / 1000);
        let base = base.trim_end_matches(" UTC");
        return Ok(V::Str(format!("{base}.{ms} UTC")));
    }
    Ok(V::Str(s))
}

fn parse_datetime_str_v(v: &V) -> Result<V, ()> {
    let s = match v {
        V::Str(s) if !s.is_empty() => s.as_str(),
        _ => return Err(()),
    };
    parse_dt_text(s).map(V::Str).ok_or(())
}

fn parse_dt_text(s: &str) -> Option<String> {
    if let Some(caps) = schemes_rex::search(
        s,
        r"^[A-Za-z]{3} ([A-Za-z]{3}) (\d{1,2}) (\d{2}):(\d{2}):(\d{2}) ([+-]\d{4}) (\d{4})$",
    ) {
        let mon = month_index(caps.get(1)?)?;
        let day: u32 = caps.get(2)?.parse().ok()?;
        let hh: u32 = caps.get(3)?.parse().ok()?;
        let mm: u32 = caps.get(4)?.parse().ok()?;
        let ss: u32 = caps.get(5)?.parse().ok()?;
        let year: i32 = caps.get(7)?.parse().ok()?;
        let off = caps.get(6)?;
        let sign = if off.starts_with('-') { -1i32 } else { 1 };
        let oh: i32 = off[1..3].parse().ok()?;
        let om: i32 = off[3..5].parse().ok()?;
        let mut mins = (hh as i32) * 60 + mm as i32 - sign * (oh * 60 + om);
        let mut day = day as i32;
        let mut mon = mon as i32;
        let mut year = year;
        if mins < 0 {
            mins += 24 * 60;
            day -= 1;
        } else if mins >= 24 * 60 {
            mins -= 24 * 60;
            day += 1;
        }
        if day < 1 {
            mon -= 1;
            if mon < 1 {
                mon = 12;
                year -= 1;
            }
            day = days_in_month(year, mon as u32) as i32;
        } else if day > days_in_month(year, mon as u32) as i32 {
            day = 1;
            mon += 1;
            if mon > 12 {
                mon = 1;
                year += 1;
            }
        }
        let hh = mins / 60;
        let mm = mins % 60;
        return Some(format!("{year:04}-{mon:02}-{day:02} {hh:02}:{mm:02}:{ss:02}+00:00"));
    }
    if let Some(caps) = schemes_rex::search(
        s,
        r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(Z|[+-]\d{2}:?\d{2})?$",
    ) {
        let year: i32 = caps.get(1)?.parse().ok()?;
        let mon: u32 = caps.get(2)?.parse().ok()?;
        let day: u32 = caps.get(3)?.parse().ok()?;
        let hh: u32 = caps.get(4)?.parse().ok()?;
        let mm: u32 = caps.get(5)?.parse().ok()?;
        let ss: u32 = caps.get(6)?.parse().ok()?;
        if caps.get(7).is_some() {
            return Some(format!("{year:04}-{mon:02}-{day:02} {hh:02}:{mm:02}:{ss:02}+00:00"));
        }
        return Some(format!("{year:04}-{mon:02}-{day:02} {hh:02}:{mm:02}:{ss:02}"));
    }
    None
}

fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if year % 400 == 0 || (year % 4 == 0 && year % 100 != 0) {
                29
            } else {
                28
            }
        }
        _ => 30,
    }
}

fn fmt_unix(secs: i64) -> String {
    let days = secs.div_euclid(86400);
    let tod = secs.rem_euclid(86400) as u32;
    let (y, m, d) = civil_from_days(days);
    let hh = tod / 3600;
    let mm = (tod % 3600) / 60;
    let ss = tod % 60;
    format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02} UTC")
}

fn civil_from_days(days_since_epoch: i64) -> (i32, u32, u32) {
    let z = days_since_epoch + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y as i32, m as u32, d as u32)
}
