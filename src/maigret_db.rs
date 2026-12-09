//! Maigret `data.json`: sites, engines, tags, rank.
//!
//! Public names in this file are the contract for the other modules.
//! Implementations replace the bodies. Do not rename these types or fields.

use crate::json::{self, Value};

/// Rank used when `alexaRank` is missing or zero. Those sites sort last.
pub const RANK_UNKNOWN: i64 = i64::MAX;

#[derive(Clone, Debug)]
pub struct Activation {
    pub method: String,
    pub url: String,
    pub marks: Vec<String>,
    /// The whole activation object, including method-specific keys.
    pub raw: Value,
}

#[derive(Clone, Debug)]
pub struct MaigretSite {
    pub name: String,
    pub url_main: String,
    pub url: String,
    pub url_probe: Option<String>,
    pub url_subpath: String,
    pub check_type: String,
    pub presence: Vec<String>,
    pub absence: Vec<String>,
    pub regex_check: Option<String>,
    pub headers: Vec<(String, String)>,
    pub errors: Vec<(String, String)>,
    pub tags: Vec<String>,
    pub rank: i64,
    pub disabled: bool,
    pub ignore403: bool,
    pub id_type: String,
    pub method: String,
    pub payload: Vec<(String, String)>,
    pub head_only: bool,
    pub get_params: Vec<(String, String)>,
    pub protection: Vec<String>,
    pub activation: Option<Activation>,
    pub similar: bool,
    pub protocol: String,
    pub engine: Option<String>,
    pub source: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Select {
    /// `None` means every site that passes the filters. `Some(500)` is Maigret's default.
    pub top: Option<usize>,
    pub tags: Vec<String>,
    pub excluded_tags: Vec<String>,
    pub names: Vec<String>,
    /// When false, disabled sites are left out unless the tag `disabled` was requested.
    pub include_disabled: bool,
    pub id_type: String,
}

impl Default for Select {
    fn default() -> Self {
        Self {
            top: Some(500),
            tags: Vec::new(),
            excluded_tags: Vec::new(),
            names: Vec::new(),
            include_disabled: false,
            id_type: "username".into(),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct MaigretDb {
    pub sites: Vec<MaigretSite>,
    pub warnings: Vec<String>,
}

impl MaigretDb {
    pub fn parse(text: &str) -> Result<Self, String> {
        let root = json::parse(text)?;
        if root.as_object().is_none() {
            return Err("expected a JSON object".into());
        }

        let mut db = Self::default();
        if let Some(tags) = root.get("tags") {
            if !matches!(tags, Value::Array(_) | Value::Null) {
                db.warnings
                    .push("tags is not a list; the tag vocabulary was ignored".into());
            }
        }

        let engines = index_engines(root.get("engines"), &mut db.warnings);
        let Some(sites) = root.get("sites") else {
            return Ok(db);
        };
        let Some(pairs) = sites.as_object() else {
            return Err("\"sites\" must be an object".into());
        };

        for (name, info) in pairs {
            match build_site(name, info, &engines) {
                Ok((site, mut warnings)) => {
                    db.warnings.append(&mut warnings);
                    db.sites.push(site);
                }
                Err(warning) => db.warnings.push(warning),
            }
        }
        Ok(db)
    }

    /// Ranked, filtered sites. Mirrors whose `source` is a top parent are appended.
    pub fn select(&self, query: &Select) -> Vec<MaigretSite> {
        let tags = lowered(&query.tags);
        let excluded = lowered(&query.excluded_tags);
        let names = lowered(&query.names);
        // `disabled` in the request keeps disabled sites even when include_disabled is false.
        let drop_disabled = !query.include_disabled && !tags.iter().any(|tag| tag == "disabled");

        let mut filtered: Vec<&MaigretSite> = self
            .sites
            .iter()
            .filter(|site| accept(site, query, &tags, &excluded, &names, drop_disabled))
            .collect();
        // Stable: equal ranks keep file order, matching Maigret's sort.
        filtered.sort_by_key(|site| site.rank);

        let take_n = query.top.unwrap_or(filtered.len());
        let mut out: Vec<MaigretSite> = filtered
            .iter()
            .take(take_n)
            .map(|site| (*site).clone())
            .collect();

        // Parents ignore the disabled filter, so a disabled platform can still
        // pull in mirrors of itself. Other filters stay in force.
        if let Some(top) = query.top {
            if top < filtered.len() && !out.is_empty() {
                let mut parents: Vec<&MaigretSite> = self
                    .sites
                    .iter()
                    .filter(|site| accept(site, query, &tags, &excluded, &names, false))
                    .collect();
                parents.sort_by_key(|site| site.rank);
                let parent_names: Vec<String> = parents
                    .iter()
                    .take(top)
                    .map(|site| site.name.to_lowercase())
                    .collect();
                let mut mirrors: Vec<MaigretSite> = Vec::new();
                for site in &filtered {
                    let Some(source) = site.source.as_deref() else {
                        continue;
                    };
                    if source.is_empty() || out.iter().any(|kept| kept.name == site.name) {
                        continue;
                    }
                    if parent_names
                        .iter()
                        .any(|parent| parent == &source.to_lowercase())
                    {
                        mirrors.push((*site).clone());
                    }
                }
                mirrors.sort_by(|a, b| a.rank.cmp(&b.rank).then_with(|| a.name.cmp(&b.name)));
                out.extend(mirrors);
            }
        }
        out
    }
}

fn lowered(items: &[String]) -> Vec<String> {
    items.iter().map(|item| item.to_lowercase()).collect()
}

fn matches_token(queries: &[String], value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    let folded = value.to_lowercase();
    queries.iter().any(|query| query == &folded)
}

/// Tag, engine name, or protocol. Query tokens are already lowercased.
fn matches_tag_like(site: &MaigretSite, queries: &[String]) -> bool {
    site.tags.iter().any(|tag| matches_token(queries, tag))
        || site
            .engine
            .as_deref()
            .is_some_and(|engine| matches_token(queries, engine))
        || matches_token(queries, &site.protocol)
}

fn accept(
    site: &MaigretSite,
    query: &Select,
    tags: &[String],
    excluded: &[String],
    names: &[String],
    drop_disabled: bool,
) -> bool {
    if site.id_type != query.id_type {
        return false;
    }
    if drop_disabled && site.disabled {
        return false;
    }
    if !tags.is_empty() && !matches_tag_like(site, tags) {
        return false;
    }
    if !excluded.is_empty() && matches_tag_like(site, excluded) {
        return false;
    }
    if !names.is_empty()
        && !matches_token(names, &site.name)
        && !site
            .source
            .as_deref()
            .is_some_and(|source| matches_token(names, source))
    {
        return false;
    }
    true
}

fn blank_site(name: &str) -> MaigretSite {
    MaigretSite {
        name: name.to_string(),
        url_main: String::new(),
        url: String::new(),
        url_probe: None,
        url_subpath: String::new(),
        check_type: String::new(),
        presence: Vec::new(),
        absence: Vec::new(),
        regex_check: None,
        headers: Vec::new(),
        errors: Vec::new(),
        tags: Vec::new(),
        rank: RANK_UNKNOWN,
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

/// Engine name → that engine's `site` object. Top-level engine keys are not copied.
fn index_engines(engines: Option<&Value>, warnings: &mut Vec<String>) -> Vec<(String, Value)> {
    let Some(engines) = engines else {
        return Vec::new();
    };
    let Some(pairs) = engines.as_object() else {
        warnings.push("engines is not an object; engine overlays were skipped".into());
        return Vec::new();
    };
    let mut indexed = Vec::new();
    for (name, engine) in pairs {
        if engine.as_object().is_none() {
            warnings.push(format!("engine \"{name}\" is not an object"));
            indexed.push((name.clone(), Value::Object(Vec::new())));
            continue;
        }
        match engine.get("site") {
            Some(site) if site.as_object().is_some() => indexed.push((name.clone(), site.clone())),
            Some(Value::Null) | None => indexed.push((name.clone(), Value::Object(Vec::new()))),
            Some(_) => {
                warnings.push(format!(
                    "engine \"{name}\" has a site value that is not an object"
                ));
                indexed.push((name.clone(), Value::Object(Vec::new())));
            }
        }
    }
    indexed
}

fn build_site(
    name: &str,
    info: &Value,
    engines: &[(String, Value)],
) -> Result<(MaigretSite, Vec<String>), String> {
    if info.as_object().is_none() {
        return Err(format!("site {name}: entry is not an object"));
    }
    let mut warnings = Vec::new();
    let mut site = blank_site(name);
    apply_fields(&mut site, info, false, &mut warnings);
    if let Some(engine_name) = site.engine.clone() {
        match engines
            .iter()
            .find(|(candidate, _)| candidate == &engine_name)
        {
            Some((_, overlay)) => apply_fields(&mut site, overlay, true, &mut warnings),
            None => warnings.push(format!(
                "site {name}: engine \"{engine_name}\" was not found"
            )),
        }
    }
    Ok((site, warnings))
}

fn apply_fields(site: &mut MaigretSite, obj: &Value, merge: bool, warnings: &mut Vec<String>) {
    let Some(pairs) = obj.as_object() else {
        return;
    };
    let site_name = site.name.clone();
    for (key, value) in pairs {
        apply_key(site, &site_name, key, value, merge, warnings);
    }
}

fn apply_key(
    site: &mut MaigretSite,
    site_name: &str,
    key: &str,
    value: &Value,
    merge: bool,
    warnings: &mut Vec<String>,
) {
    match key {
        "regexCheck" => {
            if let Some(text) = expect_str(value, site_name, key, warnings) {
                site.regex_check = Some(text);
            }
        }
        "checkType" => write_string(&mut site.check_type, value, site_name, key, warnings),
        "absenceStrs" => {
            if let Some(items) = read_string_list(value, site_name, key, warnings) {
                write_list(&mut site.absence, items, merge);
            }
        }
        // `presenseStrs` is Maigret's spelling. `presenceStrs` is the same field.
        "presenseStrs" | "presenceStrs" => {
            if let Some(items) = read_string_list(value, site_name, key, warnings) {
                let extend = merge || !site.presence.is_empty();
                write_list(&mut site.presence, items, extend);
            }
        }
        "headers" => {
            if let Some(items) = read_string_map(value, site_name, key, warnings) {
                write_map(&mut site.headers, items, merge);
            }
        }
        "alexaRank" => site.rank = read_rank(value, site_name, warnings),
        "urlMain" => write_string(&mut site.url_main, value, site_name, key, warnings),
        "url" => write_string(&mut site.url, value, site_name, key, warnings),
        "tags" => {
            if let Some(items) = read_string_list(value, site_name, key, warnings) {
                write_list(&mut site.tags, items, merge);
            }
        }
        "disabled" => {
            if let Some(flag) = expect_bool(value, site_name, key, warnings) {
                site.disabled = flag;
            }
        }
        "ignore403" => {
            if let Some(flag) = expect_bool(value, site_name, key, warnings) {
                site.ignore403 = flag;
            }
        }
        "errors" => {
            if let Some(items) = read_string_map(value, site_name, key, warnings) {
                write_map(&mut site.errors, items, merge);
            }
        }
        "activation" => apply_activation(site, site_name, value, merge, warnings),
        "urlProbe" => {
            if let Some(text) = expect_str(value, site_name, key, warnings) {
                site.url_probe = Some(text);
            }
        }
        "urlSubpath" => write_string(&mut site.url_subpath, value, site_name, key, warnings),
        "requestMethod" => write_string(&mut site.method, value, site_name, key, warnings),
        "requestPayload" => {
            if let Some(items) = read_string_map(value, site_name, key, warnings) {
                write_map(&mut site.payload, items, merge);
            }
        }
        "requestHeadOnly" => {
            if let Some(flag) = expect_bool(value, site_name, key, warnings) {
                site.head_only = flag;
            }
        }
        "getParams" => {
            if let Some(items) = read_string_map(value, site_name, key, warnings) {
                write_map(&mut site.get_params, items, merge);
            }
        }
        "engine" => {
            if let Some(text) = expect_str(value, site_name, key, warnings) {
                site.engine = if text.is_empty() { None } else { Some(text) };
            }
        }
        "source" => {
            if let Some(text) = expect_str(value, site_name, key, warnings) {
                site.source = Some(text);
            }
        }
        "protocol" => write_string(&mut site.protocol, value, site_name, key, warnings),
        "protection" => {
            if let Some(items) = read_string_list(value, site_name, key, warnings) {
                write_list(&mut site.protection, items, merge);
            }
        }
        "type" => write_string(&mut site.id_type, value, site_name, key, warnings),
        "similarSearch" => {
            if let Some(flag) = expect_bool(value, site_name, key, warnings) {
                site.similar = flag;
            }
        }
        _ => {}
    }
}

fn apply_activation(
    site: &mut MaigretSite,
    site_name: &str,
    value: &Value,
    merge: bool,
    warnings: &mut Vec<String>,
) {
    match value {
        Value::Null => {}
        Value::Object(_) => {
            let merged = if merge {
                let base = site
                    .activation
                    .as_ref()
                    .map(|activation| activation.raw.clone())
                    .unwrap_or_else(|| Value::Object(Vec::new()));
                merge_objects(&base, value)
            } else {
                value.clone()
            };
            site.activation = Some(activation_from(&merged, site_name, warnings));
        }
        _ => warnings.push(format!("site {site_name}: activation is not an object")),
    }
}

fn activation_from(obj: &Value, site_name: &str, warnings: &mut Vec<String>) -> Activation {
    Activation {
        method: activation_string(obj, "method", site_name, warnings),
        url: activation_string(obj, "url", site_name, warnings),
        marks: activation_marks(obj, site_name, warnings),
        raw: obj.clone(),
    }
}

fn activation_string(
    obj: &Value,
    key: &str,
    site_name: &str,
    warnings: &mut Vec<String>,
) -> String {
    match obj.get(key) {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(text)) => text.clone(),
        Some(_) => {
            warnings.push(format!(
                "site {site_name}: activation {key} is not a string"
            ));
            String::new()
        }
    }
}

fn activation_marks(obj: &Value, site_name: &str, warnings: &mut Vec<String>) -> Vec<String> {
    match obj.get("marks") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => {
            let mut marks = Vec::new();
            for item in items {
                if let Some(text) = item.as_str() {
                    marks.push(text.to_string());
                } else {
                    warnings.push(format!(
                        "site {site_name}: skipped non-string activation mark"
                    ));
                }
            }
            marks
        }
        Some(_) => {
            warnings.push(format!("site {site_name}: activation marks is not a list"));
            Vec::new()
        }
    }
}

/// Shallow object merge. Keys already present keep their position; new keys append.
fn merge_objects(base: &Value, extra: &Value) -> Value {
    let mut pairs = match base {
        Value::Object(pairs) => pairs.clone(),
        _ => Vec::new(),
    };
    if let Some(extra_pairs) = extra.as_object() {
        for (key, value) in extra_pairs {
            if let Some(slot) = pairs.iter_mut().find(|(existing, _)| existing == key) {
                slot.1 = value.clone();
            } else {
                pairs.push((key.clone(), value.clone()));
            }
        }
    }
    Value::Object(pairs)
}

fn expect_str(
    value: &Value,
    site_name: &str,
    key: &str,
    warnings: &mut Vec<String>,
) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Null => None,
        _ => {
            warnings.push(format!("site {site_name}: {key} is not a string"));
            None
        }
    }
}

fn expect_bool(
    value: &Value,
    site_name: &str,
    key: &str,
    warnings: &mut Vec<String>,
) -> Option<bool> {
    match value {
        Value::Bool(flag) => Some(*flag),
        Value::Null => None,
        _ => {
            warnings.push(format!("site {site_name}: {key} is not a boolean"));
            None
        }
    }
}

fn write_string(
    dst: &mut String,
    value: &Value,
    site_name: &str,
    key: &str,
    warnings: &mut Vec<String>,
) {
    if let Some(text) = expect_str(value, site_name, key, warnings) {
        *dst = text;
    }
}

fn read_rank(value: &Value, site_name: &str, warnings: &mut Vec<String>) -> i64 {
    match value {
        Value::Null => RANK_UNKNOWN,
        other => match other.as_i64() {
            Some(0) => RANK_UNKNOWN,
            Some(rank) => rank,
            None => {
                warnings.push(format!("site {site_name}: alexaRank is not an integer"));
                RANK_UNKNOWN
            }
        },
    }
}

fn read_string_list(
    value: &Value,
    site_name: &str,
    key: &str,
    warnings: &mut Vec<String>,
) -> Option<Vec<String>> {
    match value {
        Value::Null => None,
        Value::Array(items) => {
            let mut out = Vec::new();
            for item in items {
                if let Some(text) = item.as_str() {
                    out.push(text.to_string());
                } else {
                    warnings.push(format!("site {site_name}: skipped non-string {key} entry"));
                }
            }
            Some(out)
        }
        _ => {
            warnings.push(format!("site {site_name}: {key} is not a list"));
            None
        }
    }
}

fn write_list(dst: &mut Vec<String>, items: Vec<String>, merge: bool) {
    if merge {
        dst.extend(items);
    } else {
        *dst = items;
    }
}

fn read_string_map(
    value: &Value,
    site_name: &str,
    key: &str,
    warnings: &mut Vec<String>,
) -> Option<Vec<(String, String)>> {
    match value {
        Value::Null => None,
        Value::Object(pairs) => {
            let mut out = Vec::new();
            for (name, item) in pairs {
                if let Some(text) = item.as_str() {
                    out.push((name.clone(), text.to_string()));
                } else {
                    warnings.push(format!(
                        "site {site_name}: skipped non-string {key} value for \"{name}\""
                    ));
                }
            }
            Some(out)
        }
        _ => {
            warnings.push(format!("site {site_name}: {key} is not an object"));
            None
        }
    }
}

fn write_map(dst: &mut Vec<(String, String)>, items: Vec<(String, String)>, merge: bool) {
    if !merge {
        *dst = items;
        return;
    }
    for (key, value) in items {
        if let Some(slot) = dst.iter_mut().find(|(existing, _)| existing == &key) {
            slot.1 = value;
        } else {
            dst.push((key, value));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(sites: &[MaigretSite]) -> Vec<&str> {
        sites.iter().map(|site| site.name.as_str()).collect()
    }

    #[test]
    fn parses_sites_engines_and_selects_mirrors() {
        let db = MaigretDb::parse(
            r#"{
                "sites": {
                    "Alpha": {
                        "regexCheck": "^[a-z]+$",
                        "checkType": "message",
                        "absenceStrs": ["missing"],
                        "presenseStrs": ["hello"],
                        "headers": {"User-Agent": "bird"},
                        "alexaRank": 1,
                        "urlMain": "https://alpha.example/",
                        "url": "https://alpha.example/{username}",
                        "urlProbe": "https://alpha.example/probe/{username}",
                        "urlSubpath": "/people",
                        "tags": ["social"],
                        "ignore403": true,
                        "errors": {"oops": "Soft error"},
                        "activation": {
                            "method": "plain",
                            "url": "https://alpha.example/activate",
                            "marks": ["mark"],
                            "extra": 1
                        },
                        "requestMethod": "POST",
                        "requestPayload": {"username": "{username}"},
                        "requestHeadOnly": true,
                        "getParams": {"mode": "full"},
                        "protection": ["tls_fingerprint"],
                        "similarSearch": true,
                        "protocol": "https",
                        "usernameClaimed": "ada",
                        "usernameUnclaimed": "nope"
                    },
                    "Beta": {
                        "engine": "Demo",
                        "checkType": "message",
                        "presenseStrs": ["site-hit"],
                        "absenceStrs": ["site-miss"],
                        "errors": {"site-err": "from site"},
                        "urlMain": "https://beta.example/",
                        "url": "https://beta.example/old/{username}",
                        "tags": ["forum"],
                        "alexaRank": 20
                    },
                    "Gamma": {
                        "disabled": true,
                        "checkType": "status_code",
                        "alexaRank": 3,
                        "urlMain": "https://gamma.example/",
                        "url": "https://gamma.example/{username}",
                        "tags": ["social"]
                    },
                    "Delta": {
                        "source": "Alpha",
                        "checkType": "status_code",
                        "alexaRank": 500,
                        "urlMain": "https://delta.example/",
                        "url": "https://delta.example/{username}",
                        "tags": ["social"]
                    },
                    "Broken": {
                        "engine": "nope",
                        "checkType": "message",
                        "url": "https://broken.example/{username}"
                    },
                    "Poster": {
                        "checkType": "message",
                        "url": "https://poster.example/",
                        "requestPayload": {"username": "{username}", "count": 1}
                    },
                    "Gaia": {
                        "type": "gaia_id",
                        "alexaRank": 4,
                        "url": "https://gaia.example/{username}",
                        "checkType": "message"
                    }
                },
                "engines": {
                    "Demo": {
                        "name": "Demo",
                        "presenseStrs": ["SHOULD-NOT-APPLY"],
                        "site": {
                            "checkType": "status_code",
                            "presenseStrs": ["engine-hit"],
                            "absenceStrs": ["engine-miss"],
                            "errors": {"site-err": "overwritten", "engine-err": "from engine"},
                            "url": "https://beta.example/u/{username}"
                        }
                    }
                },
                "tags": ["social", "forum"]
            }"#,
        )
        .unwrap();

        let alpha = db.sites.iter().find(|site| site.name == "Alpha").unwrap();
        assert_eq!(alpha.check_type, "message");
        assert_eq!(alpha.presence, vec!["hello".to_string()]);
        assert_eq!(alpha.absence, vec!["missing".to_string()]);
        assert_eq!(alpha.rank, 1);
        assert_eq!(alpha.regex_check.as_deref(), Some("^[a-z]+$"));
        assert_eq!(alpha.headers, vec![("User-Agent".into(), "bird".into())]);
        assert_eq!(alpha.url_subpath, "/people");
        assert_eq!(
            alpha.url_probe.as_deref(),
            Some("https://alpha.example/probe/{username}")
        );
        assert!(alpha.ignore403);
        assert_eq!(alpha.errors, vec![("oops".into(), "Soft error".into())]);
        let activation = alpha.activation.as_ref().unwrap();
        assert_eq!(activation.method, "plain");
        assert_eq!(activation.url, "https://alpha.example/activate");
        assert_eq!(activation.marks, vec!["mark".to_string()]);
        assert_eq!(activation.raw.get("extra").and_then(Value::as_i64), Some(1));
        assert_eq!(alpha.method, "POST");
        assert!(alpha.head_only);
        assert_eq!(
            alpha.payload,
            vec![("username".into(), "{username}".into())]
        );
        assert_eq!(alpha.get_params, vec![("mode".into(), "full".into())]);
        assert_eq!(alpha.protection, vec!["tls_fingerprint".to_string()]);
        assert!(alpha.similar);
        assert_eq!(alpha.protocol, "https");
        assert_eq!(alpha.id_type, "username");
        assert!(!alpha.disabled);

        let beta = db.sites.iter().find(|site| site.name == "Beta").unwrap();
        assert_eq!(beta.check_type, "status_code");
        assert_eq!(
            beta.presence,
            vec!["site-hit".to_string(), "engine-hit".to_string()]
        );
        assert_eq!(
            beta.absence,
            vec!["site-miss".to_string(), "engine-miss".to_string()]
        );
        assert!(!beta.presence.iter().any(|item| item == "SHOULD-NOT-APPLY"));
        assert_eq!(beta.url, "https://beta.example/u/{username}");
        assert_eq!(
            beta.errors,
            vec![
                ("site-err".into(), "overwritten".into()),
                ("engine-err".into(), "from engine".into()),
            ]
        );
        assert_eq!(beta.engine.as_deref(), Some("Demo"));
        assert_eq!(beta.id_type, "username");
        assert!(beta.method.is_empty());
        assert!(!beta.head_only);

        let broken = db.sites.iter().find(|site| site.name == "Broken").unwrap();
        assert_eq!(broken.check_type, "message");
        assert_eq!(broken.engine.as_deref(), Some("nope"));
        assert!(db.warnings.iter().any(|warning| {
            warning.contains("Broken") && warning.contains("nope") && !warning.contains("panic")
        }));

        let poster = db.sites.iter().find(|site| site.name == "Poster").unwrap();
        assert_eq!(
            poster.payload,
            vec![("username".into(), "{username}".into())]
        );
        assert!(db.warnings.iter().any(|warning| {
            warning.contains("Poster") && warning.contains("count") && !warning.contains("panic")
        }));

        let picked = db.select(&Select {
            top: Some(1),
            ..Select::default()
        });
        assert_eq!(names(&picked), vec!["Alpha", "Delta"]);
        assert!(picked.iter().all(|site| site.name != "Gamma"));

        let visible = db.select(&Select {
            top: None,
            ..Select::default()
        });
        assert_eq!(
            names(&visible),
            vec!["Alpha", "Beta", "Delta", "Broken", "Poster"]
        );
        assert!(visible
            .iter()
            .all(|site| site.name != "Gamma" && site.name != "Gaia"));

        let with_disabled = db.select(&Select {
            top: None,
            include_disabled: true,
            ..Select::default()
        });
        assert_eq!(
            names(&with_disabled),
            vec!["Alpha", "Gamma", "Beta", "Delta", "Broken", "Poster"]
        );

        let by_name = db.select(&Select {
            top: None,
            names: vec!["ALPHA".into()],
            ..Select::default()
        });
        assert_eq!(names(&by_name), vec!["Alpha", "Delta"]);

        let gaia = db.select(&Select {
            top: None,
            id_type: "gaia_id".into(),
            ..Select::default()
        });
        assert_eq!(names(&gaia), vec!["Gaia"]);
    }

    #[test]
    fn missing_or_zero_rank_sorts_last() {
        let db = MaigretDb::parse(
            r#"{"sites":{"A":{"alexaRank":0,"url":"u"},"B":{"url":"u"},"C":{"alexaRank":5,"url":"u"}},"engines":{},"tags":[]}"#,
        )
        .unwrap();
        assert_eq!(db.sites[0].rank, RANK_UNKNOWN);
        assert_eq!(db.sites[1].rank, RANK_UNKNOWN);
        assert_eq!(db.sites[2].rank, 5);
        let ranked = db.select(&Select {
            top: None,
            ..Select::default()
        });
        assert_eq!(names(&ranked), vec!["C", "A", "B"]);
    }

    #[test]
    fn parses_real_maigret_database_when_present() {
        let mut path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        path.push("../maigret/maigret/resources/data.json");
        if !path.exists() {
            return;
        }
        let text = std::fs::read_to_string(path).unwrap();
        let db = MaigretDb::parse(&text).unwrap();
        assert!(db.sites.len() > 3000, "sites {}", db.sites.len());
        assert!(
            db.warnings.iter().all(|warning| !warning.contains("panic")),
            "{:?}",
            db.warnings
        );
        let github = db
            .sites
            .iter()
            .find(|site| site.name == "GitHub")
            .expect("GitHub");
        assert_eq!(github.check_type, "status_code");
    }
}
