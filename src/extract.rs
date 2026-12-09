//! Profile fields pulled out of a fetched page.
//!
//! `extract` returns `(field, value)` pairs. Empty values are omitted.
//! `recurse_targets` returns `(id_type, value)` pairs worth searching next.
//! Id types are: username, yandex_public_id, gaia_id, vk_id, ok_id,
//! wikimapia_uid, steam_id, uidme_uguid, yelp_userid.

#[path = "schemes_rex.rs"]
mod schemes_rex;
#[path = "schemes_ent.rs"]
mod schemes_ent;
#[path = "schemes_rt.rs"]
mod schemes_rt;
#[path = "schemes_gen.rs"]
mod schemes_gen;

const SUPPORTED_IDS: &[&str] = &[
    "username",
    "yandex_public_id",
    "gaia_id",
    "vk_id",
    "ok_id",
    "wikimapia_uid",
    "steam_id",
    "uidme_uguid",
    "yelp_userid",
];

pub fn extract(page: &str) -> Vec<(String, String)> {
    if let Some(found) = schemes_gen::run(page) {
        if !found.is_empty() {
            return found;
        }
    }
    schemes_rt::generic_fallback(page)
}

pub fn recurse_targets(fields: &[(String, String)]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (key, value) in fields {
        if value.is_empty() || key == "_extractor" {
            continue;
        }
        if key.contains("username") && !key.contains("usernames") {
            upsert_value(&mut out, value, "username");
        } else if key.contains("usernames") {
            if let Some(items) = parse_name_list(value) {
                for item in items {
                    if !item.is_empty() {
                        upsert_value(&mut out, &item, "username");
                    }
                }
            }
        }
        if SUPPORTED_IDS.iter().any(|id| id == key) {
            upsert_value(&mut out, value, key);
        }
    }
    out
}

fn upsert_value(out: &mut Vec<(String, String)>, value: &str, kind: &str) {
    if let Some(slot) = out.iter_mut().find(|(_, existing)| existing == value) {
        slot.0 = kind.to_string();
    } else {
        out.push((kind.to_string(), value.to_string()));
    }
}

fn parse_name_list(value: &str) -> Option<Vec<String>> {
    let text = value.trim();
    if !text.starts_with('[') || !text.ends_with(']') {
        return None;
    }
    if let Ok(crate::json::Value::Array(items)) = crate::json::parse(text) {
        let mut out = Vec::new();
        for item in items {
            match item {
                crate::json::Value::String(s) => out.push(s),
                crate::json::Value::Number(n) => out.push(n),
                crate::json::Value::Bool(true) => out.push("True".into()),
                crate::json::Value::Bool(false) => out.push("False".into()),
                crate::json::Value::Null => {}
                _ => return None,
            }
        }
        return Some(out);
    }
    parse_py_list(text)
}

fn parse_py_list(text: &str) -> Option<Vec<String>> {
    let bytes = text.as_bytes();
    let mut i = 1;
    let mut out = Vec::new();
    loop {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b']' {
            return Some(out);
        }
        if i >= bytes.len() || (bytes[i] != b'\'' && bytes[i] != b'"') {
            return None;
        }
        let quote = bytes[i];
        i += 1;
        let mut item = String::new();
        while i < bytes.len() && bytes[i] != quote {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                i += 1;
                item.push(bytes[i] as char);
                i += 1;
                continue;
            }
            let ch = text[i..].chars().next()?;
            item.push(ch);
            i += ch.len_utf8();
        }
        if i >= bytes.len() || bytes[i] != quote {
            return None;
        }
        i += 1;
        out.push(item);
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b',' {
            i += 1;
            continue;
        }
        if i < bytes.len() && bytes[i] == b']' {
            return Some(out);
        }
        return None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn val<'a>(fields: &'a [(String, String)], key: &str) -> Option<&'a str> {
        fields.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }

    #[test]
    fn recurse_targets_usernames_and_ids() {
        let fields = vec![
            ("username".into(), "ada".into()),
            ("twitter_username".into(), "linus".into()),
            ("usernames".into(), "['bob', 'cara']".into()),
            ("other_usernames".into(), "[\"dee\",\"eve\"]".into()),
            ("steam_id".into(), "76561198000000000".into()),
            ("_extractor".into(), "GitHub API".into()),
            ("bio".into(), String::new()),
        ];
        assert_eq!(
            recurse_targets(&fields),
            vec![
                ("username".into(), "ada".into()),
                ("username".into(), "linus".into()),
                ("username".into(), "bob".into()),
                ("username".into(), "cara".into()),
                ("username".into(), "dee".into()),
                ("username".into(), "eve".into()),
                ("steam_id".into(), "76561198000000000".into()),
            ]
        );
        let collapsed = vec![
            ("username".into(), "ada".into()),
            ("steam_id".into(), "ada".into()),
        ];
        assert_eq!(
            recurse_targets(&collapsed),
            vec![("steam_id".into(), "ada".into())]
        );
    }

    #[test]
    fn github_api_name() {
        let page = r#"{"gists_url":"https://api.github.com/users/x/gists","received_events_url":"https://api.github.com/users/x/received_events","id":42,"name":"Linus","avatar_url":"https://avatars.example/l"}"#;
        let got = extract(page);
        assert_eq!(val(&got, "fullname"), Some("Linus"));
        assert_eq!(val(&got, "uid"), Some("42"));
        assert_eq!(val(&got, "image"), Some("https://avatars.example/l"));
        assert_eq!(val(&got, "_extractor"), Some("GitHub API"));
    }

    #[test]
    fn open_graph_fallback() {
        let page = r#"<html><head>
            <meta property="og:title" content="Ada Lovelace">
            <meta property="og:image" content="https://img.example/a.png">
            <meta name="description" content="mathematician">
        </head></html>"#;
        let got = extract(page);
        assert_eq!(val(&got, "title"), Some("Ada Lovelace"));
        assert_eq!(val(&got, "image"), Some("https://img.example/a.png"));
        assert_eq!(val(&got, "description"), Some("mathematician"));
    }

    #[test]
    fn jsonld_profile_page() {
        let page = r#"<script type="application/ld+json">{"@type":"ProfilePage","name":"Grace Hopper","description":"compiler","image":"https://img.example/g.png"}</script>"#;
        let got = extract(page);
        assert_eq!(val(&got, "title"), Some("Grace Hopper"));
        assert_eq!(val(&got, "description"), Some("compiler"));
        assert_eq!(val(&got, "image"), Some("https://img.example/g.png"));
    }

    #[test]
    fn keybase_username() {
        let page = r#"{"status":{"code":0,"name":"OK"},"them":[{"id":"9","basics":{"username":"alice"},"profile":{"full_name":"Ada"}}]}"#;
        let got = extract(page);
        assert_eq!(val(&got, "username"), Some("alice"));
        assert_eq!(val(&got, "name"), Some("Ada"));
        assert_eq!(val(&got, "_extractor"), Some("Keybase API"));
    }

    #[test]
    fn telegram_page() {
        let page = r#"<div class="tgme_page_title"><span>Ada Lovelace</span></div><img class="tgme_page_photo_image" src="https://cdn.example/a.jpg"><div class="tgme_page_description">math &amp; music</div>"#;
        let got = extract(page);
        assert_eq!(val(&got, "fullname"), Some("Ada Lovelace"));
        assert_eq!(val(&got, "image"), Some("https://cdn.example/a.jpg"));
        assert_eq!(val(&got, "bio"), Some("math & music"));
        assert_eq!(val(&got, "_extractor"), Some("Telegram"));
    }

    #[test]
    fn steam_profile_json() {
        let page = r#"store.steampowered.com profile_header_bg_texture {"url":"https://steamcommunity.com/id/alice","steamid":"76561198000000000","personaname":"Ada"};"#;
        let got = extract(page);
        assert_eq!(val(&got, "username"), Some("alice"));
        assert_eq!(val(&got, "steam_id"), Some("76561198000000000"));
        assert_eq!(val(&got, "nickname"), Some("Ada"));
        assert_eq!(val(&got, "_extractor"), Some("Steam"));
    }

    #[test]
    fn phpbb_directory_rejects_bystanders() {
        let page = r#"<html id="phpbb"><table id="memberlist"><tr><td><a href="memberlist.php?mode=viewprofile&amp;u=1">alice</a></td></tr><tr><td><a href="memberlist.php?mode=viewprofile&amp;u=2">bob</a></td></tr></table></html>"#;
        let got = extract(page);
        assert!(got.iter().all(|(_, v)| v != "alice" && v != "bob" && v != "1" && v != "2"));
        assert!(val(&got, "uid").is_none());
        assert!(val(&got, "username").is_none());
    }

    #[test]
    fn xenforo_directory_rejects_bystanders() {
        let page = r#"<div data-user-id="5"></div><a href="/members/bob.9/">bob</a><span data-user-id="9">x</span>"#;
        let got = extract(page);
        assert!(got.iter().all(|(_, v)| v != "bob" && v != "5" && v != "9" && v != "alice"));
        assert!(val(&got, "uid").is_none());
        assert!(val(&got, "username").is_none());
    }
}

// Schemes whose field or transform expressions could not be lowered faithfully.
// UNPORTED: Yandex Music AJAX request — field links: multi-gen listcomp
// UNPORTED: Yandex Market user profile — field links: starred
// UNPORTED: Medium — transform: listcomp target
// UNPORTED: My Mail.ru — field mail_uid: network get_mymail_uid
// UNPORTED: 500px userByUsername API — field fullname: filter shape
// UNPORTED: Picsart API — field facebook_uid: node NamedExpr
// UNPORTED: Vimeo HTML — field links: genexp
// UNPORTED: Linktree — field social_links: node DictComp
// UNPORTED: Twitch — transform: listcomp target
// UNPORTED: vBulletinEngine — field uid: field not lambda
// UNPORTED: uCoz-like profile page — field link: attr .parent
// UNPORTED: Weibo — transform: node DictComp
// UNPORTED: MediaWiki API — field groups: genexp
// UNPORTED: Substack public profile API — field image_cdn: call __import__
// UNPORTED: Boosty API — field blog_description: genexp
// UNPORTED: ORCID API — field fullname: filter shape
// UNPORTED: OpenAlex Authors API — field interests: genexp
// UNPORTED: arXiv author page — field arxiv_ids: name dict
// UNPORTED: Minds API — field image: method .format
// UNPORTED: HackerNoon API — field social_accounts: listcomp target
// UNPORTED: Polar API — field github_uid: node NamedExpr
// UNPORTED: Matrix profile API — field image: method .format
// UNPORTED: HackerNews — field username: node NamedExpr
// UNPORTED: Teletype — field url: method .format
// UNPORTED: VisnessCard API — field fullname: filter shape
// UNPORTED: Codeforces API — field fullname: filter shape
// UNPORTED: Pronouny API — field pronouns: genexp
// UNPORTED: eToro API — field fullname: filter shape
// UNPORTED: Hackadvisor API — field fullname: filter shape
// UNPORTED: YesWeHack API — field fullname: filter shape
// UNPORTED: Tapitag API — field fullname: filter shape
// UNPORTED: Google Scholar — field interests: genexp
// UNPORTED: FL.ru — field uid: attr .title
// UNPORTED: coder.social — field username: attr .title
// UNPORTED: Geocaching — field username: mod re.compile
// UNPORTED: Rutracker — field username: attr .title
// UNPORTED: Replit — transform: next target
// UNPORTED: Star Citizen citizen — field uid: kw on _sc_value
// UNPORTED: Dribbble profile — field bio: kw on _meta
// UNPORTED: Xbox Gamertag — field username: kw on _meta_re
