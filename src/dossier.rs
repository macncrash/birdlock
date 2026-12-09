//! Reports for one username dossier. No crate dependencies.
//! HTML, text, CSV, JSON, and the graph are UTF-8. PDF and XMind are bytes.

#[derive(Clone, Debug)]
pub struct Hit {
    pub username: String,
    pub id_type: String,
    pub site: String,
    pub url: String,
    pub status: String,
    pub error: Option<String>,
    pub tags: Vec<String>,
    pub rank: i64,
    pub ids: Vec<(String, String)>,
}

struct Mode {
    field: &'static str,
    value: String,
    count: usize,
}

pub fn html(username: &str, hits: &[Hit]) -> String {
    let mut out = String::new();
    out.push_str("<!DOCTYPE html>\n<html>\n<head>\n<meta charset=\"utf-8\">\n<title>");
    out.push_str(&xml_escape(username));
    out.push_str("</title>\n<style>\n");
    out.push_str("body{font-family:sans-serif;margin:2rem;color:#222;background:#fff}\n");
    out.push_str("table{border-collapse:collapse;width:100%}\n");
    out.push_str(
        "th,td{border:1px solid #ccc;padding:0.4rem 0.6rem;vertical-align:top;text-align:left}\n",
    );
    out.push_str("th{background:#f4f1ea}\n");
    out.push_str("</style>\n</head>\n<body>\n<h1>");
    out.push_str(&xml_escape(username));
    out.push_str("</h1>\n<h2>Supposed summary</h2>\n");
    push_summary_html(&mut out, hits);
    out.push_str("<h2>Claimed accounts</h2>\n<table>\n<thead><tr>");
    out.push_str("<th>Site</th><th>URL</th><th>Tags</th><th>Ids</th>");
    out.push_str("</tr></thead>\n<tbody>\n");
    for hit in claimed(hits) {
        out.push_str("<tr><td>");
        out.push_str(&xml_escape(&flat(&hit.site)));
        out.push_str("</td><td>");
        out.push_str(&xml_escape(&flat(&hit.url)));
        out.push_str("</td><td>");
        out.push_str(&xml_escape(&join_tags(&hit.tags)));
        out.push_str("</td><td>");
        for (i, (key, value)) in hit.ids.iter().enumerate() {
            if i > 0 {
                out.push_str("<br>");
            }
            out.push_str(&xml_escape(&flat(key)));
            out.push_str(": ");
            out.push_str(&xml_escape(&flat(value)));
        }
        out.push_str("</td></tr>\n");
    }
    out.push_str("</tbody>\n</table>\n</body>\n</html>\n");
    out
}

pub fn pdf(username: &str, hits: &[Hit]) -> Vec<u8> {
    let lines = pdf_lines(username, hits);
    let page_lines: Vec<&[String]> = lines.chunks(48).collect();
    let page_count = page_lines.len();

    let mut buf = Vec::new();
    buf.extend_from_slice(b"%PDF-1.4\n");
    // Mark the file as binary so readers do not treat it as text.
    buf.extend_from_slice(b"%\xE2\xE3\xCF\xD3\n");

    let mut offsets = Vec::new();
    push_obj(
        &mut buf,
        &mut offsets,
        &format!("1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"),
    );

    let kids = (0..page_count)
        .map(|i| format!("{} 0 R", 4 + i * 2))
        .collect::<Vec<_>>()
        .join(" ");
    push_obj(
        &mut buf,
        &mut offsets,
        &format!(
            "2 0 obj\n<< /Type /Pages /Count {page_count} /Kids [{kids}] >>\nendobj\n"
        ),
    );
    push_obj(
        &mut buf,
        &mut offsets,
        "3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
    );

    for (index, lines) in page_lines.iter().enumerate() {
        let page_id = 4 + index * 2;
        let content_id = page_id + 1;
        push_obj(
            &mut buf,
            &mut offsets,
            &format!(
                "{page_id} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents {content_id} 0 R /Resources << /Font << /F1 3 0 R >> >> >>\nendobj\n"
            ),
        );
        let stream = paint(lines);
        let start = buf.len() as u32;
        offsets.push(start);
        push_ascii(
            &mut buf,
            &format!("{content_id} 0 obj\n<< /Length {} >>\nstream\n", stream.len()),
        );
        buf.extend_from_slice(stream.as_bytes());
        buf.extend_from_slice(b"\nendstream\nendobj\n");
    }

    let xref_at = buf.len();
    let size = offsets.len() + 1;
    push_ascii(&mut buf, &format!("xref\n0 {size}\n"));
    push_ascii(&mut buf, "0000000000 65535 f \n");
    for offset in &offsets {
        push_ascii(&mut buf, &format!("{offset:010} 00000 n \n"));
    }
    push_ascii(
        &mut buf,
        &format!(
            "trailer\n<< /Size {size} /Root 1 0 R >>\nstartxref\n{xref_at}\n%%EOF"
        ),
    );
    buf
}

pub fn txt(username: &str, hits: &[Hit]) -> String {
    let _ = username;
    let mut out = String::new();
    for hit in claimed(hits) {
        out.push_str(&flat(&hit.site));
        out.push('\n');
        out.push_str(&flat(&hit.url));
        out.push('\n');
        if !hit.tags.is_empty() {
            out.push_str("  tags: ");
            out.push_str(&join_tags(&hit.tags));
            out.push('\n');
        }
        for (key, value) in &hit.ids {
            out.push_str("  ");
            out.push_str(&flat(key));
            out.push_str(": ");
            out.push_str(&flat(value));
            out.push('\n');
        }
        out.push('\n');
    }
    out.push_str("Supposed summary\n");
    out.push_str(&summary_text(hits));
    out.push('\n');
    out
}

pub fn csv(username: &str, hits: &[Hit]) -> String {
    let mut out = String::from("username,site,url,status,tags,ids\n");
    for hit in hits {
        let ids = hit
            .ids
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect::<Vec<_>>()
            .join("; ");
        let tags = join_tags(&hit.tags);
        let fields = [
            username,
            hit.site.as_str(),
            hit.url.as_str(),
            hit.status.as_str(),
            tags.as_str(),
        ];
        for (i, field) in fields.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&csv_quote(field));
        }
        out.push(',');
        out.push_str(&csv_quote(&ids));
        out.push('\n');
    }
    out
}

/// `ndjson` writes one JSON object per line. Otherwise one JSON document.
pub fn json(username: &str, hits: &[Hit], ndjson: bool) -> String {
    if ndjson {
        let mut out = String::new();
        for hit in hits {
            out.push_str(&json_hit(hit));
            out.push('\n');
        }
        return out;
    }
    let mut out = String::from("{\"username\":");
    out.push_str(&json_string(username));
    out.push_str(",\"hits\":[");
    for (i, hit) in hits.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&json_hit(hit));
    }
    out.push_str("]}");
    out
}

/// One self-contained HTML file. Draw the graph in SVG. Do not load a script from the network.
pub fn graph(username: &str, hits: &[Hit]) -> String {
    let sites: Vec<&Hit> = claimed(hits).collect();
    let mut svg = String::new();
    svg.push_str("<svg viewBox=\"0 0 800 800\" width=\"800\" height=\"800\">\n");
    let n = sites.len();
    for i in 0..n {
        let (x, y) = node_xy(i, n);
        svg.push_str(&format!(
            "<line x1=\"400\" y1=\"400\" x2=\"{x:.1}\" y2=\"{y:.1}\" stroke=\"#6b6258\" stroke-width=\"1.5\"/>\n"
        ));
    }
    for (i, hit) in sites.iter().enumerate() {
        let (x, y) = node_xy(i, n);
        let label = flat(&hit.site);
        svg.push_str("<g>");
        svg.push_str("<title>");
        svg.push_str(&xml_escape(&label));
        if !hit.url.is_empty() {
            svg.push(' ');
            svg.push_str(&xml_escape(&flat(&hit.url)));
        }
        svg.push_str("</title>");
        svg.push_str(&format!(
            "<circle cx=\"{x:.1}\" cy=\"{y:.1}\" r=\"28\" fill=\"#f4f1ea\" stroke=\"#333\"/>"
        ));
        svg.push_str(&format!(
            "<text x=\"{x:.1}\" y=\"{y:.1}\" text-anchor=\"middle\" dominant-baseline=\"middle\" font-family=\"sans-serif\" font-size=\"11\" fill=\"#222\">"
        ));
        svg.push_str(&xml_escape(&label));
        svg.push_str("</text></g>\n");
    }
    svg.push_str("<circle cx=\"400\" cy=\"400\" r=\"46\" fill=\"#1f6b4a\"/>");
    svg.push_str(
        "<text x=\"400\" y=\"400\" text-anchor=\"middle\" dominant-baseline=\"middle\" font-family=\"sans-serif\" font-size=\"14\" fill=\"#fff\">",
    );
    svg.push_str(&xml_escape(&flat(username)));
    svg.push_str("</text>\n</svg>\n");

    let mut out = String::new();
    out.push_str("<!DOCTYPE html>\n<html>\n<head>\n<meta charset=\"utf-8\">\n<title>");
    out.push_str(&xml_escape(username));
    out.push_str("</title>\n</head>\n<body>\n<h1>");
    out.push_str(&xml_escape(&flat(username)));
    out.push_str("</h1>\n");
    out.push_str(&svg);
    out.push_str("</body>\n</html>\n");
    out
}

/// An XMind 8 workbook as an uncompressed zip.
pub fn xmind(username: &str, hits: &[Hit]) -> Vec<u8> {
    let content = content_xml(username, hits);
    let meta = meta_xml();
    let manifest = manifest_xml();
    zip_store(&[
        ("content.xml", content.as_bytes()),
        ("meta.xml", meta.as_bytes()),
        ("META-INF/manifest.xml", manifest.as_bytes()),
    ])
}

pub fn markdown(username: &str, hits: &[Hit]) -> String {
    let mut out = String::new();
    out.push_str("# ");
    out.push_str(&flat(username));
    out.push_str("\n\n## Supposed summary\n\n");
    let modes = modes(hits);
    if modes.is_empty() {
        out.push_str("No supposed fullname, location, or gender.\n");
    } else {
        for mode in &modes {
            out.push_str("- ");
            out.push_str(mode.field);
            out.push_str(": ");
            out.push_str(&flat(&mode.value));
            out.push_str(" (");
            out.push_str(&mode.count.to_string());
            out.push_str(")\n");
        }
    }
    out.push_str("\n## Claimed accounts\n\n");
    let mut any_claimed = false;
    for hit in claimed(hits) {
        any_claimed = true;
        out.push_str("### ");
        out.push_str(&flat(&hit.site));
        out.push_str("\n\n- URL: ");
        out.push_str(&flat(&hit.url));
        out.push('\n');
        if !hit.tags.is_empty() {
            out.push_str("- Tags: ");
            out.push_str(&join_tags(&hit.tags));
            out.push('\n');
        }
        for (key, value) in &hit.ids {
            out.push_str("- ");
            out.push_str(&flat(key));
            out.push_str(": ");
            out.push_str(&flat(value));
            out.push('\n');
        }
        out.push('\n');
    }
    if !any_claimed {
        out.push_str("No claimed accounts.\n\n");
    }
    out.push_str("## Needs another look\n\n");
    let mut any_look = false;
    for hit in hits.iter().filter(|hit| needs_look(hit)) {
        any_look = true;
        out.push_str("### ");
        out.push_str(&flat(&hit.site));
        out.push_str("\n\n- URL: ");
        out.push_str(&flat(&hit.url));
        out.push_str("\n- Status: ");
        out.push_str(&flat(&hit.status));
        out.push_str("\n- Error: ");
        out.push_str(&flat(hit.error.as_deref().unwrap_or("")));
        out.push_str("\n\n");
    }
    if !any_look {
        out.push_str("None.\n");
    }
    out
}

fn claimed(hits: &[Hit]) -> impl Iterator<Item = &Hit> {
    hits.iter().filter(|hit| hit.status == "claimed")
}

fn needs_look(hit: &Hit) -> bool {
    matches!(hit.status.as_str(), "unknown" | "illegal") && hit.error.is_some()
}

fn flat(text: &str) -> String {
    text.replace(['\n', '\r'], " ")
}

fn join_tags(tags: &[String]) -> String {
    tags.iter()
        .map(|tag| flat(tag))
        .collect::<Vec<_>>()
        .join(", ")
}

fn modes(hits: &[Hit]) -> Vec<Mode> {
    let mut fullname = Vec::new();
    let mut location = Vec::new();
    let mut gender = Vec::new();
    for hit in claimed(hits) {
        for (key, value) in &hit.ids {
            let Some(field) = supposed_field(key) else {
                continue;
            };
            let value = value.trim();
            if value.is_empty() {
                continue;
            }
            let bucket = match field {
                "fullname" => &mut fullname,
                "location" => &mut location,
                _ => &mut gender,
            };
            if let Some((_, count)) = bucket.iter_mut().find(|(seen, _)| seen == value) {
                *count += 1;
            } else {
                bucket.push((value.to_string(), 1));
            }
        }
    }
    let mut out = Vec::new();
    for (field, bucket) in [
        ("fullname", &fullname),
        ("location", &location),
        ("gender", &gender),
    ] {
        if let Some((value, count)) = unique_mode(bucket) {
            out.push(Mode {
                field,
                value,
                count,
            });
        }
    }
    out
}

fn supposed_field(key: &str) -> Option<&'static str> {
    match key.trim() {
        "fullname" | "name" => Some("fullname"),
        "location" => Some("location"),
        "gender" => Some("gender"),
        _ => None,
    }
}

fn unique_mode(bucket: &[(String, usize)]) -> Option<(String, usize)> {
    let max = bucket.iter().map(|(_, count)| *count).max()?;
    let mut winners = bucket.iter().filter(|(_, count)| *count == max);
    let (value, count) = winners.next()?;
    if winners.next().is_some() {
        None
    } else {
        Some((value.clone(), *count))
    }
}

fn summary_text(hits: &[Hit]) -> String {
    let modes = modes(hits);
    if modes.is_empty() {
        return "No supposed fullname, location, or gender.".to_string();
    }
    modes
        .iter()
        .map(|mode| format!("{}: {} ({})", mode.field, flat(&mode.value), mode.count))
        .collect::<Vec<_>>()
        .join("\n")
}

fn push_summary_html(out: &mut String, hits: &[Hit]) {
    let modes = modes(hits);
    if modes.is_empty() {
        out.push_str("<p>No supposed fullname, location, or gender.</p>\n");
        return;
    }
    out.push_str("<ul>\n");
    for mode in modes {
        out.push_str("<li>");
        out.push_str(mode.field);
        out.push_str(": ");
        out.push_str(&xml_escape(&flat(&mode.value)));
        out.push_str(" (");
        out.push_str(&mode.count.to_string());
        out.push_str(")</li>\n");
    }
    out.push_str("</ul>\n");
}

fn csv_quote(field: &str) -> String {
    let quote = field
        .chars()
        .any(|c| matches!(c, '"' | ',' | '\n' | '\r'));
    if !quote {
        return field.to_string();
    }
    let mut out = String::from("\"");
    for c in field.chars() {
        if c == '"' {
            out.push('"');
        }
        out.push(c);
    }
    out.push('"');
    out
}

fn json_hit(hit: &Hit) -> String {
    let mut out = String::from("{\"site\":");
    out.push_str(&json_string(&hit.site));
    out.push_str(",\"url\":");
    out.push_str(&json_string(&hit.url));
    out.push_str(",\"status\":");
    out.push_str(&json_string(&hit.status));
    out.push_str(",\"tags\":[");
    for (i, tag) in hit.tags.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&json_string(tag));
    }
    out.push_str("],\"ids\":{");
    for (i, (key, value)) in hit.ids.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&json_string(key));
        out.push(':');
        out.push_str(&json_string(value));
    }
    out.push_str("},\"error\":");
    match &hit.error {
        Some(error) => out.push_str(&json_string(error)),
        None => out.push_str("null"),
    }
    out.push('}');
    out
}

fn json_string(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn node_xy(index: usize, count: usize) -> (f64, f64) {
    let turns = if count == 0 {
        0.0
    } else {
        index as f64 / count as f64
    };
    let angle = turns * std::f64::consts::TAU - std::f64::consts::FRAC_PI_2;
    let x = 400.0 + 280.0 * angle.cos();
    let y = 400.0 + 280.0 * angle.sin();
    (x, y)
}

fn pdf_lines(username: &str, hits: &[Hit]) -> Vec<String> {
    let mut raw = Vec::new();
    raw.push(username.to_string());
    for hit in claimed(hits) {
        raw.push(String::new());
        raw.push(hit.site.clone());
        raw.push(hit.url.clone());
    }
    let mut lines = Vec::new();
    for line in raw {
        if line.is_empty() {
            lines.push(String::new());
            continue;
        }
        let chars: Vec<char> = line.chars().collect();
        for chunk in chars.chunks(90) {
            let text: String = chunk.iter().collect();
            lines.push(pdf_escape(&text));
        }
    }
    lines
}

fn pdf_escape(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_ascii() && !c.is_ascii_control() => out.push(c),
            c if ('\u{00A0}'..='\u{00FF}').contains(&c) => push_octal(&mut out, c as u8),
            _ => out.push('?'),
        }
    }
    out
}

fn push_octal(out: &mut String, byte: u8) {
    out.push('\\');
    out.push(char::from(b'0' + (byte >> 6)));
    out.push(char::from(b'0' + ((byte >> 3) & 7)));
    out.push(char::from(b'0' + (byte & 7)));
}

fn paint(lines: &[String]) -> String {
    let mut out = String::from("BT\n/F1 11 Tf\n50 760 Td\n");
    for (i, line) in lines.iter().enumerate() {
        if i > 0 {
            out.push_str("0 -14 Td\n");
        }
        out.push('(');
        out.push_str(line);
        out.push_str(") Tj\n");
    }
    out.push_str("ET");
    out
}

fn push_ascii(buf: &mut Vec<u8>, text: &str) {
    buf.extend_from_slice(text.as_bytes());
}

fn push_obj(buf: &mut Vec<u8>, offsets: &mut Vec<u32>, text: &str) {
    offsets.push(buf.len() as u32);
    push_ascii(buf, text);
}

fn content_xml(username: &str, hits: &[Hit]) -> String {
    let mut id = 1u32;
    let mut sites = String::new();
    for hit in claimed(hits) {
        let mut children = String::new();
        id += 1;
        children.push_str(&leaf_topic(id, &hit.url));
        for (key, value) in &hit.ids {
            id += 1;
            children.push_str(&leaf_topic(id, &format!("{key}: {value}")));
        }
        id += 1;
        sites.push_str(&parent_topic(id, &hit.site, &children));
    }
    let mut out = String::new();
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"no\"?>\n");
    out.push_str("<xmap-content xmlns=\"urn:xmind:xmap:xmlns:content:2.0\" xmlns:fo=\"http://www.w3.org/1999/XSL/Format\" xmlns:svg=\"http://www.w3.org/2000/svg\" xmlns:xhtml=\"http://www.w3.org/1999/xhtml\" xmlns:xlink=\"http://www.w3.org/1999/xlink\" version=\"2.0\">\n");
    out.push_str("<sheet id=\"sheet-1\" timestamp=\"1\">\n");
    out.push_str("<topic id=\"topic-1\" structure-class=\"org.xmind.ui.map.unbalanced\" timestamp=\"1\">\n");
    out.push_str("<title>");
    out.push_str(&xml_escape(username));
    out.push_str("</title>\n");
    if !sites.is_empty() {
        out.push_str("<children><topics type=\"attached\">");
        out.push_str(&sites);
        out.push_str("</topics></children>\n");
    }
    out.push_str("</topic>\n<title>");
    out.push_str(&xml_escape(username));
    out.push_str(" Analysis</title>\n</sheet>\n</xmap-content>\n");
    out
}

fn leaf_topic(id: u32, title: &str) -> String {
    format!(
        "<topic id=\"topic-{id}\" timestamp=\"1\"><title>{}</title></topic>",
        xml_escape(title)
    )
}

fn parent_topic(id: u32, title: &str, children: &str) -> String {
    format!(
        "<topic id=\"topic-{id}\" timestamp=\"1\"><title>{}</title><children><topics type=\"attached\">{children}</topics></children></topic>",
        xml_escape(title)
    )
}

fn meta_xml() -> String {
    "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"no\"?>\n\
<meta xmlns=\"urn:xmind:xmap:xmlns:meta:2.0\" version=\"2.0\">\n\
<Author><Name>birdlock</Name></Author>\n\
</meta>\n"
        .to_string()
}

fn manifest_xml() -> String {
    "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"no\"?>\n\
<manifest xmlns=\"urn:xmind:xmap:xmlns:manifest:1.0\">\n\
<file-entry full-path=\"content.xml\" media-type=\"text/xml\"/>\n\
<file-entry full-path=\"meta.xml\" media-type=\"text/xml\"/>\n\
<file-entry full-path=\"META-INF/\" media-type=\"\"/>\n\
<file-entry full-path=\"META-INF/manifest.xml\" media-type=\"text/xml\"/>\n\
</manifest>\n"
        .to_string()
}

fn xml_escape(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if c == '\u{0009}' || c == '\n' || c == '\r' || (c as u32) >= 0x20 => out.push(c),
            _ => out.push('?'),
        }
    }
    out
}

/// 2026-12-08, stored so the workbook bytes do not depend on the clock.
fn dos_date() -> u16 {
    let year = 2026 - 1980;
    (year << 9) | (12 << 5) | 8
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if crc & 1 == 1 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn zip_store(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    let date = dos_date();
    for (name, data) in files {
        let offset = out.len() as u32;
        let crc = crc32(data);
        let name_bytes = name.as_bytes();
        let size = data.len() as u32;
        local_header(&mut out, crc, size, date, name_bytes);
        out.extend_from_slice(data);
        central_header(&mut central, crc, size, date, offset, name_bytes);
    }
    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    let count = files.len() as u16;
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn local_header(out: &mut Vec<u8>, crc: u32, size: u32, date: u16, name: &[u8]) {
    out.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&date.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(name);
}

fn central_header(out: &mut Vec<u8>, crc: u32, size: u32, date: u16, offset: u32, name: &[u8]) {
    out.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&date.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&offset.to_le_bytes());
    out.extend_from_slice(name);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::{parse, Value};

    fn hit(
        site: &str,
        url: &str,
        status: &str,
        tags: &[&str],
        ids: &[(&str, &str)],
        error: Option<&str>,
    ) -> Hit {
        Hit {
            username: "alice".into(),
            id_type: "username".into(),
            site: site.into(),
            url: url.into(),
            status: status.into(),
            error: error.map(str::to_string),
            tags: tags.iter().map(|tag| (*tag).to_string()).collect(),
            rank: 0,
            ids: ids
                .iter()
                .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
                .collect(),
        }
    }

    #[test]
    fn csv_quotes_commas_and_quotes() {
        let hits = [
            hit(
                "Hello, \"World\"",
                "https://ex.com/a,b",
                "claimed",
                &["a,b"],
                &[("city", "A, B")],
                None,
            ),
            hit(
                "GitHub",
                "https://github.com/bob",
                "claimed",
                &["dev"],
                &[("fullname", "Bob")],
                None,
            ),
        ];
        let text = csv("doe, jane", &hits);
        let mut lines = text.lines();
        assert_eq!(lines.next(), Some("username,site,url,status,tags,ids"));
        assert_eq!(
            lines.next(),
            Some(
                "\"doe, jane\",\"Hello, \"\"World\"\"\",\"https://ex.com/a,b\",claimed,\"a,b\",\"city=A, B\""
            )
        );
        assert_eq!(
            lines.next(),
            Some("\"doe, jane\",GitHub,https://github.com/bob,claimed,dev,fullname=Bob")
        );
        assert_eq!(lines.next(), None);
    }

    #[test]
    fn json_round_trip_contains_a_hit() {
        let hits = [hit(
            "GitHub",
            "https://github.com/alice",
            "claimed",
            &["code"],
            &[("fullname", "Alice \"A\"")],
            None,
        )];
        let text = json("alice", &hits, false);
        let value = parse(&text).expect("json document");
        assert_eq!(value.get("username").and_then(Value::as_str), Some("alice"));
        let rows = value.get("hits").and_then(Value::as_array).expect("hits");
        assert_eq!(rows[0].get("site").and_then(Value::as_str), Some("GitHub"));
        assert_eq!(
            rows[0]
                .get("ids")
                .and_then(|ids| ids.get("fullname"))
                .and_then(Value::as_str),
            Some("Alice \"A\"")
        );
        assert_eq!(rows[0].get("error"), Some(&Value::Null));
        assert_eq!(
            rows[0].get("tags").and_then(Value::as_array).unwrap()[0].as_str(),
            Some("code")
        );

        let lines = json("alice", &hits, true);
        assert!(!lines.contains("\"hits\""));
        let row = parse(lines.lines().next().unwrap()).expect("ndjson row");
        assert_eq!(row.get("url").and_then(Value::as_str), Some("https://github.com/alice"));
    }

    #[test]
    fn html_escapes_lt_and_amp() {
        let hits = [hit(
            "x<y",
            "https://ex.com/?q=1&x=2",
            "claimed",
            &[],
            &[("bio", "m<n&o")],
            None,
        )];
        let doc = html("A<B&C", &hits);
        assert!(doc.contains("A&lt;B&amp;C"));
        assert!(doc.contains("x&lt;y"));
        assert!(doc.contains("q=1&amp;x=2"));
        assert!(doc.contains("m&lt;n&amp;o"));
        assert!(!doc.contains("x<y"));
        assert!(!doc.contains("q=1&x=2"));
        assert!(!doc.contains("<script"));
        assert!(!doc.contains("<link"));
    }

    #[test]
    fn pdf_starts_with_header_and_ends_with_eof() {
        let hits = [hit(
            "Wiki",
            "https://en.wikipedia.org/wiki/A_(band)\\x",
            "claimed",
            &[],
            &[],
            None,
        )];
        let bytes = pdf("alice", &hits);
        assert!(bytes.starts_with(b"%PDF"));
        assert!(bytes.ends_with(b"%%EOF"));
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("(alice)"));
        assert!(text.contains("(Wiki)"));
        assert!(text.contains(r"A_\(band\)\\x"));
        assert_pdf_objects(&bytes);
    }

    fn assert_pdf_objects(bytes: &[u8]) {
        let marker = b"startxref\n";
        let at = bytes
            .windows(marker.len())
            .rposition(|window| window == marker)
            .expect("startxref");
        let digits = &bytes[at + marker.len()..];
        let mut xref_at = 0usize;
        for byte in digits {
            if !byte.is_ascii_digit() {
                break;
            }
            xref_at = xref_at * 10 + usize::from(byte - b'0');
        }
        assert!(bytes[xref_at..].starts_with(b"xref\n"));
        let header_end = xref_at + b"xref\n".len();
        let rest = &bytes[header_end..];
        let line_end = rest.iter().position(|byte| *byte == b'\n').unwrap();
        let header = std::str::from_utf8(&rest[..line_end]).unwrap();
        let mut parts = header.split_whitespace();
        assert_eq!(parts.next(), Some("0"));
        let count: usize = parts.next().unwrap().parse().unwrap();
        let mut cursor = header_end + line_end + 1;
        for id in 0..count {
            let entry = &bytes[cursor..cursor + 20];
            assert_eq!(entry.len(), 20);
            assert_eq!(&entry[18..], b" \n");
            let offset: usize = std::str::from_utf8(&entry[..10]).unwrap().trim().parse().unwrap();
            let kind = entry[17];
            if id == 0 {
                assert_eq!(kind, b'f');
            } else {
                assert_eq!(kind, b'n');
                let start = format!("{id} 0 obj");
                assert!(bytes[offset..].starts_with(start.as_bytes()), "{start}");
            }
            cursor += 20;
        }
    }

    #[test]
    fn xmind_stores_content_xml_with_username() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        let hits = [hit(
            "GitHub",
            "https://github.com/alice",
            "claimed",
            &[],
            &[("fullname", "Alice")],
            None,
        )];
        let bytes = xmind("alice", &hits);
        assert!(bytes.windows(4).any(|window| window == b"PK\x03\x04"));
        let content = stored_payload(&bytes, "content.xml");
        let xml = std::str::from_utf8(content).expect("utf-8 content.xml");
        assert!(xml.contains("<title>alice</title>"));
        assert!(xml.contains("GitHub"));
        assert!(xml.contains("https://github.com/alice"));
        assert!(xml.contains("fullname: Alice"));
        let meta = stored_payload(&bytes, "meta.xml");
        assert!(std::str::from_utf8(meta).unwrap().contains("urn:xmind:xmap:xmlns:meta:2.0"));
        let manifest = stored_payload(&bytes, "META-INF/manifest.xml");
        assert!(std::str::from_utf8(manifest)
            .unwrap()
            .contains("urn:xmind:xmap:xmlns:manifest:1.0"));
    }

    fn stored_payload<'a>(zip: &'a [u8], name: &str) -> &'a [u8] {
        let mut index = 0;
        while index + 30 <= zip.len() {
            if zip[index..index + 4] != *b"PK\x03\x04" {
                index += 1;
                continue;
            }
            let method = u16::from_le_bytes([zip[index + 8], zip[index + 9]]);
            let crc = u32::from_le_bytes([
                zip[index + 14],
                zip[index + 15],
                zip[index + 16],
                zip[index + 17],
            ]);
            let comp = u32::from_le_bytes([
                zip[index + 18],
                zip[index + 19],
                zip[index + 20],
                zip[index + 21],
            ]) as usize;
            let raw = u32::from_le_bytes([
                zip[index + 22],
                zip[index + 23],
                zip[index + 24],
                zip[index + 25],
            ]) as usize;
            let name_len = u16::from_le_bytes([zip[index + 26], zip[index + 27]]) as usize;
            let extra_len = u16::from_le_bytes([zip[index + 28], zip[index + 29]]) as usize;
            let name_at = index + 30;
            let data_at = name_at + name_len + extra_len;
            let data_end = data_at + comp;
            if name_at + name_len > zip.len() || data_end > zip.len() {
                index += 1;
                continue;
            }
            if &zip[name_at..name_at + name_len] == name.as_bytes() {
                assert_eq!(method, 0, "store method");
                assert_eq!(comp, raw, "stored sizes match");
                let payload = &zip[data_at..data_end];
                assert_eq!(crc, crc32(payload));
                return payload;
            }
            index = data_end;
        }
        panic!("missing stored file {name}");
    }

    #[test]
    fn markdown_includes_claimed_site_and_error_row() {
        let hits = [
            hit(
                "GitHub",
                "https://github.com/alice",
                "claimed",
                &["code"],
                &[("fullname", "Alice")],
                None,
            ),
            hit(
                "Quiet",
                "https://quiet.example/alice",
                "unknown",
                &[],
                &[],
                None,
            ),
            hit(
                "Broken",
                "https://broken.example/alice",
                "unknown",
                &[],
                &[],
                Some("timeout"),
            ),
            hit(
                "Blocked",
                "https://blocked.example/alice",
                "illegal",
                &[],
                &[],
                Some("name rejected"),
            ),
        ];
        let text = markdown("alice", &hits);
        let claimed_at = text.find("## Claimed accounts").unwrap();
        let look_at = text.find("## Needs another look").unwrap();
        assert!(claimed_at < look_at);
        assert!(text[claimed_at..look_at].contains("GitHub"));
        assert!(text[claimed_at..look_at].contains("https://github.com/alice"));
        let look = &text[look_at..];
        assert!(look.contains("Broken"));
        assert!(look.contains("timeout"));
        assert!(look.contains("Blocked"));
        assert!(look.contains("name rejected"));
        assert!(!look.contains("GitHub"));
        assert!(!look.contains("Quiet"));
    }

    #[test]
    fn supposed_summary_picks_the_repeated_fullname() {
        let hits = [
            hit(
                "GitHub",
                "https://github.com/alice",
                "claimed",
                &[],
                &[
                    ("fullname", "Alice"),
                    ("location", "Paris"),
                    ("gender", "female"),
                ],
                None,
            ),
            hit(
                "Twitter",
                "https://twitter.com/alice",
                "claimed",
                &[],
                &[
                    ("name", "Alice"),
                    ("location", "London"),
                    ("gender", "female"),
                ],
                None,
            ),
            hit(
                "Blog",
                "https://blog.example/alice",
                "claimed",
                &[],
                &[("fullname", "Bob"), ("gender", "male")],
                None,
            ),
            hit(
                "Other",
                "https://other.example/mallory",
                "available",
                &[],
                &[
                    ("fullname", "Mallory"),
                    ("fullname", "Mallory"),
                    ("fullname", "Mallory"),
                    ("location", "Paris"),
                ],
                None,
            ),
        ];
        let text = txt("carol", &hits);
        let summary = text
            .split("Supposed summary")
            .nth(1)
            .expect("summary section");
        assert!(summary.contains("fullname: Alice (2)"));
        assert!(summary.contains("gender: female (2)"));
        assert!(!summary.contains("Bob"));
        assert!(!summary.contains("Mallory"));
        assert!(!summary.contains("Paris"));
        assert!(!summary.contains("London"));
        assert!(text.contains("GitHub\nhttps://github.com/alice\n  fullname: Alice\n"));

        let html = html("carol", &hits);
        let html_summary = html
            .split("Supposed summary")
            .nth(1)
            .unwrap()
            .split("Claimed accounts")
            .next()
            .unwrap();
        assert!(html_summary.contains("fullname: Alice (2)"));
        assert!(!html_summary.contains("Bob"));

        let drawn = graph("carol", &hits);
        assert!(drawn.contains("<svg"));
        assert!(drawn.contains(">carol<"));
        assert!(drawn.contains(">GitHub<"));
        assert!(drawn.contains(">Twitter<"));
        assert!(!drawn.contains(">Other<"));
        assert!(!drawn.contains("<script"));
        assert!(!drawn.contains("d3"));
    }
}
