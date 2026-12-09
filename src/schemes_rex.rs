//! Python `re.search` with captures, for socid-extractor schemes.
//!
//! Multiline is always on, matching `re.search(pat, page, re.MULTILINE)`.
//! A pattern `crate::re` cannot compile is rejected so the scheme is skipped.

use std::cell::{Cell, RefCell};

#[derive(Clone, Debug)]
enum Node {
    Empty,
    Lit(char),
    Dot,
    Class { neg: bool, items: Vec<ClassItem> },
    Bol,
    AbsBol,
    Eol,
    Bound { neg: bool },
    Seq(Vec<Node>),
    Alt(Vec<Node>),
    Rep {
        node: Box<Node>,
        min: u32,
        max: Option<u32>,
        lazy: bool,
    },
    Cap { idx: usize, node: Box<Node> },
    Look { node: Box<Node>, kind: LookKind },
}

#[derive(Clone, Copy, Debug)]
enum LookKind {
    AheadPos,
    AheadNeg,
    BehindPos,
    BehindNeg,
}

#[derive(Clone, Debug)]
enum ClassItem {
    Char(char),
    Range(char, char),
    Word,
    Digit,
    Space,
    NotWord,
    NotDigit,
    NotSpace,
}

#[derive(Clone, Debug)]
struct Re {
    node: Node,
    groups: usize,
    names: Vec<(String, usize)>,
}

pub struct Caps<'a> {
    text: &'a str,
    /// Inclusive-exclusive byte spans. Index 0 is the whole match.
    spans: Vec<Option<(usize, usize)>>,
    names: Vec<(String, usize)>,
}

impl<'a> Caps<'a> {
    pub fn get(&self, idx: usize) -> Option<&'a str> {
        let (a, b) = self.spans.get(idx).copied().flatten()?;
        self.text.get(a..b)
    }

    pub fn names(&self) -> &[(String, usize)] {
        &self.names
    }

    pub fn group_len(&self) -> usize {
        self.spans.len()
    }
}

struct Cur<'a> {
    s: &'a str,
    i: usize,
    groups: usize,
    names: Vec<(String, usize)>,
}

pub fn search<'a>(text: &'a str, pattern: &str) -> Option<Caps<'a>> {
    let re = compile(pattern).ok()?;
    if !accepted_by_crate(pattern) {
        return None;
    }
    let mut global = 8_000_000u32;
    let mut start = 0;
    loop {
        let budget = global.min(2_000_000);
        if budget == 0 {
            return None;
        }
        let fuel = Cell::new(budget);
        let spans = RefCell::new(vec![None; re.groups + 1]);
        let mut found: Option<usize> = None;
        spans_node(&re.node, text, start, &spans, &fuel, &mut |end| {
            found = Some(end);
            true
        });
        if let Some(end) = found {
            spans.borrow_mut()[0] = Some((start, end));
            return Some(Caps {
                text,
                spans: spans.into_inner(),
                names: re.names.clone(),
            });
        }
        let used = budget - fuel.get();
        global = global.saturating_sub(used.max(1));
        if start >= text.len() {
            return None;
        }
        let ch = text[start..].chars().next().unwrap();
        start += ch.len_utf8();
    }
}

fn accepted_by_crate(pattern: &str) -> bool {
    // `{` / `}` are literals in Python unless they form a quantifier. `crate::re`
    // rejects a bare brace, so the gate sees those braces escaped and still
    // rejects patterns it cannot parse for any other reason.
    let rewritten = escape_literal_braces(&dename(pattern));
    crate::re::compile(&rewritten).is_ok()
}

fn escape_literal_braces(pattern: &str) -> String {
    let b = pattern.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            let ch = pattern[i + 1..].chars().next().unwrap();
            out.push('\\');
            out.push(ch);
            i += 1 + ch.len_utf8();
            continue;
        }
        if b[i] == b'[' {
            let start = i;
            i += 1;
            if i < b.len() && (b[i] == b'^' || b[i] == b']') {
                i += 1;
            }
            while i < b.len() {
                if b[i] == b'\\' && i + 1 < b.len() {
                    i += 2;
                    continue;
                }
                let c = b[i];
                i += 1;
                if c == b']' {
                    break;
                }
            }
            out.push_str(&pattern[start..i]);
            continue;
        }
        if b[i] == b'{' && quant_brace_at(pattern, i) {
            let start = i;
            while i < b.len() && b[i] != b'}' {
                i += 1;
            }
            if i < b.len() {
                i += 1;
            }
            out.push_str(&pattern[start..i]);
            continue;
        }
        if b[i] == b'{' || b[i] == b'}' {
            out.push('\\');
            out.push(b[i] as char);
            i += 1;
            continue;
        }
        let ch = pattern[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn quant_brace_at(pattern: &str, i: usize) -> bool {
    let b = pattern.as_bytes();
    if b.get(i) != Some(&b'{') {
        return false;
    }
    let mut j = i + 1;
    let mut digits = false;
    while j < b.len() && b[j].is_ascii_digit() {
        digits = true;
        j += 1;
    }
    if j < b.len() && b[j] == b',' {
        j += 1;
        while j < b.len() && b[j].is_ascii_digit() {
            digits = true;
            j += 1;
        }
    }
    digits && j < b.len() && b[j] == b'}'
}

fn dename(pattern: &str) -> String {
    let b = pattern.as_bytes();
    let mut out = String::with_capacity(pattern.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            out.push_str(&pattern[i..i + 2]);
            i += 2;
            continue;
        }
        if b[i] == b'[' {
            let start = i;
            i += 1;
            if i < b.len() && b[i] == b'^' {
                i += 1;
            }
            while i < b.len() {
                if b[i] == b'\\' && i + 1 < b.len() {
                    i += 2;
                    continue;
                }
                let c = b[i];
                i += 1;
                if c == b']' {
                    break;
                }
            }
            out.push_str(&pattern[start..i]);
            continue;
        }
        if b[i] == b'('
            && i + 3 < b.len()
            && b[i + 1] == b'?'
            && b[i + 2] == b'P'
            && b[i + 3] == b'<'
        {
            i += 4;
            while i < b.len() && b[i] != b'>' {
                i += 1;
            }
            if i < b.len() {
                i += 1;
            }
            out.push('(');
            continue;
        }
        let ch = pattern[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn compile(pattern: &str) -> Result<Re, String> {
    let mut p = Cur {
        s: pattern,
        i: 0,
        groups: 0,
        names: Vec::new(),
    };
    let node = p.parse_alt()?;
    if p.i != p.s.len() {
        return Err("unparsed tail".into());
    }
    Ok(Re {
        node,
        groups: p.groups,
        names: p.names,
    })
}

fn burn(fuel: &Cell<u32>) -> bool {
    let v = fuel.get();
    if v == 0 {
        return false;
    }
    fuel.set(v - 1);
    true
}

fn spans_node(
    node: &Node,
    text: &str,
    i: usize,
    caps: &RefCell<Vec<Option<(usize, usize)>>>,
    fuel: &Cell<u32>,
    cont: &mut dyn FnMut(usize) -> bool,
) -> bool {
    if !burn(fuel) {
        return false;
    }
    match node {
        Node::Empty => cont(i),
        Node::AbsBol => {
            if i == 0 {
                cont(i)
            } else {
                false
            }
        }
        Node::Bol => {
            if i == 0 || text.as_bytes().get(i - 1) == Some(&b'\n') {
                cont(i)
            } else {
                false
            }
        }
        Node::Eol => {
            if i == text.len() || text.as_bytes().get(i) == Some(&b'\n') {
                cont(i)
            } else {
                false
            }
        }
        Node::Bound { neg } => {
            let ok = is_boundary(text, i);
            if ok ^ *neg {
                cont(i)
            } else {
                false
            }
        }
        Node::Lit(c) => match text[i..].chars().next() {
            Some(ch) if ch == *c => cont(i + ch.len_utf8()),
            _ => false,
        },
        Node::Dot => match text[i..].chars().next() {
            Some(ch) if ch != '\n' => cont(i + ch.len_utf8()),
            _ => false,
        },
        Node::Class { neg, items } => match text[i..].chars().next() {
            Some(ch) if class_match(*neg, items, ch) => cont(i + ch.len_utf8()),
            _ => false,
        },
        Node::Seq(nodes) => spans_seq(nodes, text, i, caps, fuel, cont),
        Node::Alt(nodes) => {
            for n in nodes {
                if spans_node(n, text, i, caps, fuel, cont) {
                    return true;
                }
            }
            false
        }
        Node::Cap { idx, node } => {
            let saved = caps.borrow().get(*idx).cloned().flatten();
            let hit = spans_node(node, text, i, caps, fuel, &mut |end| {
                if *idx < caps.borrow().len() {
                    caps.borrow_mut()[*idx] = Some((i, end));
                }
                if cont(end) {
                    return true;
                }
                if *idx < caps.borrow().len() {
                    caps.borrow_mut()[*idx] = saved;
                }
                false
            });
            if !hit && *idx < caps.borrow().len() {
                caps.borrow_mut()[*idx] = saved;
            }
            hit
        }
        Node::Look { node, kind } => {
            let ok = match kind {
                LookKind::AheadPos => any_span(node, text, i, caps, fuel),
                LookKind::AheadNeg => !any_span(node, text, i, caps, fuel),
                LookKind::BehindPos => ends_at(node, text, i, caps, fuel),
                LookKind::BehindNeg => !ends_at(node, text, i, caps, fuel),
            };
            if ok {
                cont(i)
            } else {
                false
            }
        }
        Node::Rep {
            node,
            min,
            max,
            lazy,
        } => repeat(node, *min, *max, *lazy, text, i, caps, fuel, cont),
    }
}

fn any_span(
    node: &Node,
    text: &str,
    i: usize,
    caps: &RefCell<Vec<Option<(usize, usize)>>>,
    fuel: &Cell<u32>,
) -> bool {
    let saved = caps.borrow().clone();
    let mut ok = false;
    spans_node(node, text, i, caps, fuel, &mut |_| {
        ok = true;
        true
    });
    if !ok {
        *caps.borrow_mut() = saved;
    }
    ok
}

fn ends_at(
    node: &Node,
    text: &str,
    end_i: usize,
    caps: &RefCell<Vec<Option<(usize, usize)>>>,
    fuel: &Cell<u32>,
) -> bool {
    let mut pos = end_i;
    for _ in 0..64 {
        let saved = caps.borrow().clone();
        let mut found = false;
        spans_node(node, text, pos, caps, fuel, &mut |end| {
            if end == end_i {
                found = true;
                true
            } else {
                false
            }
        });
        if found {
            return true;
        }
        *caps.borrow_mut() = saved;
        if pos == 0 {
            break;
        }
        pos = prev_char(text, pos);
    }
    false
}

fn prev_char(text: &str, i: usize) -> usize {
    let mut p = i - 1;
    while p > 0 && !text.is_char_boundary(p) {
        p -= 1;
    }
    p
}

fn spans_seq(
    nodes: &[Node],
    text: &str,
    i: usize,
    caps: &RefCell<Vec<Option<(usize, usize)>>>,
    fuel: &Cell<u32>,
    cont: &mut dyn FnMut(usize) -> bool,
) -> bool {
    if !burn(fuel) {
        return false;
    }
    if nodes.is_empty() {
        return cont(i);
    }
    let (first, rest) = nodes.split_first().unwrap();
    spans_node(first, text, i, caps, fuel, &mut |end| {
        spans_seq(rest, text, end, caps, fuel, cont)
    })
}

fn repeat(
    node: &Node,
    min: u32,
    max: Option<u32>,
    lazy: bool,
    text: &str,
    i: usize,
    caps: &RefCell<Vec<Option<(usize, usize)>>>,
    fuel: &Cell<u32>,
    cont: &mut dyn FnMut(usize) -> bool,
) -> bool {
    let hard_max = max.unwrap_or(u32::MAX).min((text.len().saturating_add(1)) as u32);
    // End positions after k repetitions. Captures inside the repeated node are
    // not replayed; scheme patterns put the captures around the quantifier.
    let mut positions: Vec<Vec<usize>> = vec![vec![i]];
    let mut frontier = vec![i];
    let mut k = 0u32;
    while k < hard_max && !frontier.is_empty() {
        if !burn(fuel) {
            return false;
        }
        let mut next = Vec::new();
        for pos in &frontier {
            let saved = caps.borrow().clone();
            spans_node(node, text, *pos, caps, fuel, &mut |end| {
                if end != *pos && !next.contains(&end) {
                    next.push(end);
                }
                false
            });
            *caps.borrow_mut() = saved;
        }
        if next.is_empty() {
            break;
        }
        k += 1;
        positions.push(next.clone());
        frontier = next;
    }
    let achieved = (positions.len() - 1) as u32;
    if min > achieved {
        return false;
    }
    let start = min as usize;
    let achieved = achieved as usize;
    if lazy {
        for kk in start..=achieved {
            for end in &positions[kk] {
                if cont(*end) {
                    return true;
                }
            }
        }
    } else {
        for kk in (start..=achieved).rev() {
            for end in &positions[kk] {
                if cont(*end) {
                    return true;
                }
            }
        }
    }
    false
}

fn is_boundary(text: &str, i: usize) -> bool {
    let left = if i == 0 {
        false
    } else {
        let p = prev_char(text, i);
        text[p..].chars().next().map(is_word).unwrap_or(false)
    };
    let right = text[i..].chars().next().map(is_word).unwrap_or(false);
    left != right
}

fn class_match(neg: bool, items: &[ClassItem], c: char) -> bool {
    let mut yes = false;
    for item in items {
        let hit = match item {
            ClassItem::Char(x) => c == *x,
            ClassItem::Range(a, b) => c >= *a && c <= *b,
            ClassItem::Word => is_word(c),
            ClassItem::Digit => c.is_ascii_digit(),
            ClassItem::Space => c.is_whitespace(),
            ClassItem::NotWord => !is_word(c),
            ClassItem::NotDigit => !c.is_ascii_digit(),
            ClassItem::NotSpace => !c.is_whitespace(),
        };
        if hit {
            yes = true;
            break;
        }
    }
    if neg {
        !yes
    } else {
        yes
    }
}

fn is_word(c: char) -> bool {
    c == '_' || c.is_alphanumeric()
}

impl<'a> Cur<'a> {
    fn parse_alt(&mut self) -> Result<Node, String> {
        let mut alts = vec![self.parse_concat()?];
        while self.peek() == Some('|') {
            self.bump();
            alts.push(self.parse_concat()?);
        }
        if alts.len() == 1 {
            Ok(alts.pop().unwrap())
        } else {
            Ok(Node::Alt(alts))
        }
    }

    fn parse_concat(&mut self) -> Result<Node, String> {
        let mut items = Vec::new();
        while let Some(c) = self.peek() {
            if c == '|' || c == ')' {
                break;
            }
            let atom = self.parse_atom()?;
            if let Some((min, max, lazy)) = self.parse_quant()? {
                items.push(Node::Rep {
                    node: Box::new(atom),
                    min,
                    max,
                    lazy,
                });
            } else {
                items.push(atom);
            }
        }
        if items.len() == 1 {
            Ok(items.pop().unwrap())
        } else if items.is_empty() {
            Ok(Node::Empty)
        } else {
            Ok(Node::Seq(items))
        }
    }

    fn parse_atom(&mut self) -> Result<Node, String> {
        let c = self.bump().ok_or_else(|| self.err("unexpected end"))?;
        match c {
            '^' => Ok(Node::Bol),
            '$' => Ok(Node::Eol),
            '.' => Ok(Node::Dot),
            '\\' => self.parse_escape_atom(),
            '[' => self.parse_class(),
            '(' => self.parse_group(),
            '*' | '+' | '?' | ')' | '|' => Err(self.err("unexpected quantifier")),
            other => Ok(Node::Lit(other)),
        }
    }

    fn parse_group(&mut self) -> Result<Node, String> {
        if self.peek() == Some('?') {
            self.bump();
            match self.bump() {
                Some(':') => {
                    let inner = self.parse_alt()?;
                    self.expect(')')?;
                    Ok(inner)
                }
                Some('P') => {
                    self.expect('<')?;
                    let start = self.i;
                    while let Some(c) = self.peek() {
                        if c == '>' {
                            break;
                        }
                        self.bump();
                    }
                    let name = self.s[start..self.i].to_string();
                    if name.is_empty() {
                        return Err(self.err("empty group name"));
                    }
                    self.expect('>')?;
                    self.groups += 1;
                    let idx = self.groups;
                    self.names.push((name, idx));
                    let inner = self.parse_alt()?;
                    self.expect(')')?;
                    Ok(Node::Cap {
                        idx,
                        node: Box::new(inner),
                    })
                }
                Some('=') => {
                    let inner = self.parse_alt()?;
                    self.expect(')')?;
                    Ok(Node::Look {
                        node: Box::new(inner),
                        kind: LookKind::AheadPos,
                    })
                }
                Some('!') => {
                    let inner = self.parse_alt()?;
                    self.expect(')')?;
                    Ok(Node::Look {
                        node: Box::new(inner),
                        kind: LookKind::AheadNeg,
                    })
                }
                Some('<') => {
                    let kind = match self.bump() {
                        Some('=') => LookKind::BehindPos,
                        Some('!') => LookKind::BehindNeg,
                        _ => return Err(self.err("bad lookbehind")),
                    };
                    let inner = self.parse_alt()?;
                    self.expect(')')?;
                    Ok(Node::Look {
                        node: Box::new(inner),
                        kind,
                    })
                }
                _ => Err(self.err("unsupported group")),
            }
        } else {
            self.groups += 1;
            let idx = self.groups;
            let inner = self.parse_alt()?;
            self.expect(')')?;
            Ok(Node::Cap {
                idx,
                node: Box::new(inner),
            })
        }
    }

    fn parse_escape_atom(&mut self) -> Result<Node, String> {
        let e = self.bump().ok_or_else(|| self.err("trailing backslash"))?;
        match e {
            'd' => Ok(class_atom(false, vec![ClassItem::Digit])),
            'D' => Ok(class_atom(false, vec![ClassItem::NotDigit])),
            'w' => Ok(class_atom(false, vec![ClassItem::Word])),
            'W' => Ok(class_atom(false, vec![ClassItem::NotWord])),
            's' => Ok(class_atom(false, vec![ClassItem::Space])),
            'S' => Ok(class_atom(false, vec![ClassItem::NotSpace])),
            'b' => Ok(Node::Bound { neg: false }),
            'B' => Ok(Node::Bound { neg: true }),
            'n' => Ok(Node::Lit('\n')),
            'r' => Ok(Node::Lit('\r')),
            't' => Ok(Node::Lit('\t')),
            'A' => Ok(Node::AbsBol),
            'Z' => Ok(Node::Eol),
            other => Ok(Node::Lit(other)),
        }
    }

    fn parse_class(&mut self) -> Result<Node, String> {
        let neg = if self.peek() == Some('^') {
            self.bump();
            true
        } else {
            false
        };
        let mut items = Vec::new();
        let mut first = true;
        loop {
            let c = self.bump().ok_or_else(|| self.err("unterminated class"))?;
            if c == ']' && !first {
                break;
            }
            first = false;
            if c == '\\' {
                let e = self.bump().ok_or_else(|| self.err("bad class escape"))?;
                items.push(class_escape(e));
                continue;
            }
            if c == '-' && !items.is_empty() && self.peek().is_some() && self.peek() != Some(']') {
                let mut end = self.bump().unwrap();
                if end == '\\' {
                    end = self.bump().ok_or_else(|| self.err("bad class escape"))?;
                }
                match items.pop() {
                    Some(ClassItem::Char(start)) if start <= end => {
                        items.push(ClassItem::Range(start, end));
                    }
                    Some(other) => {
                        items.push(other);
                        items.push(ClassItem::Char('-'));
                        items.push(ClassItem::Char(end));
                    }
                    None => items.push(ClassItem::Char('-')),
                }
                continue;
            }
            items.push(ClassItem::Char(c));
        }
        Ok(class_atom(neg, items))
    }

    fn parse_quant(&mut self) -> Result<Option<(u32, Option<u32>, bool)>, String> {
        let Some(c) = self.peek() else {
            return Ok(None);
        };
        let (min, max) = match c {
            '*' => {
                self.bump();
                (0, None)
            }
            '+' => {
                self.bump();
                (1, None)
            }
            '?' => {
                self.bump();
                (0, Some(1))
            }
            '{' => {
                if !quant_brace_at(self.s, self.i) {
                    return Ok(None);
                }
                self.bump();
                self.parse_brace()?
            }
            _ => return Ok(None),
        };
        let lazy = if self.peek() == Some('?') {
            self.bump();
            true
        } else {
            false
        };
        Ok(Some((min, max, lazy)))
    }

    fn parse_brace(&mut self) -> Result<(u32, Option<u32>), String> {
        let n1 = self.take_digits();
        if self.peek() == Some(',') {
            self.bump();
            let n2 = self.take_digits();
            self.expect('}')?;
            let min = n1.unwrap_or(0);
            if let Some(max) = n2 {
                if max < min {
                    return Err(self.err("reversed quantifier"));
                }
            }
            Ok((min, n2))
        } else {
            self.expect('}')?;
            let n = n1.ok_or_else(|| self.err("empty quantifier"))?;
            Ok((n, Some(n)))
        }
    }

    fn take_digits(&mut self) -> Option<u32> {
        if !matches!(self.peek(), Some('0'..='9')) {
            return None;
        }
        let mut n: u32 = 0;
        while let Some(c) = self.peek() {
            if let Some(d) = c.to_digit(10) {
                self.bump();
                n = n.saturating_mul(10).saturating_add(d);
            } else {
                break;
            }
        }
        Some(n)
    }

    fn expect(&mut self, want: char) -> Result<(), String> {
        if self.bump() == Some(want) {
            Ok(())
        } else {
            Err(self.err("expected delimiter"))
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

    fn err(&self, msg: &str) -> String {
        format!("{msg} at byte {}", self.i)
    }
}

fn class_atom(neg: bool, items: Vec<ClassItem>) -> Node {
    Node::Class { neg, items }
}

fn class_escape(e: char) -> ClassItem {
    match e {
        'd' => ClassItem::Digit,
        'D' => ClassItem::NotDigit,
        'w' => ClassItem::Word,
        'W' => ClassItem::NotWord,
        's' => ClassItem::Space,
        'S' => ClassItem::NotSpace,
        'n' => ClassItem::Char('\n'),
        'r' => ClassItem::Char('\r'),
        't' => ClassItem::Char('\t'),
        other => ClassItem::Char(other),
    }
}

/// First capture of `pattern` in `text`, or None. Used by profile helpers.
pub fn search_group<'a>(pattern: &str, text: &'a str, group: usize) -> Option<&'a str> {
    search(text, pattern)?.get(group)
}

pub fn findall_group1(pattern: &str, text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    let mut guard = 0;
    while !rest.is_empty() && guard < 10_000 {
        guard += 1;
        let Some(caps) = search(rest, pattern) else {
            break;
        };
        let Some(whole) = caps.get(0) else { break };
        let start = whole.as_ptr() as usize - rest.as_ptr() as usize;
        let end = start + whole.len();
        if let Some(g) = caps.get(1) {
            out.push(g.to_string());
        }
        if end == 0 {
            let ch = rest.chars().next().unwrap();
            rest = &rest[ch.len_utf8()..];
        } else {
            rest = &rest[end..];
        }
    }
    out
}
