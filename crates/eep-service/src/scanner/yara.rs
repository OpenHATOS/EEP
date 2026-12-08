//! Pure-Rust YARA rule parser and evaluator for endpoint file scanning.
//!
//! Supports standard YARA rule structure (`rule <name> { meta: ... strings: ... condition: ... }`),
//! text strings (`ascii`, `wide`, `nocase`), hex byte patterns with `??` wildcards, and boolean
//! conditions (`and`, `or`, `not`, parentheses, `$id`, `any of them`, `all of them`, `<N> of them`).

use std::collections::HashMap;
use std::io::ErrorKind;
use std::path::Path;

use thiserror::Error;
use tracing::{info, warn};

const MAX_CONDITION_TOKENS: usize = 256;
const MAX_CONDITION_DEPTH: usize = 32;

/// Errors returned when parsing YARA rules.
#[derive(Debug, Error)]
pub enum YaraError {
    /// Invalid YARA syntax or unsupported construct.
    #[error("YARA parse error: {0}")]
    Syntax(String),
}

/// Compiled pattern for a single `$identifier` in a YARA rule.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Pattern {
    Text {
        bytes: Vec<u8>,
        nocase: bool,
        ascii: bool,
        wide: bool,
    },
    Hex(Vec<Option<u8>>),
}

impl Pattern {
    fn matches(&self, data: &[u8]) -> bool {
        match self {
            Self::Text {
                bytes,
                nocase,
                ascii,
                wide,
            } => {
                if bytes.is_empty() {
                    return false;
                }
                if *ascii && contains_bytes(data, bytes, *nocase) {
                    return true;
                }
                if *wide {
                    let wide_bytes = to_utf16le(bytes);
                    if contains_bytes(data, &wide_bytes, *nocase) {
                        return true;
                    }
                }
                false
            }
            Self::Hex(mask) => contains_hex_mask(data, mask),
        }
    }
}

/// Boolean condition AST for a YARA rule.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Condition {
    Bool(bool),
    Ident(String),
    AnyOfThem,
    AllOfThem,
    AtLeastOfThem(usize),
    Not(Box<Condition>),
    And(Box<Condition>, Box<Condition>),
    Or(Box<Condition>, Box<Condition>),
}

impl Condition {
    fn eval(&self, matched: &HashMap<String, bool>) -> bool {
        match self {
            Self::Bool(b) => *b,
            Self::Ident(id) => matched.get(id).copied().unwrap_or(false),
            Self::AnyOfThem => matched.values().any(|&v| v),
            Self::AllOfThem => !matched.is_empty() && matched.values().all(|&v| v),
            Self::AtLeastOfThem(n) => matched.values().filter(|&&v| v).count() >= *n,
            Self::Not(inner) => !inner.eval(matched),
            Self::And(lhs, rhs) => lhs.eval(matched) && rhs.eval(matched),
            Self::Or(lhs, rhs) => lhs.eval(matched) || rhs.eval(matched),
        }
    }
}

/// A single compiled YARA rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YaraRule {
    /// Rule name declared after `rule`.
    pub name: String,
    strings: Vec<(String, Pattern)>,
    condition: Condition,
}

impl YaraRule {
    /// Evaluates this rule against `data`.
    #[must_use]
    pub fn matches(&self, data: &[u8]) -> bool {
        let mut results = HashMap::with_capacity(self.strings.len());
        for (id, pattern) in &self.strings {
            results.insert(id.clone(), pattern.matches(data));
        }
        self.condition.eval(&results)
    }
}

/// Collection of compiled YARA rules loaded from disk or memory.
#[derive(Debug, Clone, Default)]
pub struct YaraRuleSet {
    rules: Vec<YaraRule>,
}

impl YaraRuleSet {
    /// Parses YARA rules from source text and appends them to a new [`YaraRuleSet`].
    ///
    /// # Errors
    ///
    /// Returns [`YaraError`] if the source text contains invalid rule syntax.
    pub fn from_source(source: &str) -> Result<Self, YaraError> {
        Ok(Self {
            rules: parse_rules(source)?,
        })
    }

    /// Loads all `.yar` and `.yara` files from `dir` (sorted deterministically).
    ///
    /// Missing directories return an empty rule set; malformed files are logged and skipped.
    #[must_use]
    pub fn load_from_dir(dir: &Path) -> Self {
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == ErrorKind::NotFound => return Self::default(),
            Err(err) => {
                warn!(dir = %dir.display(), error = %err, "failed to read YARA rules directory");
                return Self::default();
            }
        };

        let mut paths: Vec<_> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.extension().and_then(|e| e.to_str()).is_some_and(|ext| {
                        ext.eq_ignore_ascii_case("yar") || ext.eq_ignore_ascii_case("yara")
                    })
            })
            .collect();
        paths.sort();

        let mut rules = Vec::new();
        for path in paths {
            match std::fs::read_to_string(&path) {
                Ok(src) => match parse_rules(&src) {
                    Ok(mut parsed) => {
                        rules.append(&mut parsed);
                    }
                    Err(err) => {
                        warn!(path = %path.display(), error = %err, "skipping invalid YARA rule file");
                    }
                },
                Err(err) => {
                    warn!(path = %path.display(), error = %err, "failed to read YARA rule file");
                }
            }
        }

        if !rules.is_empty() {
            info!(dir = %dir.display(), count = rules.len(), "loaded YARA rules");
        }
        Self { rules }
    }

    /// Returns the number of compiled rules in this set.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Returns `true` if no rules are loaded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Evaluates all rules in order and returns `Some("YARA.<rule_name>")` on the first match.
    #[must_use]
    pub fn match_first(&self, data: &[u8]) -> Option<String> {
        self.rules
            .iter()
            .find(|rule| rule.matches(data))
            .map(|rule| format!("YARA.{}", rule.name))
    }
}

/// Parses one or more YARA rules from `source`.
///
/// # Errors
///
/// Returns [`YaraError`] if any rule block is malformed.
pub fn parse_rules(source: &str) -> Result<Vec<YaraRule>, YaraError> {
    let cleaned = strip_comments(source);
    let mut rest = cleaned.trim();
    let mut rules = Vec::new();

    while !rest.is_empty() {
        // Skip optional `private` / `global` modifiers and `import "..."` lines.
        if let Some(after_import) = rest.strip_prefix("import") {
            if let Some(newline) = after_import.find('\n') {
                rest = after_import[newline + 1..].trim_start();
                continue;
            }
            break;
        }
        if rest.starts_with("private ") || rest.starts_with("global ") {
            return Err(YaraError::Syntax(
                "unsupported `private`/`global` rule modifier".to_owned(),
            ));
        }

        let after_kw = rest
            .strip_prefix("rule")
            .ok_or_else(|| YaraError::Syntax("expected `rule` keyword".to_owned()))?;
        let after_kw = after_kw.trim_start();
        let brace_pos = after_kw
            .find('{')
            .ok_or_else(|| YaraError::Syntax("missing `{` in rule header".to_owned()))?;
        let header = after_kw[..brace_pos].trim();
        let name = header
            .split([' ', '\t', ':'])
            .next()
            .map(str::trim)
            .filter(|n| !n.is_empty())
            .ok_or_else(|| YaraError::Syntax("missing rule name".to_owned()))?
            .to_owned();

        let body_and_tail = &after_kw[brace_pos + 1..];
        let (body, tail) = split_balanced_braces(body_and_tail)?;
        rules.push(parse_rule_body(name, body)?);
        rest = tail.trim_start();
    }

    Ok(rules)
}

fn strip_comments(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut in_string = false;

    while i < bytes.len() {
        if in_string {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                out.push(char::from(bytes[i]));
                out.push(char::from(bytes[i + 1]));
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_string = false;
            }
            out.push(char::from(bytes[i]));
            i += 1;
            continue;
        }

        if bytes[i] == b'"' {
            in_string = true;
            out.push('"');
            i += 1;
        } else if bytes.get(i..i + 2) == Some(b"//") {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if bytes.get(i..i + 2) == Some(b"/*") {
            i += 2;
            while i + 1 < bytes.len() && bytes.get(i..i + 2) != Some(b"*/") {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
        } else {
            out.push(char::from(bytes[i]));
            i += 1;
        }
    }
    out
}

fn split_balanced_braces(input: &str) -> Result<(&str, &str), YaraError> {
    let bytes = input.as_bytes();
    let mut depth: usize = 1;
    let mut i = 0;
    let mut in_string = false;

    while i < bytes.len() {
        if in_string {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        match bytes[i] {
            b'"' => in_string = true,
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Ok((&input[..i], &input[i + 1..]));
                }
            }
            _ => {}
        }
        i += 1;
    }

    Err(YaraError::Syntax(
        "unterminated `{` in rule body".to_owned(),
    ))
}

fn parse_rule_body(name: String, body: &str) -> Result<YaraRule, YaraError> {
    let cond_idx = find_section_keyword(body, "condition:")
        .ok_or_else(|| YaraError::Syntax(format!("rule `{name}` missing `condition:` section")))?;

    let pre_cond = &body[..cond_idx];
    let cond_src = body[cond_idx + "condition:".len()..].trim();

    let strings = if let Some(str_idx) = find_section_keyword(pre_cond, "strings:") {
        parse_strings_section(&pre_cond[str_idx + "strings:".len()..])?
    } else {
        Vec::new()
    };

    let condition = parse_condition(cond_src)?;
    Ok(YaraRule {
        name,
        strings,
        condition,
    })
}

fn find_section_keyword(haystack: &str, keyword: &str) -> Option<usize> {
    let mut in_string = false;
    let bytes = haystack.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if in_string {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'"' {
            in_string = true;
            i += 1;
            continue;
        }
        if haystack
            .as_bytes()
            .get(i..)
            .is_some_and(|s| s.starts_with(keyword.as_bytes()))
        {
            let prev_ok = i == 0 || bytes[i - 1].is_ascii_whitespace();
            if prev_ok {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn parse_strings_section(section: &str) -> Result<Vec<(String, Pattern)>, YaraError> {
    let mut out = Vec::new();
    let mut rest = section.trim();

    while !rest.is_empty() {
        let Some((id_raw, after_eq)) = rest.split_once('=') else {
            return Err(YaraError::Syntax(format!(
                "invalid string definition near `{rest}`"
            )));
        };
        let id = id_raw.trim();
        if !id.starts_with('$') || id.len() < 2 || id.contains(char::is_whitespace) {
            return Err(YaraError::Syntax(format!(
                "invalid string identifier `{id}`"
            )));
        }

        let rhs = after_eq.trim_start();
        let (pattern, next_rest) = if rhs.starts_with('"') {
            parse_text_pattern_prefix(rhs)?
        } else if rhs.starts_with('{') {
            parse_hex_pattern_prefix(rhs)?
        } else {
            return Err(YaraError::Syntax(format!(
                "unsupported pattern syntax for `{id}`"
            )));
        };
        out.push((id.to_owned(), pattern));
        rest = next_rest.trim_start();
    }
    Ok(out)
}

fn parse_text_pattern_prefix(rhs: &str) -> Result<(Pattern, &str), YaraError> {
    let bytes = rhs.as_bytes();
    let mut i = 1;
    let mut decoded = Vec::new();
    let mut closed = false;

    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                closed = true;
                i += 1;
                break;
            }
            b'\\' => {
                i += 1;
                let &esc = bytes
                    .get(i)
                    .ok_or_else(|| YaraError::Syntax("trailing escape in string".to_owned()))?;
                match esc {
                    b'n' => decoded.push(b'\n'),
                    b'r' => decoded.push(b'\r'),
                    b't' => decoded.push(b'\t'),
                    b'\\' => decoded.push(b'\\'),
                    b'"' => decoded.push(b'"'),
                    b'x' => {
                        let hex_pair = rhs
                            .get(i + 1..i + 3)
                            .ok_or_else(|| YaraError::Syntax("short \\x escape".to_owned()))?;
                        let byte = u8::from_str_radix(hex_pair, 16)
                            .map_err(|_| YaraError::Syntax("invalid \\x hex escape".to_owned()))?;
                        decoded.push(byte);
                        i += 2;
                    }
                    other => decoded.push(other),
                }
                i += 1;
            }
            b => {
                decoded.push(b);
                i += 1;
            }
        }
    }

    if !closed {
        return Err(YaraError::Syntax("unterminated string literal".to_owned()));
    }

    let mut nocase = false;
    let mut has_wide = false;
    let mut has_ascii = false;
    let mut tail = &rhs[i..];

    loop {
        let trimmed = tail.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('$') {
            tail = trimmed;
            break;
        }
        let end = trimmed.find(char::is_whitespace).unwrap_or(trimmed.len());
        let mod_tok = &trimmed[..end];
        match mod_tok {
            "nocase" => nocase = true,
            "wide" => has_wide = true,
            "ascii" => has_ascii = true,
            other => {
                return Err(YaraError::Syntax(format!(
                    "unsupported text modifier `{other}`"
                )));
            }
        }
        tail = &trimmed[end..];
    }

    Ok((
        Pattern::Text {
            bytes: decoded,
            nocase,
            ascii: has_ascii || !has_wide,
            wide: has_wide,
        },
        tail,
    ))
}

fn parse_hex_pattern_prefix(rhs: &str) -> Result<(Pattern, &str), YaraError> {
    let close = rhs
        .find('}')
        .ok_or_else(|| YaraError::Syntax("unterminated hex pattern `{ ... }`".to_owned()))?;
    let inner = &rhs[1..close];

    let mut mask = Vec::new();
    for tok in inner.split_whitespace() {
        if tok == "??" || tok == "?" {
            mask.push(None);
        } else if tok.len() == 2 {
            let byte = u8::from_str_radix(tok, 16)
                .map_err(|_| YaraError::Syntax(format!("invalid hex byte `{tok}`")))?;
            mask.push(Some(byte));
        } else {
            return Err(YaraError::Syntax(format!(
                "unsupported hex token `{tok}` (use 2-digit hex or `??`)"
            )));
        }
    }
    if mask.is_empty() {
        return Err(YaraError::Syntax("empty hex pattern".to_owned()));
    }
    Ok((Pattern::Hex(mask), &rhs[close + 1..]))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    LParen,
    RParen,
    And,
    Or,
    Not,
    True,
    False,
    AnyOfThem,
    AllOfThem,
    AtLeastOfThem(usize),
    Ident(String),
}

fn tokenize_condition(src: &str) -> Result<Vec<Token>, YaraError> {
    let mut raw = Vec::new();
    for word in src.split_whitespace() {
        let mut start = 0usize;
        for (idx, ch) in word.char_indices() {
            if ch == '(' || ch == ')' {
                if idx > start {
                    raw.push(&word[start..idx]);
                }
                raw.push(&word[idx..=idx]);
                start = idx + 1;
            }
        }
        if start < word.len() {
            raw.push(&word[start..]);
        }
    }

    if raw.len() > MAX_CONDITION_TOKENS {
        return Err(YaraError::Syntax(
            "condition exceeds maximum token budget".to_owned(),
        ));
    }

    let mut tokens = Vec::new();
    let mut i = 0;
    while i < raw.len() {
        match raw[i] {
            "(" => tokens.push(Token::LParen),
            ")" => tokens.push(Token::RParen),
            "and" => tokens.push(Token::And),
            "or" => tokens.push(Token::Or),
            "not" => tokens.push(Token::Not),
            "true" => tokens.push(Token::True),
            "false" => tokens.push(Token::False),
            "any" if raw.get(i + 1..i + 3) == Some(["of", "them"].as_slice()) => {
                tokens.push(Token::AnyOfThem);
                i += 2;
            }
            "all" if raw.get(i + 1..i + 3) == Some(["of", "them"].as_slice()) => {
                tokens.push(Token::AllOfThem);
                i += 2;
            }
            num if raw.get(i + 1..i + 3) == Some(["of", "them"].as_slice()) => {
                let count = num.parse::<usize>().map_err(|_| {
                    YaraError::Syntax(format!("invalid `<N> of them` count `{num}`"))
                })?;
                if count == 0 {
                    return Err(YaraError::Syntax("`0 of them` is not permitted".to_owned()));
                }
                tokens.push(Token::AtLeastOfThem(count));
                i += 2;
            }
            ident if ident.starts_with('$') => {
                tokens.push(Token::Ident(ident.to_owned()));
            }
            other => {
                return Err(YaraError::Syntax(format!(
                    "unsupported condition token `{other}`"
                )));
            }
        }
        i += 1;
    }
    Ok(tokens)
}

fn parse_condition(src: &str) -> Result<Condition, YaraError> {
    let tokens = tokenize_condition(src)?;
    let mut pos = 0;
    let cond = parse_or(&tokens, &mut pos, 0)?;
    if pos != tokens.len() {
        return Err(YaraError::Syntax(
            "unexpected trailing tokens in condition".to_owned(),
        ));
    }
    Ok(cond)
}

fn parse_or(tokens: &[Token], pos: &mut usize, depth: usize) -> Result<Condition, YaraError> {
    if depth > MAX_CONDITION_DEPTH {
        return Err(YaraError::Syntax(
            "condition exceeds maximum nesting depth".to_owned(),
        ));
    }
    let mut lhs = parse_and(tokens, pos, depth + 1)?;
    while tokens.get(*pos) == Some(&Token::Or) {
        *pos += 1;
        let rhs = parse_and(tokens, pos, depth + 1)?;
        lhs = Condition::Or(Box::new(lhs), Box::new(rhs));
    }
    Ok(lhs)
}

fn parse_and(tokens: &[Token], pos: &mut usize, depth: usize) -> Result<Condition, YaraError> {
    if depth > MAX_CONDITION_DEPTH {
        return Err(YaraError::Syntax(
            "condition exceeds maximum nesting depth".to_owned(),
        ));
    }
    let mut lhs = parse_not(tokens, pos, depth + 1)?;
    while tokens.get(*pos) == Some(&Token::And) {
        *pos += 1;
        let rhs = parse_not(tokens, pos, depth + 1)?;
        lhs = Condition::And(Box::new(lhs), Box::new(rhs));
    }
    Ok(lhs)
}

fn parse_not(tokens: &[Token], pos: &mut usize, depth: usize) -> Result<Condition, YaraError> {
    if depth > MAX_CONDITION_DEPTH {
        return Err(YaraError::Syntax(
            "condition exceeds maximum nesting depth".to_owned(),
        ));
    }
    if tokens.get(*pos) == Some(&Token::Not) {
        *pos += 1;
        return Ok(Condition::Not(Box::new(parse_not(tokens, pos, depth + 1)?)));
    }
    parse_primary(tokens, pos, depth + 1)
}

fn parse_primary(tokens: &[Token], pos: &mut usize, depth: usize) -> Result<Condition, YaraError> {
    if depth > MAX_CONDITION_DEPTH {
        return Err(YaraError::Syntax(
            "condition exceeds maximum nesting depth".to_owned(),
        ));
    }
    let tok = tokens
        .get(*pos)
        .ok_or_else(|| YaraError::Syntax("unexpected end of condition".to_owned()))?;
    *pos += 1;
    match tok {
        Token::LParen => {
            let inner = parse_or(tokens, pos, depth + 1)?;
            if tokens.get(*pos) != Some(&Token::RParen) {
                return Err(YaraError::Syntax("missing closing `)`".to_owned()));
            }
            *pos += 1;
            Ok(inner)
        }
        Token::True => Ok(Condition::Bool(true)),
        Token::False => Ok(Condition::Bool(false)),
        Token::AnyOfThem => Ok(Condition::AnyOfThem),
        Token::AllOfThem => Ok(Condition::AllOfThem),
        Token::AtLeastOfThem(n) => Ok(Condition::AtLeastOfThem(*n)),
        Token::Ident(id) => Ok(Condition::Ident(id.clone())),
        other => Err(YaraError::Syntax(format!(
            "unexpected token `{other:?}` in condition"
        ))),
    }
}

fn contains_bytes(haystack: &[u8], needle: &[u8], nocase: bool) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    if nocase {
        haystack
            .windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle))
    } else {
        haystack.windows(needle.len()).any(|w| w == needle)
    }
}

fn to_utf16le(ascii: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ascii.len() * 2);
    for &b in ascii {
        out.push(b);
        out.push(0);
    }
    out
}

fn contains_hex_mask(haystack: &[u8], mask: &[Option<u8>]) -> bool {
    if mask.is_empty() || haystack.len() < mask.len() {
        return false;
    }
    haystack.windows(mask.len()).any(|window| {
        window
            .iter()
            .zip(mask.iter())
            .all(|(&byte, expected)| expected.is_none_or(|exp| byte == exp))
    })
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn matches_text_nocase_wide_and_hex_wildcard_rules() {
        let src = r#"
// Sample detection rule
rule SuspiciousDropper {
    meta:
        author = "OpenHATOS"
    strings:
        $a = "powershell -enc" nocase
        $b = { 7F 45 4C 46 ?? 01 }
        $w = "Invoke-WebRequest" wide
    condition:
        ($a and $b) or $w
}
"#;
        let rules = YaraRuleSet::from_source(src).expect("valid yara rules");
        assert_eq!(rules.len(), 1);

        let hit1 = b"\x7fELF\x02\x01payload PowerShell -Enc AAA";
        assert_eq!(
            rules.match_first(hit1).as_deref(),
            Some("YARA.SuspiciousDropper")
        );

        let hit2 = to_utf16le(b"Invoke-WebRequest");
        assert_eq!(
            rules.match_first(&hit2).as_deref(),
            Some("YARA.SuspiciousDropper")
        );

        assert!(rules.match_first(b"benign fedora document").is_none());
    }

    #[test]
    fn loads_directory_and_ignores_malformed_files_without_panicking() {
        let dir = tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("01_valid.yar"),
            r#"rule TestPayload { strings: $s = "evil-marker" condition: any of them }"#,
        )
        .expect("write valid");
        std::fs::write(dir.path().join("02_broken.yara"), "rule Broken { not valid")
            .expect("write broken");

        let rules = YaraRuleSet::load_from_dir(dir.path());
        assert_eq!(rules.len(), 1);
        assert_eq!(
            rules.match_first(b"xx evil-marker yy").as_deref(),
            Some("YARA.TestPayload")
        );
    }
}
