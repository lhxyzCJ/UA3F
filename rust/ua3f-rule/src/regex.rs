//! `.NET`-style regular expressions (port of the `regexp2` usage).
//!
//! `regexp2` implements .NET regex syntax: lookarounds, backreferences and
//! named groups, which the `regex` crate does not support. `fancy-regex`
//! covers those. Its replacement expansion follows the `regex` crate, which
//! differs from .NET/regexp2 for invalid group references, `$+`, `$&`, `$$`,
//! undelimited `$name` and multi-digit group numbers, so this module expands
//! replacements itself to match `regexp2.Regexp.Replace`.

use fancy_regex::{Captures, Regex};

pub use fancy_regex::Regex as CompiledRegex;

/// A regex that failed to compile or to run.
#[derive(Debug, thiserror::Error)]
pub enum RegexError {
    #[error("{0}")]
    Compile(String),
    #[error("{0}")]
    Replace(String),
}

/// Compiles a pattern with `regexp2.None` semantics.
pub fn compile(pattern: &str) -> Result<Regex, RegexError> {
    Regex::new(pattern).map_err(|error| RegexError::Compile(error.to_string()))
}

/// Compiles a pattern with the Go code's `(?i)` prefix (`header.ReplaceRegex`).
pub fn compile_case_insensitive(pattern: &str) -> Result<Regex, RegexError> {
    compile(&format!("(?i){pattern}"))
}

/// `regexp2.Regexp.Replace(value, replacement, -1, -1)`: replaces every match.
pub fn replace_all(
    regex: &Regex,
    text: &str,
    replacement: &str,
) -> Result<String, RegexError> {
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    for captures in regex.captures_iter(text) {
        let captures = captures.map_err(|error| RegexError::Replace(error.to_string()))?;
        let Some(whole) = captures.get(0) else {
            continue;
        };
        out.push_str(&text[last..whole.start()]);
        expand(&captures, text, whole.start(), whole.end(), replacement, &mut out);
        last = whole.end();
    }
    out.push_str(&text[last..]);
    Ok(out)
}

/// Expands one .NET replacement template for a single match.
fn expand(
    captures: &Captures<'_>,
    text: &str,
    start: usize,
    end: usize,
    replacement: &str,
    out: &mut String,
) {
    let chars: Vec<char> = replacement.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch != '$' {
            out.push(ch);
            i += 1;
            continue;
        }
        let Some(&next) = chars.get(i + 1) else {
            out.push('$');
            break;
        };
        match next {
            '$' => {
                out.push('$');
                i += 2;
            }
            '&' => {
                out.push_str(&text[start..end]);
                i += 2;
            }
            '`' => {
                out.push_str(&text[..start]);
                i += 2;
            }
            '\'' => {
                out.push_str(&text[end..]);
                i += 2;
            }
            '_' => {
                out.push_str(text);
                i += 2;
            }
            '+' => {
                // Last captured group (highest-numbered group that matched).
                let mut last_match = None;
                for index in 0..captures.len() {
                    if let Some(matched) = captures.get(index) {
                        last_match = Some(matched);
                    }
                }
                if let Some(matched) = last_match {
                    out.push_str(matched.as_str());
                }
                i += 2;
            }
            '{' => {
                // ${name} or ${number}
                let mut j = i + 2;
                let mut name = String::new();
                while j < chars.len() && chars[j] != '}' {
                    name.push(chars[j]);
                    j += 1;
                }
                if j < chars.len() && !name.is_empty() {
                    if let Some(value) = lookup_group(captures, &name) {
                        out.push_str(value);
                    } else {
                        // Unknown group: .NET keeps the text literal.
                        out.push_str("${");
                        out.push_str(&name);
                        out.push('}');
                    }
                    i = j + 1;
                } else {
                    out.push('$');
                    i += 1;
                }
            }
            digit if digit.is_ascii_digit() => {
                // Longest digit run: `$10` is group 10, not `$1` + "0".
                let mut j = i + 1;
                let mut number = String::new();
                while j < chars.len() && chars[j].is_ascii_digit() {
                    number.push(chars[j]);
                    j += 1;
                }
                if let Some(value) = lookup_group(captures, &number) {
                    out.push_str(value);
                } else {
                    out.push('$');
                    out.push_str(&number);
                }
                i = j;
            }
            name_start if name_start.is_ascii_alphabetic() || name_start == '_' => {
                // Undelimited `$name`; .NET keeps it literal when the group
                // does not exist.
                let mut j = i + 1;
                let mut name = String::new();
                while j < chars.len()
                    && (chars[j].is_ascii_alphanumeric() || chars[j] == '_')
                {
                    name.push(chars[j]);
                    j += 1;
                }
                if let Some(value) = lookup_group(captures, &name) {
                    out.push_str(value);
                    i = j;
                } else {
                    out.push('$');
                    i += 1;
                }
            }
            _ => {
                out.push('$');
                i += 1;
            }
        }
    }
}

fn lookup_group<'a>(captures: &'a Captures<'a>, name: &str) -> Option<&'a str> {
    if let Ok(index) = name.parse::<usize>() {
        return captures.get(index).map(|matched| matched.as_str());
    }
    captures.name(name).map(|matched| matched.as_str())
}
