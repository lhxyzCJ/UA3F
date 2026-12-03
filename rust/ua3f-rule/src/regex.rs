//! `.NET`-style regular expressions (port of the `regexp2` usage).
//!
//! `regexp2` implements .NET regex syntax: lookarounds, backreferences and
//! named groups, which the `regex` crate does not support. `fancy-regex`
//! covers those, but several details differ from `regexp2`:
//!
//! - Replacement expansion follows the `regex` crate, which differs from
//!   .NET/regexp2 for non-participating groups, `$+`, `$&`, `$$`, `$name`
//!   and multi-digit group numbers. [`replace_all`] expands replacements
//!   itself to match `regexp2.Regexp.Replace`.
//! - `fancy-regex`'s `$` is the absolute end of input, while .NET's `$`
//!   (without multiline) also matches before a single final `\n`. Patterns
//!   are translated before compilation; see [`translate_dotnet_anchors`].
//! - `fancy-regex` accepts some PCRE/Python constructs that `regexp2` rejects
//!   (`\u{41}`, `\p{IsGreek}`, possessive quantifiers, `(?P<...>`). It also
//!   misparses .NET class subtraction, conditionals and POSIX classes.
//!   [`validate_pattern`] rejects those instead of silently matching
//!   differently.
//! - Unicode case folding is not identical (audit A4); this remains a
//!   documented divergence, covered by an ignored differential test.
//!
//! [`fancy_regex::Regex::as_str`] returns the translated pattern when
//! `$`/`\Z` anchors were rewritten. [`CompiledRegex`] keeps the source pattern
//! alongside the compiled regex so rule JSON and logs report exactly what
//! `regexp2.Regexp.String()` reports in Go.

use std::ops::Deref;

use fancy_regex::{Captures, Regex, RegexBuilder};

/// A compiled regex together with the exact pattern it was compiled from.
///
/// `CompiledRegex::as_str` returns the configured source rather than
/// `fancy_regex`'s anchor-translated form, matching
/// `regexp2.Regexp.String()`. It dereferences to [`Regex`], so matching and
/// replacement helpers accept it unchanged.
#[derive(Debug)]
pub struct CompiledRegex {
    inner: Regex,
    source: String,
}

impl CompiledRegex {
    /// The exact compiler input, including the `(?i)` prefix Go adds for
    /// case-insensitive rules.
    pub fn as_str(&self) -> &str {
        &self.source
    }

    /// The underlying compiled regex.
    pub fn inner(&self) -> &Regex {
        &self.inner
    }
}

impl Deref for CompiledRegex {
    type Target = Regex;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

/// A regex that failed to compile or to run.
#[derive(Debug, thiserror::Error)]
pub enum RegexError {
    #[error("{0}")]
    Compile(String),
    /// A pattern that `regexp2` may accept but this port deliberately does
    /// not run, because `fancy-regex` would interpret it differently.
    #[error("unsupported .NET regex construct: {0}")]
    Unsupported(String),
    #[error("{0}")]
    Replace(String),
}

/// Compiles a pattern with `regexp2.None` semantics.
///
/// Like `regexp2` compiled without a match timeout, the backtracking limit is
/// effectively disabled (`usize::MAX`) so that patterns that eventually match
/// in Go are not turned into matches errors. A bounded variant is available
/// for tests via [`compile_with_backtrack_limit`].
pub fn compile(pattern: &str) -> Result<Regex, RegexError> {
    compile_with_backtrack_limit(pattern, usize::MAX)
}

/// Compiles a pattern with an explicit `fancy-regex` backtracking limit.
///
/// Production callers use [`compile`] (`usize::MAX`). Tests use a small limit
/// so catastrophic patterns fail fast instead of hanging the test run.
pub fn compile_with_backtrack_limit(pattern: &str, limit: usize) -> Result<Regex, RegexError> {
    validate_pattern(pattern)?;
    let translated = translate_dotnet_anchors(pattern);
    let mut builder = RegexBuilder::new(&translated);
    builder.backtrack_limit(limit);
    builder
        .build()
        .map_err(|error| RegexError::Compile(error.to_string()))
}

/// Compiles a pattern and retains the configured source for JSON/logging.
///
/// Matching behavior is identical to [`compile`]; unlike the raw
/// [`fancy_regex::Regex`], [`CompiledRegex::as_str`] reports the untranslated
/// pattern (audit R5).
pub fn compile_source(pattern: &str) -> Result<CompiledRegex, RegexError> {
    let inner = compile(pattern)?;
    Ok(CompiledRegex {
        inner,
        source: pattern.to_string(),
    })
}

/// Compiles a pattern with the Go code's `(?i)` prefix (`header.ReplaceRegex`).
///
/// As in Go, the reported source includes that prefix:
/// `compile_case_insensitive("^/old$").as_str()` is `(?i)^/old$`.
pub fn compile_case_insensitive(pattern: &str) -> Result<CompiledRegex, RegexError> {
    let source = format!("(?i){pattern}");
    let inner = compile(&source)?;
    Ok(CompiledRegex { inner, source })
}

/// `regexp2.Regexp.Replace(value, replacement, -1, -1)`: replaces every match.
///
/// This mirrors `regexp2`'s forward replacement loop, including empty matches
/// adjacent to a previous non-empty match and the final empty match at the end
/// of the input. The `regex` crate's `captures_iter` deliberately skips those,
/// so it must not be used here.
pub fn replace_all(regex: &Regex, text: &str, replacement: &str) -> Result<String, RegexError> {
    let mut out = String::with_capacity(text.len());
    let mut last_end = 0;
    let mut search_start = 0;

    loop {
        let captures = match regex.captures_from_pos(text, search_start) {
            Ok(Some(captures)) => captures,
            Ok(None) => break,
            Err(error) => return Err(RegexError::Replace(error.to_string())),
        };
        let Some(whole) = captures.get(0) else {
            break;
        };
        let (start, end) = (whole.start(), whole.end());
        if start < last_end {
            return Err(RegexError::Replace(
                "regex match moved before the previous match end".to_string(),
            ));
        }
        if start != last_end {
            out.push_str(&text[last_end..start]);
        }
        last_end = end;

        expand(regex, &captures, text, start, end, replacement, &mut out);

        if start == end {
            // `FindNextMatch` advances one rune after an empty match and stops
            // at the end of the input.
            if end == text.len() {
                break;
            }
            let advance = text[end..].chars().next().map_or(0, char::len_utf8);
            search_start = end + advance;
        } else {
            search_start = end;
        }
    }

    out.push_str(&text[last_end..]);
    Ok(out)
}

/// Expands one .NET replacement template for a single match.
fn expand(
    regex: &Regex,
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
                // .NET substitutes the highest-numbered capture group, even
                // when it did not participate in this match.
                let index = regex.captures_len().saturating_sub(1);
                if let Some(matched) = captures.get(index) {
                    out.push_str(matched.as_str());
                }
                i += 2;
            }
            '{' => {
                // `${name}` or `${number}`.
                let mut j = i + 2;
                let mut name = String::new();
                while j < chars.len() && chars[j] != '}' {
                    name.push(chars[j]);
                    j += 1;
                }
                if j < chars.len() && !name.is_empty() {
                    if let Some(index) = capture_index(regex, &name) {
                        if let Some(matched) = captures.get(index) {
                            out.push_str(matched.as_str());
                        }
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
                match number.parse::<usize>() {
                    Ok(index) if index < regex.captures_len() => {
                        if let Some(matched) = captures.get(index) {
                            out.push_str(matched.as_str());
                        }
                    }
                    // Out-of-range/overflowing numbers stay literal.
                    _ => {
                        out.push('$');
                        out.push_str(&number);
                    }
                }
                i = j;
            }
            _ => {
                // Bare `$name` is literal in .NET; only `${name}` expands.
                out.push('$');
                i += 1;
            }
        }
    }
}

fn capture_index(regex: &Regex, name: &str) -> Option<usize> {
    if let Ok(index) = name.parse::<usize>() {
        return (index < regex.captures_len()).then_some(index);
    }
    regex
        .capture_names()
        .position(|candidate| candidate == Some(name))
}

const DOTNET_END: &str = "(?=\\n?\\z)";

/// Translates .NET `$`/`\Z` anchors to an equivalent `fancy-regex` assertion.
///
/// .NET's non-multiline `$` and `\Z` match at the end of input or immediately
/// before a single final `\n`; `fancy-regex`'s `$` only matches at the absolute
/// end and its `\Z` is `(?=\n*$)`, which also matches before multiple trailing
/// newlines. `(?=\n?\z)` has the .NET behavior.
///
/// Inline `(?m)`/`(?-m)` and scoped `(?m:...)` flags are tracked so `$` inside
/// a multiline scope is left untouched. Escapes and character classes are
/// skipped. This is a syntactic translation, not a full regexp2 parser.
fn translate_dotnet_anchors(pattern: &str) -> String {
    let chars: Vec<char> = pattern.chars().collect();
    let mut out = String::with_capacity(pattern.len());
    let mut i = 0;
    let mut in_class = false;
    let mut class_first = false;
    let mut class_can_negate = false;
    let mut multiline = false;
    let mut stack: Vec<bool> = Vec::new();

    while i < chars.len() {
        let ch = chars[i];
        if in_class {
            match ch {
                '\\' => {
                    out.push('\\');
                    if let Some(&next) = chars.get(i + 1) {
                        out.push(next);
                        i += 2;
                    } else {
                        i += 1;
                    }
                    class_first = false;
                    class_can_negate = false;
                }
                ']' if class_first => {
                    out.push(']');
                    class_first = false;
                    class_can_negate = false;
                    i += 1;
                }
                ']' => {
                    out.push(']');
                    in_class = false;
                    i += 1;
                }
                '^' if class_can_negate => {
                    out.push('^');
                    class_can_negate = false;
                    i += 1;
                }
                _ => {
                    out.push(ch);
                    class_first = false;
                    class_can_negate = false;
                    i += 1;
                }
            }
            continue;
        }

        match ch {
            '\\' => match chars.get(i + 1) {
                Some('Z') => {
                    out.push_str(DOTNET_END);
                    i += 2;
                }
                Some(&next) => {
                    out.push('\\');
                    out.push(next);
                    i += 2;
                }
                None => {
                    out.push('\\');
                    i += 1;
                }
            },
            '[' => {
                out.push('[');
                in_class = true;
                class_first = true;
                class_can_negate = true;
                i += 1;
            }
            '$' if !multiline => {
                out.push_str(DOTNET_END);
                i += 1;
            }
            '(' => {
                if chars.get(i + 1) == Some(&'?') && chars.get(i + 2) == Some(&'#') {
                    // `(?#comment)`: no anchors or option scopes inside.
                    while i < chars.len() {
                        let comment_char = chars[i];
                        out.push(comment_char);
                        i += 1;
                        if comment_char == ')' {
                            break;
                        }
                    }
                } else if let Some((end, flags, terminator)) = inline_flags(&chars, i) {
                    if terminator == ')' {
                        apply_multiline(&flags, &mut multiline);
                    } else {
                        stack.push(multiline);
                        apply_multiline(&flags, &mut multiline);
                    }
                    for &flag_char in &chars[i..=end] {
                        out.push(flag_char);
                    }
                    i = end + 1;
                } else {
                    stack.push(multiline);
                    out.push('(');
                    i += 1;
                }
            }
            ')' => {
                out.push(')');
                if let Some(previous) = stack.pop() {
                    multiline = previous;
                }
                i += 1;
            }
            _ => {
                out.push(ch);
                i += 1;
            }
        }
    }

    out
}

fn apply_multiline(flags: &str, multiline: &mut bool) {
    let mut enable = true;
    for flag in flags.chars() {
        match flag {
            '-' => enable = false,
            '+' => enable = true,
            'm' => *multiline = enable,
            _ => {}
        }
    }
}

/// Returns `(end_index, flags, terminator)` when `open` starts an inline
/// option clause such as `(?im)`, `(?-m)`, `(?n)` or `(?m:...)`.
fn inline_flags(chars: &[char], open: usize) -> Option<(usize, String, char)> {
    if chars.get(open) != Some(&'(') || chars.get(open + 1) != Some(&'?') {
        return None;
    }
    let start = open + 2;
    let mut end = start;
    while let Some(&flag) = chars.get(end) {
        if matches!(
            flag,
            'i' | 'm' | 'n' | 's' | 'x' | 'd' | 'u' | 'U' | '-' | '+'
        ) {
            end += 1;
        } else {
            break;
        }
    }
    let terminator = *chars.get(end)?;
    if end == start || !matches!(terminator, ')' | ':') {
        return None;
    }
    Some((end, chars[start..end].iter().collect(), terminator))
}

fn validate_pattern(pattern: &str) -> Result<(), RegexError> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut i = 0;
    let mut in_class = false;
    let mut class_first = false;
    let mut class_can_negate = false;

    while i < chars.len() {
        let ch = chars[i];
        if in_class {
            match ch {
                '\\' => {
                    let Some(&escaped) = chars.get(i + 1) else {
                        return Err(invalid("trailing backslash in character class"));
                    };
                    match escaped {
                        '0'..='7' => {
                            return Err(unsupported(
                                "octal escapes inside character classes are not implemented",
                            ));
                        }
                        'c' => {
                            return Err(unsupported("\\c control-character escapes"));
                        }
                        'u' if chars.get(i + 2) == Some(&'{') => {
                            return Err(invalid("\\u{...} is not .NET/regexp2 syntax"));
                        }
                        'U' => return Err(invalid("\\U escapes are not .NET/regexp2 syntax")),
                        'A' | 'B' | 'G' | 'K' | 'Z' | 'z' | 'k' | '<' | '>' => {
                            return Err(invalid(
                                "this assertion is not valid in .NET character classes",
                            ));
                        }
                        'N' | 'L' | 'l' | 'E' | 'Q' | 'R' | 'h' | 'H' => {
                            return Err(invalid("unrecognized .NET escape sequence"));
                        }
                        'p' | 'P' => {
                            i = validate_unicode_property(&chars, i)?;
                            class_first = false;
                            class_can_negate = false;
                            continue;
                        }
                        _ => {}
                    }
                    i += 2;
                    class_first = false;
                    class_can_negate = false;
                }
                '[' if looks_like_posix_class(&chars, i) => {
                    return Err(unsupported(
                        "POSIX character classes such as [[:alpha:]] have different .NET semantics",
                    ));
                }
                '[' => {
                    return Err(unsupported(
                        "nested character classes have different .NET semantics",
                    ));
                }
                '-' if chars.get(i + 1) == Some(&'[') => {
                    return Err(unsupported(
                        ".NET character class subtraction [a-z-[aeiou]] is not implemented",
                    ));
                }
                '-' if chars.get(i + 1) == Some(&'-') => {
                    return Err(invalid(
                        "range in reverse order (Rust class difference) is not .NET/regexp2 syntax",
                    ));
                }
                '&' if chars.get(i + 1) == Some(&'&') => {
                    return Err(unsupported(
                        "Rust character-class intersection [a&&b] is not .NET/regexp2 syntax",
                    ));
                }
                '~' if chars.get(i + 1) == Some(&'~') => {
                    return Err(unsupported(
                        "Rust character-class symmetric difference [a~~b] is not .NET/regexp2 syntax",
                    ));
                }
                ']' if class_first => {
                    i += 1;
                    class_first = false;
                    class_can_negate = false;
                }
                ']' => {
                    i += 1;
                    in_class = false;
                    class_first = false;
                    class_can_negate = false;
                }
                '^' if class_can_negate => {
                    i += 1;
                    class_can_negate = false;
                }
                _ => {
                    i += 1;
                    class_first = false;
                    class_can_negate = false;
                }
            }
            continue;
        }

        match ch {
            '\\' => {
                let Some(&escaped) = chars.get(i + 1) else {
                    return Err(invalid("trailing backslash"));
                };
                match escaped {
                    'u' if chars.get(i + 2) == Some(&'{') => {
                        return Err(invalid("\\u{...} is not .NET/regexp2 syntax"));
                    }
                    'U' => return Err(invalid("\\U escapes are not .NET/regexp2 syntax")),
                    'K' | 'N' | 'L' | 'l' | 'E' | 'Q' | 'R' | 'g' | 'O' | 'h' | 'H' => {
                        return Err(invalid("unrecognized .NET escape sequence"));
                    }
                    '<' | '>' => {
                        return Err(unsupported(
                            "\\<name>/\\<n> backreferences and \\< / \\> literals have different fancy-regex semantics",
                        ));
                    }
                    'p' | 'P' => {
                        i = validate_unicode_property(&chars, i)?;
                        continue;
                    }
                    '0' => {
                        return Err(unsupported(
                            "\\0/octal escapes are not implemented (Go accepts them)",
                        ));
                    }
                    'c' => {
                        return Err(unsupported("\\c control-character escapes"));
                    }
                    _ => {}
                }
                i += 2;
            }
            '[' => {
                i += 1;
                in_class = true;
                class_first = true;
                class_can_negate = true;
            }
            '(' => {
                if chars.get(i + 1) == Some(&'?') && chars.get(i + 2) == Some(&'#') {
                    // `(?#comment)`: contents are not regex syntax.
                    i += 3;
                    while i < chars.len() && chars[i] != ')' {
                        i += 1;
                    }
                    if i < chars.len() {
                        i += 1;
                    }
                    continue;
                }
                validate_group_prefix(&chars, i)?;
                // Skip the `?` of a `(?...)` group so it is not mistaken for
                // a quantifier on the following character.
                i += if chars.get(i + 1) == Some(&'?') { 2 } else { 1 };
            }
            '*' | '+' | '?' => {
                if chars.get(i + 1) == Some(&'+') {
                    return Err(invalid(
                        "possessive quantifiers are not .NET/regexp2 syntax",
                    ));
                }
                i += 1;
            }
            '{' => {
                if let Some(end) = counted_quantifier_end(&chars, i) {
                    if chars.get(end + 1) == Some(&'+') {
                        return Err(invalid(
                            "possessive quantifiers are not .NET/regexp2 syntax",
                        ));
                    }
                    i = end + 1;
                } else {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }

    Ok(())
}

fn validate_group_prefix(chars: &[char], open: usize) -> Result<(), RegexError> {
    if chars.get(open + 1) != Some(&'?') {
        return Ok(());
    }

    match chars.get(open + 2) {
        Some('P') => {
            return Err(invalid(
                "(?P<...>)/(?P=...) Python group syntax is not .NET/regexp2 syntax",
            ));
        }
        Some('(') => {
            return match chars.get(open + 3) {
                Some(condition) if condition.is_ascii_digit() => Err(invalid(
                    "numeric conditional groups are not .NET/regexp2 syntax",
                )),
                _ => Err(unsupported(
                    "conditional groups (?(name)...|...) have different semantics",
                )),
            };
        }
        Some('&') => {
            return Err(invalid("subroutine calls are not .NET/regexp2 syntax"));
        }
        Some('R') => {
            return Err(invalid("recursion is not .NET/regexp2 syntax"));
        }
        Some(digit) if digit.is_ascii_digit() => {
            return Err(invalid(
                "numeric subroutine calls are not .NET/regexp2 syntax",
            ));
        }
        Some('<') => match chars.get(open + 3) {
            Some('=') | Some('!') => {}
            Some('-') => return Err(unsupported(".NET balancing groups are not implemented")),
            _ => {
                if let Some(end) = find_char(chars, open + 3, '>') {
                    if chars[open + 3..end].contains(&'-') {
                        return Err(unsupported(".NET balancing groups are not implemented"));
                    }
                }
            }
        },
        Some('\'') => {
            if let Some(end) = find_char(chars, open + 3, '\'') {
                if chars[open + 3..end].contains(&'-') {
                    return Err(unsupported(".NET balancing groups are not implemented"));
                }
            }
        }
        _ => {}
    }

    if let Some((_, flags, _)) = inline_flags(chars, open) {
        if flags.contains('n') {
            return Err(unsupported(
                "the (?n) explicit-capture option is not implementable in fancy-regex",
            ));
        }
        if flags.contains('d') {
            return Err(unsupported(
                "the (?d) debug option is accepted by regexp2 but unsupported here",
            ));
        }
        if flags.contains('U') {
            return Err(unsupported(
                "uppercase (?U) means Unicode in regexp2 but swap-greed in fancy-regex",
            ));
        }
    }

    Ok(())
}

fn validate_unicode_property(chars: &[char], slash: usize) -> Result<usize, RegexError> {
    if chars.get(slash + 2) != Some(&'{') {
        return Ok(slash + 2);
    }
    let mut end = slash + 3;
    while end < chars.len() && chars[end] != '}' {
        end += 1;
    }
    if end == chars.len() {
        // Unterminated: let fancy-regex report the syntax error.
        return Ok(end);
    }
    let name: String = chars[slash + 3..end].iter().collect();
    if !is_go_unicode_property(&name) {
        return Err(invalid(format!(
            "regexp2 rejects unicode property \\p{{{name}}}"
        )));
    }
    Ok(end + 1)
}

fn is_go_unicode_property(name: &str) -> bool {
    GO_UNICODE_PROPERTIES
        .split_ascii_whitespace()
        .any(|property| property == name)
}

fn looks_like_posix_class(chars: &[char], bracket: usize) -> bool {
    let mut i = bracket + 1;
    if chars.get(i) != Some(&':') {
        return false;
    }
    i += 1;
    if chars.get(i) == Some(&'^') {
        i += 1;
    }
    let start = i;
    while matches!(chars.get(i), Some(character) if character.is_ascii_alphabetic()) {
        i += 1;
    }
    i > start && chars.get(i) == Some(&':') && chars.get(i + 1) == Some(&']')
}

fn counted_quantifier_end(chars: &[char], open: usize) -> Option<usize> {
    let mut i = open + 1;
    let minimum_start = i;
    while matches!(chars.get(i), Some(character) if character.is_ascii_digit()) {
        i += 1;
    }
    if i == minimum_start {
        return None;
    }
    if chars.get(i) == Some(&',') {
        i += 1;
        while matches!(chars.get(i), Some(character) if character.is_ascii_digit()) {
            i += 1;
        }
    }
    (chars.get(i) == Some(&'}')).then_some(i)
}

fn find_char(chars: &[char], start: usize, needle: char) -> Option<usize> {
    let mut i = start;
    while i < chars.len() {
        if chars[i] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn invalid(reason: impl Into<String>) -> RegexError {
    RegexError::Compile(format!("pattern rejected: {}", reason.into()))
}

fn unsupported(reason: impl Into<String>) -> RegexError {
    RegexError::Unsupported(reason.into())
}

/// Keys of Go's `unicode.Scripts`, `unicode.Categories` and
/// `unicode.Properties` maps, which is what `regexp2` accepts in `\p{...}`
/// (`syntax.isValidUnicodeCat`). `fancy-regex` accepts a much larger set of
/// Unicode properties, so this list keeps property validation aligned with Go.
/// Regenerate it when the Go version used by the reference implementation
/// changes.
const GO_UNICODE_PROPERTIES: &str = "\
ASCII_Hex_Digit Adlam Ahom Anatolian_Hieroglyphs Arabic Armenian Avestan Balinese Bamum
Bassa_Vah Batak Bengali Bhaiksuki Bidi_Control Bopomofo Brahmi Braille Buginese Buhid C
Canadian_Aboriginal Carian Caucasian_Albanian Cc Cf Chakma Cham Cherokee Chorasmian Cn Co
Common Coptic Cs Cuneiform Cypriot Cypro_Minoan Cyrillic Dash Deprecated Deseret Devanagari
Diacritic Dives_Akuru Dogra Duployan Egyptian_Hieroglyphs Elbasan Elymaic Ethiopic Extender
Georgian Glagolitic Gothic Grantha Greek Gujarati Gunjala_Gondi Gurmukhi Han Hangul
Hanifi_Rohingya Hanunoo Hatran Hebrew Hex_Digit Hiragana Hyphen IDS_Binary_Operator
IDS_Trinary_Operator Ideographic Imperial_Aramaic Inherited Inscriptional_Pahlavi
Inscriptional_Parthian Javanese Join_Control Kaithi Kannada Katakana Kawi Kayah_Li
Kharoshthi Khitan_Small_Script Khmer Khojki Khudawadi L LC Lao Latin Lepcha Limbu Linear_A
Linear_B Lisu Ll Lm Lo Logical_Order_Exception Lt Lu Lycian Lydian M Mahajani Makasar
Malayalam Mandaic Manichaean Marchen Masaram_Gondi Mc Me Medefaidrin Meetei_Mayek
Mende_Kikakui Meroitic_Cursive Meroitic_Hieroglyphs Miao Mn Modi Mongolian Mro Multani
Myanmar N Nabataean Nag_Mundari Nandinagari Nd New_Tai_Lue Newa Nko Nl No
Noncharacter_Code_Point Nushu Nyiakeng_Puachue_Hmong Ogham Ol_Chiki Old_Hungarian Old_Italic
Old_North_Arabian Old_Permic Old_Persian Old_Sogdian Old_South_Arabian Old_Turkic Old_Uyghur
Oriya Osage Osmanya Other_Alphabetic Other_Default_Ignorable_Code_Point
Other_Grapheme_Extend Other_ID_Continue Other_ID_Start Other_Lowercase Other_Math
Other_Uppercase P Pahawh_Hmong Palmyrene Pattern_Syntax Pattern_White_Space Pau_Cin_Hau Pc
Pd Pe Pf Phags_Pa Phoenician Pi Po Prepended_Concatenation_Mark Ps Psalter_Pahlavi
Quotation_Mark Radical Regional_Indicator Rejang Runic S STerm Samaritan Saurashtra Sc
Sentence_Terminal Sharada Shavian Siddham SignWriting Sinhala Sk Sm So Soft_Dotted Sogdian
Sora_Sompeng Soyombo Sundanese Syloti_Nagri Syriac Tagalog Tagbanwa Tai_Le Tai_Tham Tai_Viet
Takri Tamil Tangsa Tangut Telugu Terminal_Punctuation Thaana Thai Tibetan Tifinagh Tirhuta
Toto Ugaritic Unified_Ideograph Vai Variation_Selector Vithkuqi Wancho Warang_Citi
White_Space Yezidi Yi Z Zanabazar_Square Zl Zp Zs";
