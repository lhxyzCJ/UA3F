//! `.NET`-style regular expressions (port of the `regexp2` usage).
//!
//! `regexp2` implements .NET regex syntax: lookarounds, backreferences and
//! named groups, which the `regex` crate does not support. `fancy-regex`
//! covers those, and its replacement expansion is the `regex` crate's
//! (`$1`, `${name}`, `$$`), which matches .NET's for the common forms. The one
//! spelling the Go configuration may use is `$&` (the whole match), which is
//! translated to `$0`.

use fancy_regex::Regex;

pub use fancy_regex::Regex as CompiledRegex;

/// A regex that failed to compile.
#[derive(Debug, thiserror::Error)]
pub enum RegexError {
    #[error("{0}")]
    Compile(String),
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
pub fn replace_all(regex: &Regex, text: &str, replacement: &str) -> String {
    let replacement = translate_replacement(replacement);
    regex.replace_all(text, replacement.as_str()).into_owned()
}

/// Translates .NET replacement syntax to the `regex` crate's.
fn translate_replacement(replacement: &str) -> String {
    replacement.replace("$&", "$0")
}
