//! `.NET`/regexp2 regex compatibility tests (audit findings A1-A7).

use ua3f_rule::regex::{
    compile, compile_case_insensitive, compile_source, compile_with_backtrack_limit, replace_all,
    RegexError,
};

#[test]
fn dotnet_replacement_semantics_match_regexp2() {
    let regex = compile("(a)(b)").expect("regex");
    let expand = |replacement: &str| replace_all(&regex, "ab", replacement).expect("replace");
    assert_eq!(expand("$2$1"), "ba");
    assert_eq!(expand("$&"), "ab");
    assert_eq!(expand("$$&"), "$&");
    assert_eq!(expand("$+"), "b");
    // Invalid group references stay literal, like .NET.
    assert_eq!(expand("$5"), "$5");
    assert_eq!(expand("$10"), "$10");
    assert_eq!(expand("${5}"), "${5}");
    // Multi-digit references must not be parsed as `$1` + "0".
    assert_eq!(expand("$1x"), "ax");
    // Unknown undelimited names stay literal (bare `$name` never expands).
    assert_eq!(expand("$name"), "$name");
    // Prefix/suffix/whole-input substitutions.
    assert_eq!(expand("$`"), "");
    assert_eq!(expand("$'"), "");
    assert_eq!(expand("$_"), "ab");
}

#[test]
fn non_participating_groups_expand_to_empty() {
    let regex = compile("(a)(b)?").expect("regex");
    // Audit A1 table: existing but unmatched groups are empty, not literal.
    assert_eq!(replace_all(&regex, "a", "x$2y").expect("replace"), "xy");
    assert_eq!(replace_all(&regex, "a", "x${2}y").expect("replace"), "xy");
    // `$+` is the highest-numbered group, not the last matched group.
    assert_eq!(replace_all(&regex, "a", "$+").expect("replace"), "");
    assert_eq!(replace_all(&regex, "ab", "$+").expect("replace"), "b");

    // `$+` is group 0 when there are no explicit groups.
    let whole = compile("b").expect("regex");
    assert_eq!(
        replace_all(&whole, "abc", "x$+y").expect("replace"),
        "axbyc"
    );
}

#[test]
fn dotnet_named_group_replacement() {
    let regex = compile("(?<word>a+)").expect("regex");
    assert_eq!(
        replace_all(&regex, "aaa", "${word}!").expect("replace"),
        "aaa!"
    );
    // Bare `$word` is literal in regexp2; only `${word}` expands.
    assert_eq!(
        replace_all(&regex, "aaa", "$word!").expect("replace"),
        "$word!"
    );
    assert_eq!(
        replace_all(&regex, "aaa", "${missing}!").expect("replace"),
        "${missing}!"
    );

    // Named group that exists but did not participate expands to "".
    let optional = compile("(?<word>a)?").expect("regex");
    assert_eq!(
        replace_all(&optional, "", "x${word}y").expect("replace"),
        "xy"
    );
}

#[test]
fn empty_matches_after_non_empty_matches_are_emitted() {
    // Audit A2 table. The regex crate's captures_iter drops the adjacent
    // empty match at the end of the input; regexp2 emits it.
    let regex = compile("a*").expect("regex");
    assert_eq!(
        replace_all(&regex, "aa", "[$0]").expect("replace"),
        "[aa][]"
    );
    assert_eq!(
        replace_all(&regex, "ba", "[$0]").expect("replace"),
        "[]b[a][]"
    );

    let dollar = compile("$").expect("regex");
    assert_eq!(replace_all(&dollar, "a\n", "X").expect("replace"), "aX\nX");

    // Advancing after an empty match is by Unicode scalar, not by byte.
    assert_eq!(replace_all(&regex, "é", "[$0]").expect("replace"), "[]é[]");
}

#[test]
fn dotnet_dollar_and_uppercase_z_match_before_final_newline() {
    let anchor = compile("$").expect("regex");
    assert_eq!(replace_all(&anchor, "a\n", "X").expect("replace"), "aX\nX");
    // Only the *single* final newline is special; fancy-regex's \Z is not.
    assert_eq!(
        replace_all(&anchor, "a\n\n", "X").expect("replace"),
        "a\nX\nX"
    );
    assert_eq!(
        replace_all(&anchor, "a\r\n", "X").expect("replace"),
        "a\rX\nX"
    );
    assert_eq!(replace_all(&anchor, "a\nb", "X").expect("replace"), "a\nbX");
    assert_eq!(replace_all(&anchor, "", "X").expect("replace"), "X");

    let upper_z = compile(r"\Z").expect("regex");
    assert_eq!(replace_all(&upper_z, "a\n", "X").expect("replace"), "aX\nX");
    assert_eq!(
        replace_all(&upper_z, "a\n\n", "X").expect("replace"),
        "a\nX\nX"
    );

    let lower_z = compile(r"\z").expect("regex");
    assert_eq!(replace_all(&lower_z, "a\n", "X").expect("replace"), "a\nX");

    let foo = compile("foo$").expect("regex");
    assert_eq!(replace_all(&foo, "foo\n", "bar").expect("replace"), "bar\n");
    assert_eq!(
        replace_all(&foo, "foo\r\n", "bar").expect("replace"),
        "foo\r\n"
    );
    assert!(foo.is_match("foo\n").expect("match"));
}

#[test]
fn dotnet_dollar_translation_respects_scopes_and_escapes() {
    let multiline = compile("(?m)^foo$").expect("regex");
    assert_eq!(
        replace_all(&multiline, "x\nfoo\ny", "bar").expect("replace"),
        "x\nbar\ny"
    );

    // `(?-m)` turns the anchor back into a .NET end-of-input/final-newline `$`.
    let toggled = compile("(?m)(?-m)foo$").expect("regex");
    assert_eq!(
        replace_all(&toggled, "foo\n", "bar").expect("replace"),
        "bar\n"
    );

    let scoped = compile("(?m:^foo$)").expect("regex");
    assert_eq!(
        replace_all(&scoped, "x\nfoo\ny", "bar").expect("replace"),
        "x\nbar\ny"
    );

    // Escaped `$` is a literal and `$` in a character class is not an anchor.
    let escaped = compile(r"foo\$").expect("regex");
    assert!(escaped.is_match("foo$").expect("match"));
    let class = compile("[$]").expect("regex");
    assert_eq!(replace_all(&class, "$", "X").expect("replace"), "X");

    // `\\$` is a literal backslash followed by the anchor.
    let escaped_backslash = compile(r"\\$").expect("regex");
    assert_eq!(
        replace_all(&escaped_backslash, "x\\", "y").expect("replace"),
        "xy"
    );
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expected {
    Compiles,
    Rejected,
    Unsupported,
}

#[test]
fn compile_acceptance_table_matches_audit() {
    // Rows copied from /tmp/ua3f-audit/{go,rust}-regex-table.txt. `Rejected`
    // means regexp2 would reject the pattern too; `Unsupported` means regexp2
    // accepts it but this port deliberately refuses to run a different
    // interpretation. Additional .NET-only constructs are included at the end.
    let cases = [
        (r"\e", Expected::Compiles),
        (r"\x{41}", Expected::Compiles),
        (r"\u{41}", Expected::Rejected),
        (r"\p{Greek}+", Expected::Compiles),
        (r"\p{L}+", Expected::Compiles),
        (r"\p{IsGreek}+", Expected::Rejected),
        (r"\p{IsBasicLatin}+", Expected::Rejected),
        (r"\Qfoo\E", Expected::Rejected),
        (r"(?P<name>foo)", Expected::Rejected),
        (r"(?P=name)", Expected::Rejected),
        (r"a++", Expected::Rejected),
        (r"a*+", Expected::Rejected),
        (r"(?>a+)", Expected::Compiles),
        (r"(?<name>foo)", Expected::Compiles),
        (r"(?'name'foo)", Expected::Compiles),
        (r"\x41", Expected::Compiles),
        (r"\u0041", Expected::Compiles),
        (r"\0", Expected::Unsupported),
        (r"\cA", Expected::Unsupported),
        (r"\G", Expected::Compiles),
        (r"\A", Expected::Compiles),
        (r"\z", Expected::Compiles),
        (r"\Z", Expected::Compiles),
        (r"\R", Expected::Rejected),
        (r"[[:alpha:]]", Expected::Unsupported),
        (r"(?i:foo)", Expected::Compiles),
        (r"abc(?i)def", Expected::Compiles),
        (r"(?(1)a|b)", Expected::Rejected),
        (r"(?<open>a)+(?<-open>b)+", Expected::Unsupported),
        (r"(?#comment)foo", Expected::Compiles),
        (r"(?# a++ [$] )foo", Expected::Compiles),
        (r"(?n)(a)(b)", Expected::Unsupported),
        (r"[a-z-[aeiou]]", Expected::Unsupported),
        (r"(?<x>a)?(?(x)b|c)", Expected::Unsupported),
        // fancy-regex accepts these, regexp2 does not / means something else.
        (r"\U0041", Expected::Rejected),
        (r"\K", Expected::Rejected),
        (r"\h", Expected::Rejected),
        (r"\<name>", Expected::Unsupported),
        (r"\p{Alphabetic}", Expected::Rejected),
        (r"(?U)a+", Expected::Unsupported),
        (r"(?u)a", Expected::Compiles),
        (r"(?d)a", Expected::Unsupported),
    ];

    for (pattern, expected) in cases {
        let result = compile(pattern);
        let actual = match &result {
            Ok(_) => Expected::Compiles,
            Err(RegexError::Unsupported(_)) => Expected::Unsupported,
            Err(_) => Expected::Rejected,
        };
        assert_eq!(
            actual, expected,
            "pattern {pattern:?} classified as {actual:?}: {result:?}"
        );
    }
}

#[test]
fn ambiguous_dotnet_constructs_are_rejected_with_clear_errors() {
    let cases = [
        (r"[a-z-[aeiou]]", "class subtraction"),
        (r"[[:alpha:]]", "POSIX character classes"),
        (r"(?<x>a)?(?(x)b|c)", "conditional groups"),
        (r"(?<open>a)+(?<-open>b)+", "balancing groups"),
        (r"(?n)(a)(b)", "explicit-capture"),
    ];
    for (pattern, message_fragment) in cases {
        match compile(pattern) {
            Err(RegexError::Unsupported(message)) => assert!(
                message.contains(message_fragment),
                "pattern {pattern:?} error {message:?} does not mention {message_fragment:?}"
            ),
            other => panic!("pattern {pattern:?} should be unsupported, got {other:?}"),
        }
    }
}

#[test]
fn rust_only_class_set_operations_are_rejected() {
    // .NET treats these characters literally (or rejects the range), while
    // the Rust regex syntax inside a class interprets them as set operations.
    for pattern in [r"[a[b]]", r"[[a]]", r"[a&&b]", r"[&&]", r"[a~~b]", r"[~~]"] {
        match compile(pattern) {
            Err(RegexError::Unsupported(message)) => assert!(
                message.contains("character class") || message.contains("character-class"),
                "pattern {pattern:?} error {message:?} is not class-related"
            ),
            other => panic!("pattern {pattern:?} should be unsupported, got {other:?}"),
        }
    }
    match compile(r"[a--b]") {
        Err(RegexError::Compile(message)) => assert!(message.contains("reverse order")),
        other => panic!("[a--b] should be rejected, got {other:?}"),
    }
}

#[test]
fn regexp2_rejected_constructs_are_rejected() {
    for pattern in [
        r"\u{41}",
        r"\p{IsGreek}",
        r"\p{IsBasicLatin}",
        r"\p{Alphabetic}",
        r"a++",
        r"a*+",
        r"(?P<name>a)",
        r"(?P=name)",
        r"\U0041",
        r"\K",
        r"\h",
        r"\Qfoo\E",
    ] {
        match compile(pattern) {
            Err(RegexError::Compile(message)) => assert!(
                message.contains("pattern rejected"),
                "pattern {pattern:?} error is not a clear rejection: {message:?}"
            ),
            other => panic!("pattern {pattern:?} should be rejected, got {other:?}"),
        }
    }
}

#[test]
fn backtracking_limit_is_a_test_only_guard() {
    // Production compilation disables the limit (like regexp2's default of no
    // match timeout), so tests must opt into a bounded regex explicitly.
    let regex = compile_with_backtrack_limit(r"^(a+)+b\1", 1_000).expect("regex should compile");
    let text = format!("{}c", "a".repeat(20));
    let result = replace_all(&regex, &text, "x");
    assert!(result.is_err(), "expected a backtrack-limit error");

    // The production entry point compiles the same pattern without a bound.
    assert!(compile(r"^(a+)+b\1").is_ok());
}

#[test]
fn compiled_regex_keeps_the_configured_source() {
    // Go's regexp2.String() returns the exact compiler input, while
    // fancy-regex's as_str() would expose the translated `$`/`\Z` anchor.
    let regex = compile_source("^/old$").expect("regex");
    assert_eq!(regex.as_str(), "^/old$");
    assert_eq!(regex.inner().as_str(), "^/old(?=\\n?\\z)");

    let upper_z = compile_source(r"foo\Z").expect("regex");
    assert_eq!(upper_z.as_str(), r"foo\Z");
    assert_eq!(
        replace_all(&upper_z, "foo\n", "bar").expect("replace"),
        "bar\n"
    );

    // The translated behavior is still used for matching.
    assert!(regex.is_match("/old").expect("match"));
    assert!(regex.is_match("/old\n").expect("match"));
    assert!(!regex.is_match("/old2").expect("match"));
}

#[test]
fn case_insensitive_prefix_still_compiles_after_anchor_translation() {
    let regex = compile_case_insensitive(r"foo$").expect("regex");
    assert_eq!(regex.as_str(), "(?i)foo$");
    assert_eq!(
        replace_all(&regex, "FOO\n", "bar").expect("replace"),
        "bar\n"
    );
}

/// Audit A4: `regexp2` uses .NET case tables, while `fancy-regex` uses Unicode
/// simple folding. All five audit pairs currently differ, so this test is
/// ignored rather than encoding the wrong behavior. If the engine is ever
/// replaced, remove the `#[ignore]` and make it pass.
#[test]
#[ignore = "known divergence: fancy-regex Unicode simple folding vs .NET case tables (audit A4)"]
fn unicode_case_folding_matches_regexp2() {
    let cases = [
        (r"(?i)s", "ſ", false),
        (r"(?i)σ", "ς", false),
        (r"(?i)i", "İ", true),
        (r"(?i)İ", "i", true),
        (r"(?i)µ", "μ", false),
    ];
    for (pattern, text, expected) in cases {
        let regex = compile(pattern).expect("regex");
        assert_eq!(
            regex.is_match(text).expect("match"),
            expected,
            "pattern {pattern:?} on {text:?}"
        );
    }
}
