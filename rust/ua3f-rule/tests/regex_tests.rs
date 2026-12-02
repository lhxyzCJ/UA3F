//! `.NET`/regexp2 replacement-expansion tests (review finding R2/R3).

use ua3f_rule::regex::{compile, replace_all};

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
    // Unknown undelimited names stay literal.
    assert_eq!(expand("$name"), "$name");
    // Prefix/suffix/whole-input substitutions.
    assert_eq!(expand("$`"), "");
    assert_eq!(expand("$'"), "");
    assert_eq!(expand("$_"), "ab");
}

#[test]
fn dotnet_named_group_replacement() {
    let regex = compile("(?<word>a+)").expect("regex");
    assert_eq!(
        replace_all(&regex, "aaa", "${word}!").expect("replace"),
        "aaa!"
    );
    assert_eq!(
        replace_all(&regex, "aaa", "$word!").expect("replace"),
        "aaa!"
    );
}

#[test]
fn replacement_runtime_errors_are_returned_not_panicked() {
    // A catastrophic-backtracking pattern makes fancy-regex return an error;
    // the Go code logs it and falls back, so the port must not panic.
    let regex = compile(r"^(a+)+b\1").expect("regex");
    let text = format!("{}c", "a".repeat(20));
    let result = replace_all(&regex, &text, "x");
    assert!(result.is_err(), "expected a backtrack-limit error");
}
