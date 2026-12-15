use super::*;

/// RFC 8785 Appendix B: IEEE 754 bit patterns -> expected ECMAScript strings.
const NUMBER_VECTORS: [(u64, &str); 24] = [
    (0x0000000000000000, "0"),
    (0x8000000000000000, "0"),
    (0x0000000000000001, "5e-324"),
    (0x8000000000000001, "-5e-324"),
    (0x7fefffffffffffff, "1.7976931348623157e+308"),
    (0xffefffffffffffff, "-1.7976931348623157e+308"),
    (0x4340000000000000, "9007199254740992"),
    (0xc340000000000000, "-9007199254740992"),
    (0x4430000000000000, "295147905179352830000"),
    (0x44b52d02c7e14af5, "9.999999999999997e+22"),
    (0x44b52d02c7e14af6, "1e+23"),
    (0x44b52d02c7e14af7, "1.0000000000000001e+23"),
    (0x444b1ae4d6e2ef4e, "999999999999999700000"),
    (0x444b1ae4d6e2ef4f, "999999999999999900000"),
    (0x444b1ae4d6e2ef50, "1e+21"),
    (0x3eb0c6f7a0b5ed8c, "9.999999999999997e-7"),
    (0x3eb0c6f7a0b5ed8d, "0.000001"),
    (0x41b3de4355555553, "333333333.3333332"),
    (0x41b3de4355555554, "333333333.33333325"),
    (0x41b3de4355555555, "333333333.3333333"),
    (0x41b3de4355555556, "333333333.3333334"),
    (0x41b3de4355555557, "333333333.33333343"),
    (0xbecbf647612f3696, "-0.0000033333333333333333"),
    (0x43143ff3c1cb0959, "1424953923781206.2"),
];

#[test]
fn rfc8785_number_vectors() {
    for (bits, expected) in NUMBER_VECTORS {
        let v = f64::from_bits(bits);
        assert_eq!(number_to_string(v), expected, "bits {bits:#018x}");
        // Round trip through JSON text as well (parse with exact rounding).
        assert_eq!(
            canonicalize(&format!("{v:e}")).unwrap(),
            expected,
            "parsed {bits:#018x}"
        );
    }
}

#[test]
fn rfc8785_section_3_2_2_example() {
    let input = concat!(
        "{\"numbers\": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],",
        "\"string\": \"\\u20ac$\\u000F\\u000aA'\\u0042\\u0022\\u005c\\\\\\\"\\/\",",
        "\"literals\": [null, true, false]}"
    );
    let expected = concat!(
        r#"{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"#,
        r#""string":"€$\u000f\nA'B\"\\\\\"/"}"#
    );
    assert_eq!(canonicalize(input).unwrap(), expected);
}

#[test]
fn rfc8785_section_3_2_3_utf16_sorting() {
    let input = [
        "\"\\u20ac\": \"Euro Sign\"",
        "\"\\r\": \"Carriage Return\"",
        "\"\\ufb33\": \"Hebrew Letter Dalet With Dagesh\"",
        "\"1\": \"One\"",
        "\"\\ud83d\\ude00\": \"Emoji: Grinning Face\"",
        "\"\\u0080\": \"Control\"",
        "\"\\u00f6\": \"Latin Small Letter O With Diaeresis\"",
    ]
    .join(", ");
    let input = format!("{{{input}}}");
    let out = canonicalize(&input).unwrap();
    let order: Vec<&str> = ["\\r", "1", "\u{80}", "ö", "€", "😀", "\u{fb33}"].to_vec();
    let mut last = 0;
    for key in order {
        let pos = out
            .find(&format!("\"{key}\":"))
            .unwrap_or_else(|| panic!("missing {key}"));
        assert!(pos >= last, "key {key:?} out of order in {out}");
        last = pos;
    }
}

#[test]
fn integers_beyond_2_53_follow_double_semantics() {
    assert_eq!(
        canonicalize("[9007199254740993, -42]").unwrap(),
        "[9007199254740992,-42]"
    );
    assert_eq!(
        canonicalize("18446744073709551615").unwrap(),
        "18446744073709552000"
    );
    assert_eq!(
        canonicalize("123456789012345678901234567890").unwrap(),
        "1.2345678901234568e+29"
    );
    assert_eq!(
        canonicalize("[-0, -0.0, 1.0, 1e2, 0.1]").unwrap(),
        "[0,0,1,100,0.1]"
    );
}

#[test]
fn escapes_controls_minimally() {
    assert_eq!(
        canonicalize(r#""\u0001\u001f\u007f ""#).unwrap(),
        "\"\\u0001\\u001f\u{7f}\u{2028}\""
    );
    assert_eq!(canonicalize(r#""\b\f\t""#).unwrap(), r#""\b\f\t""#);
}

#[test]
fn rejects_non_ijson_input() {
    for bad in [
        r#"{"a":1,"a":2}"#,
        "1e400",
        "-1e400",
        r#""\ud800""#,
        "NaN",
        "{",
        "",
        "[1,]",
    ] {
        assert!(canonicalize(bad).is_err(), "should reject {bad:?}");
    }
}

#[test]
fn nested_structures_and_deep_nesting_limit() {
    assert_eq!(
        canonicalize(r#"{"b":[{"d":1,"c":{}}],"a":[]}"#).unwrap(),
        r#"{"a":[],"b":[{"c":{},"d":1}]}"#
    );
    let deep = format!("{}{}", "[".repeat(10_000), "]".repeat(10_000));
    assert!(canonicalize(&deep).is_err());
}
