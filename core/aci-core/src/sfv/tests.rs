use super::*;

#[test]
fn parses_signature_input_dictionary_with_raw() {
    let input = r#"sig1=("@method" "@authority");created=1700000000;keyid="abc";alg="ed25519";tag="web-bot-auth", sig2=("@path");created=1"#;
    let dict = parse_dictionary(input).unwrap();
    assert_eq!(dict.len(), 2);
    assert_eq!(dict[0].key, "sig1");
    assert_eq!(
        dict[0].raw,
        r#"("@method" "@authority");created=1700000000;keyid="abc";alg="ed25519";tag="web-bot-auth""#
    );
    match &dict[0].member {
        Member::InnerList(items, params) => {
            assert_eq!(items.len(), 2);
            assert_eq!(items[0].bare, BareItem::String("@method".into()));
            assert_eq!(
                param(params, "created"),
                Some(&BareItem::Integer(1_700_000_000))
            );
            assert_eq!(
                param(params, "keyid"),
                Some(&BareItem::String("abc".into()))
            );
        }
        other => panic!("unexpected {other:?}"),
    }
    assert_eq!(dict[1].raw, r#"("@path");created=1"#);
}

#[test]
fn parses_byte_sequences_and_whitespace() {
    let dict = parse_dictionary("  a=:YWI=:,\tb=:YWI:  ").unwrap();
    assert_eq!(
        dict[0].member,
        Member::Item(Item {
            bare: BareItem::Bytes(b"ab".to_vec()),
            params: vec![]
        })
    );
    assert_eq!(
        dict[1].member,
        Member::Item(Item {
            bare: BareItem::Bytes(b"ab".to_vec()),
            params: vec![]
        })
    );
}

#[test]
fn parses_string_escapes_tokens_bools_decimals() {
    let dict = parse_dictionary(r#"a="x\"y\\z", b=tok/en:1, c, d=?0, e=-1.25;p"#).unwrap();
    assert_eq!(
        dict[0].member,
        Member::Item(Item {
            bare: BareItem::String("x\"y\\z".into()),
            params: vec![]
        })
    );
    assert_eq!(
        dict[1].member,
        Member::Item(Item {
            bare: BareItem::Token("tok/en:1".into()),
            params: vec![]
        })
    );
    assert_eq!(
        dict[2].member,
        Member::Item(Item {
            bare: BareItem::Boolean(true),
            params: vec![]
        })
    );
    assert_eq!(
        dict[3].member,
        Member::Item(Item {
            bare: BareItem::Boolean(false),
            params: vec![]
        })
    );
    let expected = Item {
        bare: BareItem::Decimal(-1.25),
        params: vec![("p".into(), BareItem::Boolean(true))],
    };
    assert_eq!(dict[4].member, Member::Item(expected));
}

#[test]
fn duplicate_keys_last_wins() {
    let dict = parse_dictionary("a=1, b=2, a=3").unwrap();
    assert_eq!(dict.len(), 2);
    assert_eq!(dict[0].key, "a");
    assert_eq!(dict[0].raw, "3");
}

#[test]
fn rejects_malformed_inputs() {
    for bad in [
        "a=",
        "a=1,",
        "A=1",
        "a=(1 2",
        "a=(1,2)",
        "a=\"unterminated",
        "a=\"bad\\x\"",
        "a=:@@:",
        "a=1 b=2",
        "a=1234567890123456",
        "a=1.2345",
        "a=?2",
        "a=\"é\"",
        "a=(\"x\"\"y\")",
        ",",
    ] {
        assert!(parse_dictionary(bad).is_err(), "should reject {bad:?}");
    }
}

#[test]
fn empty_dictionary_is_ok() {
    assert!(parse_dictionary("").unwrap().is_empty());
    assert!(parse_dictionary("   ").unwrap().is_empty());
}

#[test]
fn parses_single_item_with_params() {
    let item = parse_item(r#""signature-agent";key="agent1""#).unwrap();
    assert_eq!(item.bare, BareItem::String("signature-agent".into()));
    assert_eq!(
        param(&item.params, "key"),
        Some(&BareItem::String("agent1".into()))
    );
    assert!(parse_item(r#""x" y"#).is_err());
}

#[test]
fn serializes_values() {
    assert_eq!(serialize_string("a\"b\\").unwrap(), r#""a\"b\\""#);
    assert!(serialize_string("\n").is_none());
    assert!(serialize_string("한").is_none());
    let params = vec![
        ("created".to_string(), BareItem::Integer(5)),
        ("keyid".to_string(), BareItem::String("k".into())),
        ("f".to_string(), BareItem::Boolean(true)),
        ("d".to_string(), BareItem::Decimal(1.5)),
        ("b".to_string(), BareItem::Bytes(b"ab".to_vec())),
        ("t".to_string(), BareItem::Token("tok".into())),
        ("n".to_string(), BareItem::Boolean(false)),
    ];
    assert_eq!(
        serialize_params(&params).unwrap(),
        r#";created=5;keyid="k";f;d=1.5;b=:YWI=:;t=tok;n=?0"#
    );
}

#[test]
fn never_panics_on_garbage() {
    let samples = [
        "(",
        ")",
        ";",
        "a=(;",
        "a=:",
        "a=\"\\",
        "a=-",
        "a=1.",
        "a=?",
        "*=*",
        "a=(\"x\";)",
        "\u{00ff}",
    ];
    for s in samples {
        let _ = parse_dictionary(s);
        let _ = parse_item(s);
    }
}
