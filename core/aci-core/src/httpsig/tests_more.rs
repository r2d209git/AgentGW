//! Additional RFC 9421 tests (split from tests.rs for file size).
use super::tests::{fixture, sign_opts, verify_opts};
use super::*;
use crate::nonce::NonceCache;

#[test]
fn rejects_line_break_injection() {
    let f = fixture();
    let mut req = f.req.clone();
    req.headers
        .insert("signature-agent".into(), "\"a\"\n\"@method\": GET".into());
    let opts = sign_opts(&f, 1000, None, None);
    assert_eq!(
        sign(&req, &opts).unwrap_err().code,
        codes::SIGNATURE_MALFORMED
    );
}

#[test]
fn dictionary_member_component_and_query() {
    let f = fixture();
    let mut req = f.req.clone();
    req.query = Some("a=1".into());
    req.headers.insert(
        "signature-agent".into(),
        "agent1=\"https://agent.example\", agent2=\"https://x\"".into(),
    );
    let mut opts = sign_opts(&f, 1000, None, None);
    opts.components = vec![
        "@method".into(),
        "@query".into(),
        r#""signature-agent";key="agent1""#.into(),
    ];
    let (si, sig) = sign(&req, &opts).unwrap();
    assert!(si.contains(r#""signature-agent";key="agent1""#));
    let mut vo = verify_opts(&f, 1000);
    vo.required_components = vec!["signature-agent".into(), "@query".into()];
    assert!(verify(&req, &si, &sig, &vo).is_ok());
    // Changing a different member does not matter; changing agent1 does.
    req.headers.insert(
        "signature-agent".into(),
        "agent1=\"https://agent.example\", agent2=\"https://y\"".into(),
    );
    assert!(verify(&req, &si, &sig, &vo).is_ok());
    req.query = None;
    assert_eq!(
        verify(&req, &si, &sig, &vo).unwrap_err().code,
        codes::SIGNATURE_INVALID
    );

    let base = signature_base(
        &Request::default(),
        &[
            ComponentId::parse_str("@path").unwrap(),
            ComponentId::parse_str("@query").unwrap(),
        ],
        "()",
    )
    .unwrap();
    assert_eq!(
        base,
        "\"@path\": /\n\"@query\": ?\n\"@signature-params\": ()"
    );
}

#[test]
fn replay_detected_with_nonce_cache() {
    let f = fixture();
    let cache = NonceCache::new(120, 1000).unwrap();
    let (si, sig) = sign(&f.req, &sign_opts(&f, 1000, None, Some("abc"))).unwrap();
    let mut accepted = 0;
    for _ in 0..2 {
        let v = verify(&f.req, &si, &sig, &verify_opts(&f, 1001)).unwrap();
        let key = format!("{}:{}", v.keyid, v.nonce.unwrap());
        if cache.check_and_insert(&key, 1001) {
            accepted += 1;
        }
    }
    assert_eq!(accepted, 1);
}

#[test]
fn sign_rejects_bad_inputs() {
    let f = fixture();
    let mut opts = sign_opts(&f, 1000, None, Some("bad\u{7f}"));
    assert_eq!(
        sign(&f.req, &opts).unwrap_err().code,
        codes::SIGNATURE_MALFORMED
    );
    opts.nonce = None;
    opts.label = "Sig1".into();
    assert_eq!(
        sign(&f.req, &opts).unwrap_err().code,
        codes::SIGNATURE_MALFORMED
    );
    opts.label = "sig1".into();
    opts.components = vec!["Content-Type".into()];
    assert_eq!(
        sign(&f.req, &opts).unwrap_err().code,
        codes::SIGNATURE_MALFORMED
    );
    opts.components = vec!["@method".into()];
    opts.private_jwk_json = jwk::public_jwk(&f.private).unwrap();
    assert_eq!(sign(&f.req, &opts).unwrap_err().code, codes::JWK_MALFORMED);
}

#[test]
fn caps_components_and_nonce_length() {
    let f = fixture();
    let (si, sig) = sign(
        &f.req,
        &sign_opts(&f, 1000, None, Some(&"n".repeat(MAX_NONCE_LEN + 1))),
    )
    .unwrap();
    assert_eq!(
        verify(&f.req, &si, &sig, &verify_opts(&f, 1000))
            .unwrap_err()
            .code,
        codes::SIGNATURE_MALFORMED
    );
    let many: Vec<String> = (0..=MAX_COMPONENTS).map(|i| format!("\"h{i}\"")).collect();
    let si = format!("sig1=({});created=1000;keyid=\"k\"", many.join(" "));
    assert_eq!(
        verify(&f.req, &si, &sig, &verify_opts(&f, 1000))
            .unwrap_err()
            .code,
        codes::SIGNATURE_MALFORMED
    );
}

#[test]
fn boolean_dictionary_member_value_is_serialized() {
    let dict = sfv::parse_dictionary("a;x=1, b=2").unwrap();
    assert_eq!(dict[0].raw, "?1;x=1");
    let mut req = Request::default();
    req.headers
        .insert("signature-agent".into(), "a;x=1, b=2".into());
    let id = ComponentId::parse_str(r#""signature-agent";key="a""#).unwrap();
    assert_eq!(component_value(&req, &id).unwrap(), "?1;x=1");
}
