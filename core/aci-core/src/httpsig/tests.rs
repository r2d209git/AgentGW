use super::*;
use std::collections::HashMap;

fn headers(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

/// RFC 9421 Appendix B.2 test request.
fn rfc_request() -> Request {
    Request {
        method: "POST".into(),
        authority: "example.com".into(),
        path: "/foo".into(),
        query: Some("param=Value&Pet=dog".into()),
        headers: headers(&[
            ("date", "Tue, 20 Apr 2021 02:07:55 GMT"),
            ("content-type", "application/json"),
            ("content-length", "18"),
            (
                "content-digest",
                "sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:",
            ),
        ]),
    }
}

#[test]
fn rfc9421_b26_ed25519_vector() {
    // Appendix B.1.4 test-key-ed25519 (PKCS#8; the seed is the last 32 bytes).
    let pkcs8 = b64::std_decode("MC4CAQAwBQYDK2VwBCIEIJ+DYvh6SEqVTm50DFtMDoQikTmiCqirVv9mWG9qfSnF")
        .unwrap();
    let seed: [u8; 32] = pkcs8[pkcs8.len() - 32..].try_into().unwrap();
    let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
    let sig_input = r#"sig-b26=("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519""#;
    let expected_sig =
        "wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==";

    let inputs = sfv::parse_dictionary(sig_input).unwrap();
    let params = parse_sig_params(&inputs[0]).unwrap();
    let base = signature_base(&rfc_request(), &params.components, &inputs[0].raw).unwrap();
    let expected_base = concat!(
        "\"date\": Tue, 20 Apr 2021 02:07:55 GMT\n",
        "\"@method\": POST\n",
        "\"@path\": /foo\n",
        "\"@authority\": example.com\n",
        "\"content-type\": application/json\n",
        "\"content-length\": 18\n",
        "\"@signature-params\": (\"date\" \"@method\" \"@path\" \"@authority\" \"content-type\" \"content-length\");created=1618884473;keyid=\"test-key-ed25519\""
    );
    assert_eq!(base, expected_base);
    assert_eq!(
        b64::std_encode(&signing.sign(base.as_bytes()).to_bytes()),
        expected_sig
    );
    let sig = Signature::from_slice(&b64::std_decode(expected_sig).unwrap()).unwrap();
    assert!(signing
        .verifying_key()
        .verify_strict(base.as_bytes(), &sig)
        .is_ok());
}

pub(super) struct Fixture {
    pub req: Request,
    pub private: String,
    pub jwks: String,
}

pub(super) fn fixture() -> Fixture {
    let private = jwk::generate_ed25519_jwk(None).unwrap();
    let jwks = format!(r#"{{"keys":[{}]}}"#, jwk::public_jwk(&private).unwrap());
    let req = Request {
        method: "POST".into(),
        authority: "api.example.co.kr".into(),
        path: "/mcp".into(),
        query: None,
        headers: headers(&[
            ("signature-agent", "\"https://agent.example\""),
            (
                "content-digest",
                "sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:",
            ),
        ]),
    };
    Fixture { req, private, jwks }
}

const COMPONENTS: [&str; 5] = [
    "@method",
    "@authority",
    "@path",
    "signature-agent",
    "content-digest",
];

pub(super) fn sign_opts(
    f: &Fixture,
    created: i64,
    expires: Option<i64>,
    nonce: Option<&str>,
) -> SignOptions {
    SignOptions {
        components: COMPONENTS.iter().map(|s| s.to_string()).collect(),
        private_jwk_json: f.private.clone(),
        created,
        expires,
        nonce: nonce.map(str::to_string),
        tag: Some(WEB_BOT_AUTH_TAG.into()),
        label: "sig1".into(),
    }
}

pub(super) fn verify_opts(f: &Fixture, now: i64) -> VerifyOptions {
    VerifyOptions {
        jwks_json: f.jwks.clone(),
        now,
        max_age_s: 60,
        required_components: ["@method", "@authority", "@path", "signature-agent"]
            .iter()
            .map(|s| s.to_string())
            .collect(),
        label: None,
    }
}

#[test]
fn sign_verify_roundtrip() {
    let f = fixture();
    let (si, sig) = sign(&f.req, &sign_opts(&f, 1000, Some(1300), Some("n-1"))).unwrap();
    assert!(si.starts_with(r#"sig1=("@method" "@authority" "@path" "signature-agent" "content-digest");created=1000;expires=1300;nonce="n-1";keyid=""#));
    assert!(si.ends_with(r#";alg="ed25519";tag="web-bot-auth""#));
    let v = verify(&f.req, &si, &sig, &verify_opts(&f, 1010)).unwrap();
    assert_eq!(v.label, "sig1");
    assert_eq!(v.keyid, jwk::jwk_thumbprint(&f.private).unwrap());
    assert_eq!((v.created, v.expires), (1000, Some(1300)));
    assert_eq!(v.nonce.as_deref(), Some("n-1"));
    assert_eq!(v.tag.as_deref(), Some(WEB_BOT_AUTH_TAG));
    assert_eq!(v.components, COMPONENTS.to_vec());
}

#[test]
fn tampered_request_fails() {
    let f = fixture();
    let (si, sig) = sign(&f.req, &sign_opts(&f, 1000, None, None)).unwrap();
    let mut tampered = f.req.clone();
    tampered.path = "/mcp2".into();
    assert_eq!(
        verify(&tampered, &si, &sig, &verify_opts(&f, 1000))
            .unwrap_err()
            .code,
        codes::SIGNATURE_INVALID
    );
    let mut tampered = f.req.clone();
    tampered
        .headers
        .insert("signature-agent".into(), "\"https://evil.example\"".into());
    assert_eq!(
        verify(&tampered, &si, &sig, &verify_opts(&f, 1000))
            .unwrap_err()
            .code,
        codes::SIGNATURE_INVALID
    );
    let tampered_si = si.replace("created=1000", "created=1001");
    assert_eq!(
        verify(&f.req, &tampered_si, &sig, &verify_opts(&f, 1000))
            .unwrap_err()
            .code,
        codes::SIGNATURE_INVALID
    );
}

#[test]
fn expiry_and_clock_skew() {
    let f = fixture();
    let (si, sig) = sign(&f.req, &sign_opts(&f, 1000, Some(1030), None)).unwrap();
    let code = |now| {
        verify(&f.req, &si, &sig, &verify_opts(&f, now))
            .map(|_| ())
            .map_err(|e| e.code)
    };
    assert_eq!(code(1029), Ok(()));
    assert_eq!(code(1030), Err(codes::SIGNATURE_EXPIRED)); // expires must be > now
    assert_eq!(code(939), Err(codes::SIGNATURE_EXPIRED)); // created too far in the future
    assert_eq!(code(940), Ok(()));
    let (si, sig) = sign(&f.req, &sign_opts(&f, 1000, None, None)).unwrap();
    assert!(verify(&f.req, &si, &sig, &verify_opts(&f, 1060)).is_ok());
    assert_eq!(
        verify(&f.req, &si, &sig, &verify_opts(&f, 1061))
            .unwrap_err()
            .code,
        codes::SIGNATURE_EXPIRED
    );
}

#[test]
fn missing_components() {
    let f = fixture();
    let mut opts = sign_opts(&f, 1000, None, None);
    opts.components = vec!["@method".into(), "@path".into()];
    let (si, sig) = sign(&f.req, &opts).unwrap();
    let e = verify(&f.req, &si, &sig, &verify_opts(&f, 1000)).unwrap_err();
    assert_eq!(e.code, codes::SIGNATURE_MISSING_COMPONENT);
    // Covered header absent from the received request.
    let (si, sig) = sign(&f.req, &sign_opts(&f, 1000, None, None)).unwrap();
    let mut stripped = f.req.clone();
    stripped.headers.remove("content-digest");
    let e = verify(&stripped, &si, &sig, &verify_opts(&f, 1000)).unwrap_err();
    assert_eq!(e.code, codes::SIGNATURE_MISSING_COMPONENT);
    // Signing over an absent header fails too.
    opts.components = vec!["x-absent".into()];
    assert_eq!(
        sign(&f.req, &opts).unwrap_err().code,
        codes::SIGNATURE_MISSING_COMPONENT
    );
}

#[test]
fn unknown_key_and_unsupported_alg() {
    let f = fixture();
    let (si, sig) = sign(&f.req, &sign_opts(&f, 1000, None, None)).unwrap();
    let other = fixture();
    assert_eq!(
        verify(&f.req, &si, &sig, &verify_opts(&other, 1000))
            .unwrap_err()
            .code,
        codes::SIGNATURE_UNKNOWN_KEY
    );
    let mut bad_jwks = verify_opts(&f, 1000);
    bad_jwks.jwks_json = "not json".into();
    assert_eq!(
        verify(&f.req, &si, &sig, &bad_jwks).unwrap_err().code,
        codes::SIGNATURE_UNKNOWN_KEY
    );
    let rsa_si = si.replace(r#"alg="ed25519""#, r#"alg="rsa-pss-sha512""#);
    assert_eq!(
        verify(&f.req, &rsa_si, &sig, &verify_opts(&f, 1000))
            .unwrap_err()
            .code,
        codes::SIGNATURE_UNSUPPORTED_ALG
    );
}

#[test]
fn label_selection() {
    let f = fixture();
    let mut opts = sign_opts(&f, 1000, None, None);
    let (si1, sig1) = sign(&f.req, &opts).unwrap();
    opts.label = "other".into();
    opts.tag = None;
    let (si2, sig2) = sign(&f.req, &opts).unwrap();
    // Untagged signature listed first; default picks the web-bot-auth one.
    let si = format!("{si2}, {si1}");
    let sig = format!("{sig2}, {sig1}");
    assert_eq!(
        verify(&f.req, &si, &sig, &verify_opts(&f, 1000))
            .unwrap()
            .label,
        "sig1"
    );
    let mut explicit = verify_opts(&f, 1000);
    explicit.label = Some("other".into());
    assert_eq!(verify(&f.req, &si, &sig, &explicit).unwrap().label, "other");
    explicit.label = Some("nope".into());
    assert_eq!(
        verify(&f.req, &si, &sig, &explicit).unwrap_err().code,
        codes::SIGNATURE_MALFORMED
    );
    // Without any web-bot-auth tag, the first label is used.
    assert_eq!(
        verify(&f.req, &si2, &sig2, &verify_opts(&f, 1000))
            .unwrap()
            .label,
        "other"
    );
}

#[test]
fn malformed_headers() {
    let f = fixture();
    let (si, sig) = sign(&f.req, &sign_opts(&f, 1000, None, None)).unwrap();
    let e = |si: &str, sig: &str| {
        verify(&f.req, si, sig, &verify_opts(&f, 1000))
            .unwrap_err()
            .code
    };
    assert_eq!(e("", &sig), codes::SIGNATURE_MALFORMED);
    assert_eq!(e("sig1=(", &sig), codes::SIGNATURE_MALFORMED);
    assert_eq!(e("sig1=1", &sig), codes::SIGNATURE_MALFORMED);
    assert_eq!(
        e(&si.replace("created=1000;", ""), &sig),
        codes::SIGNATURE_MALFORMED
    );
    assert_eq!(
        e(&si.replace("created=1000", "created=\"1000\""), &sig),
        codes::SIGNATURE_MALFORMED
    );
    assert_eq!(
        e(&si.replace("keyid=", "kid="), &sig),
        codes::SIGNATURE_MALFORMED
    );
    assert_eq!(
        e(&si.replace("\"@path\"", "\"@target-uri\""), &sig),
        codes::SIGNATURE_MALFORMED
    );
    assert_eq!(
        e(&si.replace("\"@path\"", "\"@path\";sf"), &sig),
        codes::SIGNATURE_MALFORMED
    );
    assert_eq!(
        e(&si.replace("\"@path\"", "\"@method\""), &sig),
        codes::SIGNATURE_MALFORMED
    );
    assert_eq!(e(&si, "sig2=:AAAA:"), codes::SIGNATURE_MALFORMED);
    assert_eq!(e(&si, "sig1=\"abc\""), codes::SIGNATURE_MALFORMED);
    assert_eq!(e(&si, "sig1=:AAAA:"), codes::SIGNATURE_INVALID);
}
