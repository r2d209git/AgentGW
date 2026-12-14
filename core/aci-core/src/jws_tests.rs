use super::*;

const RFC8037_PUBLIC_JWKS: &str =
    r#"{"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}"#;
/// RFC 8037 Appendix A.4.
const RFC8037_JWS: &str = "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc.hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg";

fn algs(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

#[test]
fn rfc8037_vector_verifies() {
    let (header, payload) =
        jws_verify(RFC8037_JWS, RFC8037_PUBLIC_JWKS, &algs(&["EdDSA"])).unwrap();
    assert_eq!(header, r#"{"alg":"EdDSA"}"#);
    assert_eq!(payload, b"Example of Ed25519 signing");
}

#[test]
fn sign_verify_roundtrip_with_kid_and_typ() {
    let private = jwk::generate_ed25519_jwk(Some("rk1")).unwrap();
    let jwks = format!(r#"{{"keys":[{}]}}"#, jwk::public_jwk(&private).unwrap());
    let token = jws_sign(b"{\"a\":1}", &private, Some("aci-receipt+jwt")).unwrap();
    let (header, payload) = jws_verify(&token, &jwks, &algs(&["EdDSA"])).unwrap();
    assert_eq!(
        header,
        r#"{"alg":"EdDSA","kid":"rk1","typ":"aci-receipt+jwt"}"#
    );
    assert_eq!(payload, b"{\"a\":1}");
}

#[test]
fn tampered_payload_is_invalid() {
    let mut parts: Vec<String> = RFC8037_JWS.split('.').map(str::to_string).collect();
    parts[1] = b64::url_encode(b"Example of Ed25519 signinG");
    let err = jws_verify(&parts.join("."), RFC8037_PUBLIC_JWKS, &algs(&["EdDSA"])).unwrap_err();
    assert_eq!(err.code, codes::JWS_INVALID);
}

#[test]
fn rejects_none_and_disallowed_algs() {
    let none = format!(
        "{}.{}.",
        b64::url_encode(br#"{"alg":"none"}"#),
        b64::url_encode(b"x")
    );
    let e = jws_verify(&none, RFC8037_PUBLIC_JWKS, &algs(&["none", "EdDSA"])).unwrap_err();
    assert_eq!(e.code, codes::JWS_UNSUPPORTED_ALG);
    let e = jws_verify(RFC8037_JWS, RFC8037_PUBLIC_JWKS, &algs(&["ES256"])).unwrap_err();
    assert_eq!(e.code, codes::JWS_UNSUPPORTED_ALG);
    let hs = format!(
        "{}.{}.AA",
        b64::url_encode(br#"{"alg":"HS256"}"#),
        b64::url_encode(b"x")
    );
    assert_eq!(
        jws_verify(&hs, RFC8037_PUBLIC_JWKS, &algs(&["HS256"]))
            .unwrap_err()
            .code,
        codes::JWS_UNSUPPORTED_ALG
    );
}

#[test]
fn unknown_kid_and_wrong_key() {
    let private = jwk::generate_ed25519_jwk(Some("other")).unwrap();
    let token = jws_sign(b"x", &private, None).unwrap();
    let e = jws_verify(&token, RFC8037_PUBLIC_JWKS, &algs(&["EdDSA"])).unwrap_err();
    assert_eq!(e.code, codes::JWS_UNKNOWN_KEY);
    // Same kid, different key material -> invalid.
    let jwks = r#"{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"other","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}"#;
    assert_eq!(
        jws_verify(&token, jwks, &algs(&["EdDSA"]))
            .unwrap_err()
            .code,
        codes::JWS_INVALID
    );
    // Key restricted to another alg is never used.
    let jwks = r#"{"keys":[{"kty":"OKP","crv":"Ed25519","alg":"ES256","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}"#;
    assert_eq!(
        jws_verify(RFC8037_JWS, jwks, &algs(&["EdDSA"]))
            .unwrap_err()
            .code,
        codes::JWS_UNKNOWN_KEY
    );
    assert_eq!(
        jws_verify(RFC8037_JWS, "{}", &algs(&["EdDSA"]))
            .unwrap_err()
            .code,
        codes::JWS_UNKNOWN_KEY
    );
}

#[test]
fn malformed_tokens() {
    let e = |t: &str| {
        jws_verify(t, RFC8037_PUBLIC_JWKS, &algs(&["EdDSA"]))
            .unwrap_err()
            .code
    };
    assert_eq!(e("a.b"), codes::JWS_MALFORMED);
    assert_eq!(e("a.b.c.d"), codes::JWS_MALFORMED);
    assert_eq!(e("!!.e30.AA"), codes::JWS_MALFORMED);
    assert_eq!(
        e(&format!("{}.e30.AA", b64::url_encode(b"[1]"))),
        codes::JWS_MALFORMED
    );
    assert_eq!(
        e(&format!("{}.e30.AA", b64::url_encode(b"{}"))),
        codes::JWS_MALFORMED
    );
    let crit = b64::url_encode(br#"{"alg":"EdDSA","crit":["b64"],"b64":false}"#);
    assert_eq!(e(&format!("{crit}.e30.AA")), codes::JWS_MALFORMED);
    let short_sig = format!("{}.e30.AAAA", b64::url_encode(br#"{"alg":"EdDSA"}"#));
    assert_eq!(e(&short_sig), codes::JWS_INVALID);
    assert_eq!(e(&"a".repeat(MAX_TOKEN_LEN + 1)), codes::JWS_MALFORMED);
}

#[test]
fn es256_rfc7515_vector() {
    // RFC 7515 Appendix A.3.
    let jwks = r#"{"keys":[{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}]}"#;
    let token = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q";
    let (_, payload) = jws_verify(token, jwks, &algs(&["ES256"])).unwrap();
    assert!(payload.starts_with(b"{\"iss\":\"joe\""));
}

#[test]
fn es256_generated_roundtrip() {
    use p256::ecdsa::{signature::Signer as _, Signature, SigningKey};
    let sk = SigningKey::from_slice(&[7u8; 32]).unwrap();
    let point = sk.verifying_key().to_encoded_point(false);
    let jwks = format!(
        r#"{{"keys":[{{"kty":"EC","crv":"P-256","kid":"ec1","x":"{}","y":"{}"}}]}}"#,
        b64::url_encode(point.x().unwrap()),
        b64::url_encode(point.y().unwrap())
    );
    let input = format!(
        "{}.{}",
        b64::url_encode(br#"{"alg":"ES256","kid":"ec1"}"#),
        b64::url_encode(b"hi")
    );
    let sig: Signature = sk.sign(input.as_bytes());
    let token = format!("{input}.{}", b64::url_encode(&sig.to_bytes()));
    let (_, payload) = jws_verify(&token, &jwks, &algs(&["ES256", "EdDSA"])).unwrap();
    assert_eq!(payload, b"hi");
    let bad = format!("{input}.{}", b64::url_encode(&[1u8; 64]));
    assert_eq!(
        jws_verify(&bad, &jwks, &algs(&["ES256"])).unwrap_err().code,
        codes::JWS_INVALID
    );
}

#[test]
fn sign_rejects_non_ed25519_key() {
    let e = jws_sign(b"x", r#"{"kty":"EC","crv":"P-256","d":"AA"}"#, None).unwrap_err();
    assert_eq!(e.code, codes::JWK_MALFORMED);
}
