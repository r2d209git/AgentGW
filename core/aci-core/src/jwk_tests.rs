use super::*;

/// RFC 8037 Appendix A.1/A.3 Ed25519 key and its thumbprint.
const RFC8037_PRIVATE: &str = r#"{"kty":"OKP","crv":"Ed25519","d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#;
const RFC8037_THUMBPRINT: &str = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k";

#[test]
fn rfc8037_thumbprint() {
    assert_eq!(jwk_thumbprint(RFC8037_PRIVATE).unwrap(), RFC8037_THUMBPRINT);
}

#[test]
fn rfc7638_rsa_thumbprint() {
    // RFC 7638 §3.1 example.
    let jwk = r#"{"kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw","e":"AQAB","alg":"RS256","kid":"2011-04-29"}"#;
    assert_eq!(
        jwk_thumbprint(jwk).unwrap(),
        "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
    );
}

#[test]
fn thumbprint_rejects_bad_input() {
    assert_eq!(jwk_thumbprint("[]").unwrap_err().code, codes::JWK_MALFORMED);
    assert_eq!(jwk_thumbprint("{").unwrap_err().code, codes::JWK_MALFORMED);
    assert_eq!(
        jwk_thumbprint(r#"{"kty":"OKP","crv":"Ed25519"}"#)
            .unwrap_err()
            .code,
        codes::JWK_MALFORMED
    );
    assert_eq!(
        jwk_thumbprint(r#"{"kty":"XYZ"}"#).unwrap_err().code,
        codes::JWK_MALFORMED
    );
}

#[test]
fn private_parse_checks_x_matches_d() {
    let jwk = parse_object(RFC8037_PRIVATE).unwrap();
    let signing = parse_ed25519_private(&jwk).unwrap();
    assert_eq!(
        b64::url_encode(&signing.verifying_key().to_bytes()),
        "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
    );
    let mismatched = RFC8037_PRIVATE.replace("11qY", "21qY");
    assert!(parse_ed25519_private(&parse_object(&mismatched).unwrap()).is_err());
    let ec = r#"{"kty":"EC","crv":"P-256","d":"AA"}"#;
    assert!(parse_ed25519_private(&parse_object(ec).unwrap()).is_err());
}

#[test]
fn generate_and_public_jwk() {
    let private = generate_ed25519_jwk(None).unwrap();
    let parsed = parse_object(&private).unwrap();
    assert!(parsed.contains_key("d"));
    let kid = parsed["kid"].as_str().unwrap().to_string();
    assert_eq!(kid, jwk_thumbprint(&private).unwrap());
    let public = public_jwk(&private).unwrap();
    let public_map = parse_object(&public).unwrap();
    assert!(!public_map.contains_key("d"));
    assert_eq!(public_map["kid"], kid.as_str());
    assert_eq!(jwk_thumbprint(&public).unwrap(), kid);

    let named = generate_ed25519_jwk(Some("my-key")).unwrap();
    assert_eq!(parse_object(&named).unwrap()["kid"], "my-key");
    assert_ne!(generate_ed25519_jwk(None).unwrap(), private);
}

#[test]
fn jwks_parsing_skips_bad_entries() {
    let jwks = format!(
        r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","x":"short"}}, 42, {{"kty":"RSA","n":"x","e":"AQAB"}},
            {{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","use":"enc"}},
            {}]}}"#,
        public_jwk(RFC8037_PRIVATE).unwrap()
    );
    let entries = parse_jwks(&jwks).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].thumbprint, RFC8037_THUMBPRINT);
    assert!(parse_jwks(r#"{"nokeys":1}"#).is_err());
}

#[test]
fn parses_p256_public_key() {
    // RFC 7515 Appendix A.3 key.
    let jwk = r#"{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}"#;
    assert!(matches!(
        parse_public_key(&parse_object(jwk).unwrap()).unwrap(),
        PublicKey::P256(_)
    ));
    let off_curve = jwk.replace("x_FE", "y_FE");
    assert!(parse_public_key(&parse_object(&off_curve).unwrap()).is_err());
}
