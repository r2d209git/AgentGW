use super::*;

const HTU: &str = "https://api.example.co.kr/mcp";

struct Key {
    private: String,
    signing: ed25519_dalek::SigningKey,
    jkt: String,
}

fn key() -> Key {
    let private = jwk::generate_ed25519_jwk(None).unwrap();
    let signing = jwk::parse_ed25519_private(&jwk::parse_object(&private).unwrap()).unwrap();
    let jkt = jwk::jwk_thumbprint(&private).unwrap();
    Key {
        private,
        signing,
        jkt,
    }
}

fn sign_opts(iat: i64) -> DpopSignOptions {
    DpopSignOptions {
        method: "POST".into(),
        htu: HTU.into(),
        iat,
        jti: "jti-1".into(),
        access_token: Some("tok".into()),
        nonce: None,
    }
}

fn verify_opts(k: &Key, now: i64) -> DpopVerifyOptions {
    DpopVerifyOptions {
        method: "POST".into(),
        htu: HTU.into(),
        now,
        max_age_s: 60,
        access_token: Some("tok".into()),
        expected_jkt: Some(k.jkt.clone()),
        allowed_algs: vec!["EdDSA".into(), "ES256".into()],
    }
}

/// Sign arbitrary header/claims JSON with an Ed25519 key.
fn craft(signing: &ed25519_dalek::SigningKey, header: &str, claims: &str) -> String {
    let input = format!(
        "{}.{}",
        b64::url_encode(header.as_bytes()),
        b64::url_encode(claims.as_bytes())
    );
    format!(
        "{input}.{}",
        b64::url_encode(&signing.sign(input.as_bytes()).to_bytes())
    )
}

fn public_jwk_json(k: &Key) -> String {
    let x = b64::url_encode(&k.signing.verifying_key().to_bytes());
    format!(r#"{{"kty":"OKP","crv":"Ed25519","x":"{x}"}}"#)
}

fn code(proof: &str, opts: &DpopVerifyOptions) -> &'static str {
    verify_dpop_proof(proof, opts).unwrap_err().code
}

#[test]
fn roundtrip_with_ath_jkt_and_nonce() {
    let k = key();
    let mut so = sign_opts(1000);
    so.nonce = Some("srv-nonce".into());
    let proof = sign_dpop_proof(&k.private, &so).unwrap();
    let v = verify_dpop_proof(&proof, &verify_opts(&k, 1010)).unwrap();
    assert_eq!(v.jti, "jti-1");
    assert_eq!(v.jkt, k.jkt);
    assert_eq!((v.iat, v.htm.as_str(), v.htu.as_str()), (1000, "POST", HTU));
    assert_eq!(v.nonce.as_deref(), Some("srv-nonce"));
    // Header jwk is public-only.
    let header = jws::parse_compact(&proof).unwrap().header;
    assert!(!header["jwk"].as_object().unwrap().contains_key("d"));
    assert_eq!(header["typ"], DPOP_TYP);
}

#[test]
fn ath_and_jkt_are_optional_checks() {
    let k = key();
    let mut so = sign_opts(1000);
    so.access_token = None;
    let proof = sign_dpop_proof(&k.private, &so).unwrap();
    let mut vo = verify_opts(&k, 1000);
    vo.access_token = None;
    vo.expected_jkt = None;
    assert!(verify_dpop_proof(&proof, &vo).is_ok());
    // Access token supplied but proof has no ath -> mismatch.
    vo.access_token = Some("tok".into());
    assert_eq!(code(&proof, &vo), codes::DPOP_ATH_MISMATCH);
}

#[test]
fn claim_mismatches() {
    let k = key();
    let proof = sign_dpop_proof(&k.private, &sign_opts(1000)).unwrap();
    let mut vo = verify_opts(&k, 1000);
    vo.method = "GET".into();
    assert_eq!(code(&proof, &vo), codes::DPOP_CLAIM_MISMATCH);
    let mut vo = verify_opts(&k, 1000);
    vo.htu = "https://api.example.co.kr/other".into();
    assert_eq!(code(&proof, &vo), codes::DPOP_CLAIM_MISMATCH);
    vo.htu = "https://evil.example/mcp".into();
    assert_eq!(code(&proof, &vo), codes::DPOP_CLAIM_MISMATCH);
    vo.htu = "http://api.example.co.kr/mcp".into();
    assert_eq!(code(&proof, &vo), codes::DPOP_CLAIM_MISMATCH);
    // Query, fragment, case and default port are ignored.
    vo.htu = "HTTPS://API.example.co.kr:443/mcp?x=1#f".into();
    assert!(verify_dpop_proof(&proof, &vo).is_ok());
}

#[test]
fn iat_window() {
    let k = key();
    let proof = sign_dpop_proof(&k.private, &sign_opts(1000)).unwrap();
    assert!(verify_dpop_proof(&proof, &verify_opts(&k, 1060)).is_ok());
    assert!(verify_dpop_proof(&proof, &verify_opts(&k, 940)).is_ok());
    assert_eq!(code(&proof, &verify_opts(&k, 1061)), codes::DPOP_EXPIRED);
    assert_eq!(code(&proof, &verify_opts(&k, 939)), codes::DPOP_EXPIRED);
}

#[test]
fn ath_and_key_mismatch() {
    let k = key();
    let proof = sign_dpop_proof(&k.private, &sign_opts(1000)).unwrap();
    let mut vo = verify_opts(&k, 1000);
    vo.access_token = Some("other-token".into());
    assert_eq!(code(&proof, &vo), codes::DPOP_ATH_MISMATCH);
    let mut vo = verify_opts(&k, 1000);
    vo.expected_jkt = Some(key().jkt);
    assert_eq!(code(&proof, &vo), codes::DPOP_KEY_MISMATCH);
}

#[test]
fn tampered_or_wrong_key_signature() {
    let k = key();
    let proof = sign_dpop_proof(&k.private, &sign_opts(1000)).unwrap();
    let parts: Vec<&str> = proof.split('.').collect();
    let other_claims = b64::url_encode(
        br#"{"htm":"POST","htu":"https://api.example.co.kr/mcp","iat":1000,"jti":"x"}"#,
    );
    let tampered = format!("{}.{other_claims}.{}", parts[0], parts[2]);
    assert_eq!(
        code(&tampered, &verify_opts(&k, 1000)),
        codes::DPOP_INVALID_SIGNATURE
    );
    // Header jwk of key A, signature by key B.
    let other = key();
    let header = format!(
        r#"{{"alg":"EdDSA","typ":"dpop+jwt","jwk":{}}}"#,
        public_jwk_json(&k)
    );
    let forged = craft(
        &other.signing,
        &header,
        r#"{"htm":"POST","htu":"https://api.example.co.kr/mcp","iat":1000,"jti":"x"}"#,
    );
    let mut vo = verify_opts(&k, 1000);
    vo.access_token = None;
    assert_eq!(code(&forged, &vo), codes::DPOP_INVALID_SIGNATURE);
}

#[test]
fn header_checks() {
    let k = key();
    let claims = r#"{"htm":"POST","htu":"https://api.example.co.kr/mcp","iat":1000,"jti":"x"}"#;
    let jwk = public_jwk_json(&k);
    let mut vo = verify_opts(&k, 1000);
    vo.access_token = None;
    let c = |header: String, vo: &DpopVerifyOptions| code(&craft(&k.signing, &header, claims), vo);
    assert_eq!(
        c(format!(r#"{{"alg":"EdDSA","typ":"JWT","jwk":{jwk}}}"#), &vo),
        codes::DPOP_MALFORMED
    );
    assert_eq!(
        c(format!(r#"{{"alg":"EdDSA","jwk":{jwk}}}"#), &vo),
        codes::DPOP_MALFORMED
    );
    assert_eq!(
        c(r#"{"alg":"EdDSA","typ":"dpop+jwt"}"#.to_string(), &vo),
        codes::DPOP_MALFORMED
    );
    let private_jwk = k.private.clone();
    assert_eq!(
        c(
            format!(r#"{{"alg":"EdDSA","typ":"dpop+jwt","jwk":{private_jwk}}}"#),
            &vo
        ),
        codes::DPOP_MALFORMED
    );
    assert_eq!(
        c(
            format!(r#"{{"alg":"none","typ":"dpop+jwt","jwk":{jwk}}}"#),
            &vo
        ),
        codes::DPOP_UNSUPPORTED_ALG
    );
    assert_eq!(
        c(
            format!(r#"{{"alg":"HS256","typ":"dpop+jwt","jwk":{jwk}}}"#),
            &vo
        ),
        codes::DPOP_UNSUPPORTED_ALG
    );
    // Ed25519 key with alg ES256 -> key/alg mismatch.
    assert_eq!(
        c(
            format!(r#"{{"alg":"ES256","typ":"dpop+jwt","jwk":{jwk}}}"#),
            &vo
        ),
        codes::DPOP_MALFORMED
    );
    vo.allowed_algs = vec!["ES256".into()];
    assert_eq!(
        c(
            format!(r#"{{"alg":"EdDSA","typ":"dpop+jwt","jwk":{jwk}}}"#),
            &vo
        ),
        codes::DPOP_UNSUPPORTED_ALG
    );
}

#[test]
fn claim_shape_checks() {
    let k = key();
    let header = format!(
        r#"{{"alg":"EdDSA","typ":"dpop+jwt","jwk":{}}}"#,
        public_jwk_json(&k)
    );
    let mut vo = verify_opts(&k, 1000);
    vo.access_token = None;
    let c = |claims: &str| code(&craft(&k.signing, &header, claims), &vo);
    let long_jti = "j".repeat(MAX_JTI_LEN + 1);
    for claims in [
        r#"{"htm":"POST","htu":"https://api.example.co.kr/mcp","iat":1000}"#.to_string(),
        r#"{"htm":"POST","htu":"https://api.example.co.kr/mcp","iat":1000,"jti":""}"#.to_string(),
        format!(
            r#"{{"htm":"POST","htu":"https://api.example.co.kr/mcp","iat":1000,"jti":"{long_jti}"}}"#
        ),
        r#"{"htm":"POST","htu":"https://api.example.co.kr/mcp","iat":"1000","jti":"x"}"#
            .to_string(),
        r#"{"htm":"POST","iat":1000,"jti":"x"}"#.to_string(),
        r#"{"htm":"POST","htu":"https://api.example.co.kr/mcp","iat":1000,"jti":"x","nonce":1}"#
            .to_string(),
        "[1]".to_string(),
    ] {
        assert_eq!(c(&claims), codes::DPOP_MALFORMED, "claims {claims}");
    }
    let max_jti = "j".repeat(MAX_JTI_LEN);
    assert!(verify_dpop_proof(
        &craft(
            &k.signing,
            &header,
            &format!(r#"{{"htm":"POST","htu":"{HTU}","iat":1000,"jti":"{max_jti}"}}"#)
        ),
        &vo
    )
    .is_ok());
}

#[test]
fn malformed_proofs() {
    let k = key();
    let vo = verify_opts(&k, 1000);
    assert_eq!(code("a.b", &vo), codes::DPOP_MALFORMED);
    assert_eq!(code("", &vo), codes::DPOP_MALFORMED);
    assert_eq!(
        code(&"a".repeat(MAX_PROOF_LEN + 1), &vo),
        codes::DPOP_MALFORMED
    );
}

#[test]
fn es256_proof_verifies() {
    use p256::ecdsa::{signature::Signer as _, Signature, SigningKey};
    let sk = SigningKey::from_slice(&[9u8; 32]).unwrap();
    let point = sk.verifying_key().to_encoded_point(false);
    let jwk = format!(
        r#"{{"kty":"EC","crv":"P-256","x":"{}","y":"{}"}}"#,
        b64::url_encode(point.x().unwrap()),
        b64::url_encode(point.y().unwrap())
    );
    let header = format!(r#"{{"alg":"ES256","typ":"dpop+jwt","jwk":{jwk}}}"#);
    let claims = format!(r#"{{"htm":"POST","htu":"{HTU}","iat":1000,"jti":"e1"}}"#);
    let input = format!(
        "{}.{}",
        b64::url_encode(header.as_bytes()),
        b64::url_encode(claims.as_bytes())
    );
    let sig: Signature = sk.sign(input.as_bytes());
    let proof = format!("{input}.{}", b64::url_encode(&sig.to_bytes()));
    let k = key();
    let mut vo = verify_opts(&k, 1000);
    vo.access_token = None;
    vo.expected_jkt = Some(jwk::jwk_thumbprint(&jwk).unwrap());
    assert_eq!(verify_dpop_proof(&proof, &vo).unwrap().jti, "e1");
}

#[test]
fn normalizes_htu() {
    assert_eq!(
        normalize_htu("https://A.example:443").as_deref(),
        Some("https://a.example/")
    );
    assert_eq!(
        normalize_htu("http://a.example:80/p?q#f").as_deref(),
        Some("http://a.example/p")
    );
    assert_eq!(
        normalize_htu("https://a.example:8443/p").as_deref(),
        Some("https://a.example:8443/p")
    );
    assert_eq!(
        normalize_htu("https://a.example/P").as_deref(),
        Some("https://a.example/P")
    );
    assert!(normalize_htu("/mcp").is_none());
    assert!(normalize_htu("https:///p").is_none());
    assert!(normalize_htu("https://user@a.example/").is_none());
    assert!(normalize_htu("ht tp://a/").is_none());
}

#[test]
fn sign_rejects_non_ed25519_key() {
    let e = sign_dpop_proof(r#"{"kty":"EC","crv":"P-256","d":"AA"}"#, &sign_opts(1)).unwrap_err();
    assert_eq!(e.code, codes::JWK_MALFORMED);
}
