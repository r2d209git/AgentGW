use super::*;
use crate::jwk::{generate_ed25519_jwk, jwk_thumbprint, public_jwk};

const AUTH: &str = "example.com";
const NOW: i64 = 1_700_000_000;

fn window() -> Window {
    Window {
        now: NOW,
        max_validity_s: 86_400,
        clock_skew_s: 60,
    }
}

struct Keys {
    private_jwks: String,
    public_jwks: String,
    public: Vec<String>,
    thumbprints: Vec<String>,
}

fn keys(n: usize) -> Keys {
    let privs: Vec<String> = (0..n)
        .map(|_| generate_ed25519_jwk(None).expect("keygen"))
        .collect();
    let pubs: Vec<String> = privs.iter().map(|p| public_jwk(p).expect("pub")).collect();
    Keys {
        private_jwks: format!("{{\"keys\":[{}]}}", privs.join(",")),
        public_jwks: format!("{{\"keys\":[{}]}}", pubs.join(",")),
        thumbprints: pubs
            .iter()
            .map(|p| jwk_thumbprint(p).expect("tp"))
            .collect(),
        public: pubs,
    }
}

fn verify(si: &str, sig: &str, jwks: &str) -> Result<Vec<String>> {
    verify_directory_signatures(AUTH, si, sig, jwks, &window())
}

fn sign(k: &Keys, created: i64, expires: i64) -> (String, String) {
    sign_directory_response(AUTH, &k.private_jwks, created, expires).expect("sign")
}

#[test]
fn round_trip_returns_all_thumbprints_in_order() {
    let k = keys(2);
    let (si, sig) = sign(&k, NOW, NOW + 3600);
    assert!(si.starts_with("binding0=(\"@authority\";req);created="));
    assert!(si.contains("tag=\"http-message-signatures-directory\""));
    assert_eq!(verify(&si, &sig, &k.public_jwks).unwrap(), k.thumbprints);
}

#[test]
fn authority_is_case_insensitive_but_bound() {
    let k = keys(1);
    let (si, sig) = sign_directory_response("Example.COM", &k.private_jwks, NOW, NOW + 60).unwrap();
    assert_eq!(verify(&si, &sig, &k.public_jwks).unwrap().len(), 1);
    for other in ["evil.com", "example.com:8443"] {
        let r = verify_directory_signatures(other, &si, &sig, &k.public_jwks, &window());
        assert!(r.unwrap().is_empty(), "{other}");
    }
}

#[test]
fn signature_base_matches_rfc9421_layout() {
    let k = keys(1);
    let (si, sig) = sign(&k, NOW, NOW + 60);
    let raw = si.strip_prefix("binding0=").unwrap();
    let expected = format!("\"@authority\";req: example.com\n\"@signature-params\": {raw}");
    assert_eq!(base(AUTH, raw), expected);
    let b64sig = sig
        .strip_prefix("binding0=:")
        .unwrap()
        .trim_end_matches(':');
    let sig = Signature::from_slice(&b64::std_decode(b64sig).unwrap()).unwrap();
    let jwks = jwk::parse_jwks(&k.public_jwks).unwrap();
    let PublicKey::Ed25519(vk) = &jwks[0].key else {
        panic!("expected Ed25519")
    };
    assert!(vk.verify_strict(expected.as_bytes(), &sig).is_ok());
}

#[test]
fn tampered_params_or_signature_are_skipped() {
    let k = keys(1);
    let (si, sig) = sign(&k, NOW, NOW + 60);
    let si_t = si.replace(
        &format!("expires={}", NOW + 60),
        &format!("expires={}", NOW + 61),
    );
    assert!(verify(&si_t, &sig, &k.public_jwks).unwrap().is_empty());
    let pos = sig.len() - 5;
    let flip = if &sig[pos..pos + 1] == "A" { "B" } else { "A" };
    let sig_t = format!("{}{}{}", &sig[..pos], flip, &sig[pos + 1..]);
    assert!(verify(&si, &sig_t, &k.public_jwks).unwrap().is_empty());
}

#[test]
fn wrong_tag_and_wrong_components_are_skipped() {
    let k = keys(1);
    let (si, sig) = sign(&k, NOW, NOW + 60);
    let cases = [
        si.replace("http-message-signatures-directory", "web-bot-auth"),
        si.replace("(\"@authority\";req)", "(\"@authority\")"),
        si.replace("(\"@authority\";req)", "(\"@authority\";req \"@path\")"),
        si.replace("alg=\"ed25519\"", "alg=\"rsa-pss-sha512\""),
    ];
    for c in cases {
        assert!(verify(&c, &sig, &k.public_jwks).unwrap().is_empty(), "{c}");
    }
}

#[test]
fn missing_expires_expired_and_long_validity_are_skipped() {
    let k = keys(1);
    let (si, sig) = sign(&k, NOW, NOW + 60);
    let no_exp = si.replace(&format!(";expires={}", NOW + 60), "");
    assert!(verify(&no_exp, &sig, &k.public_jwks).unwrap().is_empty());

    let rejected = [
        (NOW - 120, NOW - 1),
        (NOW, NOW + 86_401),
        (NOW + 61, NOW + 600),
    ];
    for (created, expires) in rejected {
        let (si, sig) = sign(&k, created, expires);
        let r = verify(&si, &sig, &k.public_jwks).unwrap();
        assert!(r.is_empty(), "created={created} expires={expires}");
    }
    let accepted = [(NOW + 60, NOW + 600), (NOW - 100, NOW), (NOW, NOW + 86_400)];
    for (created, expires) in accepted {
        let (si, sig) = sign(&k, created, expires);
        let r = verify(&si, &sig, &k.public_jwks).unwrap();
        assert_eq!(r.len(), 1, "created={created} expires={expires}");
    }
}

#[test]
fn foreign_keyid_is_skipped_partial_set_kept() {
    let signer = keys(1);
    let served = keys(1);
    let (si, sig) = sign(&signer, NOW, NOW + 60);
    assert!(verify(&si, &sig, &served.public_jwks).unwrap().is_empty());
    // Directory serving both keys but signed only by `signer`.
    let both = format!("{{\"keys\":[{},{}]}}", signer.public[0], served.public[0]);
    assert_eq!(verify(&si, &sig, &both).unwrap(), signer.thumbprints);
}

#[test]
fn duplicate_labels_are_malformed() {
    let k = keys(1);
    let (si, sig) = sign(&k, NOW, NOW + 60);
    let e = verify(&format!("{si}, {si}"), &sig, &k.public_jwks).unwrap_err();
    assert_eq!(e.code, codes::SIGNATURE_MALFORMED);
    let e = verify(&si, &format!("{sig}, {sig}"), &k.public_jwks).unwrap_err();
    assert_eq!(e.code, codes::SIGNATURE_MALFORMED);
}

#[test]
fn more_than_32_members_is_malformed() {
    let k = keys(1);
    let (si, sig) = sign(&k, NOW, NOW + 60);
    let raw = si.strip_prefix("binding0=").unwrap();
    let many: Vec<String> = (0..33).map(|i| format!("b{i}={raw}")).collect();
    let e = verify(&many.join(", "), &sig, &k.public_jwks).unwrap_err();
    assert_eq!(e.code, codes::SIGNATURE_MALFORMED);

    let k32 = keys(32);
    let (si, sig) = sign(&k32, NOW, NOW + 60);
    assert_eq!(verify(&si, &sig, &k32.public_jwks).unwrap().len(), 32);
    let k33 = keys(33);
    let e = sign_directory_response(AUTH, &k33.private_jwks, NOW, NOW + 60).unwrap_err();
    assert_eq!(e.code, codes::JWK_MALFORMED);
}

#[test]
fn malformed_inputs_raise() {
    let k = keys(1);
    let (si, sig) = sign(&k, NOW, NOW + 60);
    let code = |r: Result<Vec<String>>| r.unwrap_err().code;
    assert_eq!(
        code(verify("binding0=(", &sig, &k.public_jwks)),
        codes::SIGNATURE_MALFORMED
    );
    assert_eq!(
        code(verify(&si, "binding0=:@@:", &k.public_jwks)),
        codes::SIGNATURE_MALFORMED
    );
    assert_eq!(code(verify(&si, &sig, "[]")), codes::JWK_MALFORMED);
    assert_eq!(code(verify(&si, &sig, "{}")), codes::JWK_MALFORMED);
    let bad_auth = verify_directory_signatures("a b", &si, &sig, &k.public_jwks, &window());
    assert_eq!(code(bad_auth), codes::INVALID_ARGUMENT);
    // Signature member missing for the label: skipped, not an error.
    assert!(verify(&si, "other=:AAAA:", &k.public_jwks)
        .unwrap()
        .is_empty());
    assert!(verify("", "", &k.public_jwks).unwrap().is_empty());
}

#[test]
fn sign_rejects_bad_arguments() {
    let k = keys(1);
    let e = sign_directory_response(AUTH, &k.private_jwks, NOW, NOW).unwrap_err();
    assert_eq!(e.code, codes::INVALID_ARGUMENT);
    let e = sign_directory_response(AUTH, &k.public_jwks, NOW, NOW + 1).unwrap_err();
    assert_eq!(e.code, codes::JWK_MALFORMED);
    let e = sign_directory_response(AUTH, "{\"keys\":[]}", NOW, NOW + 1).unwrap_err();
    assert_eq!(e.code, codes::JWK_MALFORMED);
}
