//! Base64 helpers (standard for SF byte sequences, base64url for JOSE).

use base64::alphabet;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, URL_SAFE_NO_PAD};
use base64::engine::DecodePaddingMode;
use base64::Engine;

/// Standard alphabet, padding emitted, padding optional when decoding
/// (RFC 8941 parsers SHOULD accept unpadded byte sequences).
const STD_LENIENT: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_encode_padding(true)
        .with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// base64url, no padding emitted, padding tolerated when decoding JWK members.
const URL_LENIENT: GeneralPurpose = GeneralPurpose::new(
    &alphabet::URL_SAFE,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

pub fn std_encode(data: &[u8]) -> String {
    STD_LENIENT.encode(data)
}

pub fn std_decode(text: &str) -> Option<Vec<u8>> {
    STD_LENIENT.decode(text).ok()
}

pub fn url_encode(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// Strict base64url without padding (JWS compact segments).
pub fn url_decode_strict(text: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(text).ok()
}

/// base64url, padding optional (JWK members).
pub fn url_decode_lenient(text: &str) -> Option<Vec<u8>> {
    URL_LENIENT.decode(text).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_and_padding() {
        assert_eq!(std_encode(b"ab"), "YWI=");
        assert_eq!(std_decode("YWI=").unwrap(), b"ab");
        assert_eq!(std_decode("YWI").unwrap(), b"ab");
        assert_eq!(url_encode(&[0xfb, 0xff]), "-_8");
        assert_eq!(url_decode_strict("-_8").unwrap(), vec![0xfb, 0xff]);
        assert!(url_decode_strict("-_8=").is_none());
        assert_eq!(url_decode_lenient("-_8=").unwrap(), vec![0xfb, 0xff]);
        assert!(std_decode("!!").is_none());
    }
}
