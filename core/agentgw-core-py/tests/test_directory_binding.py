"""Binding tests for signed key directory responses."""

import json

import agentgw_core
import pytest

AUTH = "example.com"
NOW = 1_700_000_000


def make_keys(n):
    privs = [json.loads(agentgw_core.generate_ed25519_jwk()) for _ in range(n)]
    pubs = [json.loads(agentgw_core.public_jwk(json.dumps(p))) for p in privs]
    thumbs = [agentgw_core.jwk_thumbprint(json.dumps(p)) for p in pubs]
    return json.dumps({"keys": privs}), json.dumps({"keys": pubs}), thumbs


def test_round_trip_returns_thumbprints():
    priv, pub, thumbs = make_keys(2)
    si, sig = agentgw_core.sign_directory_response(AUTH, priv, NOW, NOW + 3600)
    assert f'expires={NOW + 3600}' in si
    assert f'keyid="{thumbs[0]}"' in si
    assert agentgw_core.verify_directory_signatures(AUTH, si, sig, pub, NOW) == thumbs


def test_defaults_enforce_validity_and_skew():
    priv, pub, _ = make_keys(1)
    si, sig = agentgw_core.sign_directory_response(AUTH, priv, NOW, NOW + 86401)
    assert agentgw_core.verify_directory_signatures(AUTH, si, sig, pub, NOW) == []
    assert len(agentgw_core.verify_directory_signatures(AUTH, si, sig, pub, NOW, max_validity_s=90000)) == 1
    si, sig = agentgw_core.sign_directory_response(AUTH, priv, NOW + 61, NOW + 600)
    assert agentgw_core.verify_directory_signatures(AUTH, si, sig, pub, NOW) == []
    assert len(agentgw_core.verify_directory_signatures(AUTH, si, sig, pub, NOW, clock_skew_s=120)) == 1


def test_expired_wrong_authority_and_foreign_key_skipped():
    priv, pub, _ = make_keys(1)
    _, other_pub, _ = make_keys(1)
    si, sig = agentgw_core.sign_directory_response(AUTH, priv, NOW - 100, NOW - 1)
    assert agentgw_core.verify_directory_signatures(AUTH, si, sig, pub, NOW) == []
    si, sig = agentgw_core.sign_directory_response(AUTH, priv, NOW, NOW + 60)
    assert agentgw_core.verify_directory_signatures("other.example", si, sig, pub, NOW) == []
    assert agentgw_core.verify_directory_signatures(AUTH, si, sig, other_pub, NOW) == []
    wrong_tag = si.replace("http-message-signatures-directory", "web-bot-auth")
    assert agentgw_core.verify_directory_signatures(AUTH, wrong_tag, sig, pub, NOW) == []


@pytest.mark.parametrize(
    ("mutate", "code"),
    [
        (lambda si, sig, pub: (f"{si}, {si}", sig, pub), "signature_malformed"),
        (lambda si, sig, pub: ("binding0=(", sig, pub), "signature_malformed"),
        (lambda si, sig, pub: (si, sig, "{}"), "jwk_malformed"),
        (
            lambda si, sig, pub: (", ".join(f"b{i}={si.split('=', 1)[1]}" for i in range(33)), sig, pub),
            "signature_malformed",
        ),
    ],
)
def test_malformed_inputs_raise(mutate, code):
    priv, pub, _ = make_keys(1)
    si, sig = agentgw_core.sign_directory_response(AUTH, priv, NOW, NOW + 60)
    si, sig, pub = mutate(si, sig, pub)
    with pytest.raises(agentgw_core.AciCoreError) as exc:
        agentgw_core.verify_directory_signatures(AUTH, si, sig, pub, NOW)
    assert exc.value.code == code


def test_sign_argument_errors():
    priv, pub, _ = make_keys(1)
    with pytest.raises(agentgw_core.AciCoreError) as exc:
        agentgw_core.sign_directory_response(AUTH, priv, NOW, NOW)
    assert exc.value.code == "invalid_argument"
    with pytest.raises(agentgw_core.AciCoreError) as exc:
        agentgw_core.sign_directory_response(AUTH, pub, NOW, NOW + 1)
    assert exc.value.code == "jwk_malformed"
