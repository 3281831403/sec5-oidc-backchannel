"""Public smoke tests for back-channel logout token handling."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json

from bclogout import apply_logout, plan_fanout, verify_logout_token

KEYS = {"k1": "s3cr3t"}
ISSUER = "https://idp.example.com"
EVENT = "http://schemas.openid.net/event/backchannel-logout"


def make_token(claims, kid="k1", secret="s3cr3t", alg="HS256"):
    """Build a compact token with a hex HMAC-SHA256 signature."""

    def encode(value):
        raw = json.dumps(value, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    signing = encode({"alg": alg, "kid": kid}) + "." + encode(claims)
    mac = hmac.new(
        secret.encode("utf-8"), signing.encode("ascii"), hashlib.sha256
    ).hexdigest()
    return signing + "." + mac


def base_claims(**overrides):
    claims = {
        "iss": ISSUER,
        "aud": "rp-1",
        "iat": 990,
        "exp": 1060,
        "sub": "alice",
        "sid": "s-1",
        "jti": "j-1",
        "events": {EVENT: {}},
    }
    claims.update(overrides)
    return claims


def make_policy(**overrides):
    value = {"now": 1000, "issuers": [ISSUER], "audiences": ["rp-1"]}
    value.update(overrides)
    return value


def test_valid_token_is_accepted_and_replay_is_refused():
    replay = set()
    policy = make_policy(replay=replay)
    token = make_token(base_claims())

    first = verify_logout_token(token, KEYS, policy)

    assert first["ok"] is True
    assert first["reason"] is None
    assert first["claims"]["sid"] == "s-1"
    assert "j-1" in replay

    second = verify_logout_token(token, KEYS, policy)

    assert second["ok"] is False
    assert second["reason"] == "jti"


def test_audience_outside_policy_is_refused():
    token = make_token(base_claims(aud="rp-evil"))

    result = verify_logout_token(token, KEYS, make_policy())

    assert result["ok"] is False
    assert result["reason"] == "audience"
    assert result["claims"] is None


def test_token_without_subject_or_session_is_refused():
    claims = base_claims()
    claims.pop("sub")
    claims.pop("sid")
    token = make_token(claims)

    result = verify_logout_token(token, KEYS, make_policy())

    assert result["ok"] is False
    assert result["reason"] == "subject"


def test_fanout_emits_one_entry_per_client():
    claims = base_claims(sid="s-1", sub="alice", aud=["c1", "c2"])
    clients = [
        {"client_id": "c2"},
        {"client_id": "c1"},
        {"client_id": "c1"},
        {"client_id": "c3"},
    ]

    plan = plan_fanout(claims, clients)

    assert plan == [
        {"client_id": "c1", "sub": "alice", "sid": "s-1"},
        {"client_id": "c2", "sub": "alice", "sid": "s-1"},
    ]


def test_logout_clears_the_session_index():
    state = {
        "sessions": {"alice": {"s-1": "c1", "s-2": "c2"}},
        "sid_index": {"s-1": "alice", "s-2": "alice"},
        "revoked": [],
    }
    plan = [{"client_id": "c1", "sub": "alice", "sid": "s-1"}]

    result = apply_logout(state, plan)

    assert result["sessions"] == {"alice": {"s-2": "c2"}}
    assert result["sid_index"] == {"s-2": "alice"}
    assert result["revoked"] == ["s-1"]
    assert state["sid_index"] == {"s-1": "alice", "s-2": "alice"}