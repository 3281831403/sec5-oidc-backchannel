"""Back-channel logout token validation and logout propagation helpers."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
from collections.abc import Mapping, Sequence

LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout"

_MISSING = object()


def _b64_json(segment):
    """Decode one base64url segment into JSON."""
    padding = "=" * (-len(segment) % 4)
    try:
        raw = base64.urlsafe_b64decode(segment + padding)
        return json.loads(raw.decode("utf-8"))
    except (ValueError, binascii.Error, UnicodeDecodeError) as exc:
        raise ValueError("segment is not decodable JSON") from exc


def _split(token):
    """Split a compact token into its three segments."""
    if not isinstance(token, str):
        raise ValueError("token must be a compact string")
    parts = token.split(".")
    if len(parts) != 3 or not all(parts):
        raise ValueError("compact token must have three non-empty segments")
    return parts


def _signing_input(parts):
    """Return the bytes covered by the token signature."""
    return (parts[0] + "." + parts[1]).encode("ascii")


def _audiences(claims):
    """Return the declared audiences as a list of non-empty strings."""
    aud = claims.get("aud")
    if isinstance(aud, str):
        return [aud] if aud else []
    if isinstance(aud, (list, tuple)) and all(
        isinstance(item, str) and item for item in aud
    ):
        return list(aud)
    return []


def _reject(reason):
    """Return a rejection result."""
    return {"ok": False, "reason": reason, "claims": None}


def parse_logout_token(jwt_like):
    """Return the claim mapping carried by a logout token."""
    if isinstance(jwt_like, Mapping):
        return dict(jwt_like)
    if isinstance(jwt_like, (bytes, bytearray)):
        try:
            jwt_like = bytes(jwt_like).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("token is not valid UTF-8") from exc
    if not isinstance(jwt_like, str):
        raise ValueError("token must be a compact string or a claim mapping")
    parts = _split(jwt_like)
    claims = _b64_json(parts[1])
    if not isinstance(claims, dict):
        raise ValueError("token payload must be a JSON object")
    return claims


def verify_logout_token(token, keys, policy):
    """Validate a logout token and return an accept/reject result."""
    if not isinstance(policy, Mapping):
        raise ValueError("policy must be a mapping")
    if not isinstance(keys, Mapping):
        raise ValueError("keys must be a mapping")
    now = policy.get("now", _MISSING)
    if now is _MISSING or isinstance(now, bool) or not isinstance(now, int):
        raise ValueError("policy must carry an integer now")
    leeway = policy.get("leeway", 0)
    if isinstance(leeway, bool) or not isinstance(leeway, int) or leeway < 0:
        raise ValueError("leeway must be a non-negative integer")
    algorithms = list(policy.get("algorithms", ("HS256",)))
    issuers = list(policy.get("issuers", ()))
    audiences = list(policy.get("audiences", ()))

    if isinstance(token, Mapping):
        claims = dict(token)
    else:
        try:
            parts = _split(token)
            header = _b64_json(parts[0])
            claims = _b64_json(parts[1])
        except ValueError:
            return _reject("malformed")
        if not isinstance(header, dict) or not isinstance(claims, dict):
            return _reject("malformed")
        if header.get("alg") not in algorithms:
            return _reject("alg")
        kid = header.get("kid")
        if not isinstance(kid, str) or kid not in keys:
            return _reject("kid")
        secret = keys[kid]
        if not isinstance(secret, str) or not secret:
            return _reject("kid")
        expected = hmac.new(
            secret.encode("utf-8"), _signing_input(parts), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(expected, parts[2]):
            return _reject("signature")

    issuer = claims.get("iss")
    if not isinstance(issuer, str) or issuer not in issuers:
        return _reject("issuer")

    declared = _audiences(claims)
    aud = claims.get("aud")
    if (
        not declared
        or not isinstance(aud, (str, list, tuple))
        or any(item not in audiences for item in declared)
    ):
        return _reject("audience")

    issued = claims.get("iat")
    if isinstance(issued, bool) or not isinstance(issued, int):
        return _reject("issued-at")
    if issued > now + leeway:
        return _reject("issued-at")

    expiry = claims.get("exp")
    if isinstance(expiry, bool) or not isinstance(expiry, int):
        return _reject("expired")
    if expiry <= now:
        return _reject("expired")

    events = claims.get("events")
    if not isinstance(events, Mapping):
        return _reject("events")
    if not any(
        isinstance(name, str)
        and name.lower() == LOGOUT_EVENT.lower()
        and isinstance(value, Mapping)
        for name, value in events.items()
    ):
        return _reject("events")

    sub = claims.get("sub")
    sid = claims.get("sid")
    if not (isinstance(sub, str) and sub) and not (isinstance(sid, str) and sid):
        return _reject("subject")

    jti = claims.get("jti")
    if not isinstance(jti, str) or not jti:
        return _reject("jti")
    replay = policy.get("replay")
    if replay is not None:
        if jti in replay:
            return _reject("jti")
        replay.add(jti)

    return {"ok": True, "reason": None, "claims": claims}


def plan_fanout(claims, clients):
    """Return one logout entry per affected client, ordered by client id."""
    if not isinstance(claims, Mapping):
        raise ValueError("claims must be a mapping")
    if not isinstance(clients, Sequence) or isinstance(clients, (str, bytes)):
        raise ValueError("clients must be a sequence")

    declared = set(_audiences(claims))
    sub = claims.get("sub")
    sid = claims.get("sid")
    subject = sub if isinstance(sub, str) and sub else None
    session = sid if isinstance(sid, str) and sid else None

    known = set()
    for record in clients:
        if not isinstance(record, Mapping):
            raise ValueError("each client must be a mapping")
        client_id = record.get("client_id")
        if not isinstance(client_id, str) or not client_id:
            raise ValueError("each client needs a client_id")
        known.add(client_id)

    return [
        {"client_id": client_id, "sub": subject, "sid": session}
        for client_id in sorted(known & declared)
    ]


def apply_logout(state, plan):
    """Return a new state with the planned sessions removed."""
    if not isinstance(state, Mapping):
        raise ValueError("state must be a mapping")
    if not isinstance(plan, Sequence) or isinstance(plan, (str, bytes)):
        raise ValueError("plan must be a sequence")

    sessions = {
        subject: dict(by_session)
        for subject, by_session in state.get("sessions", {}).items()
    }
    index = dict(state.get("sid_index", {}))
    revoked = list(state.get("revoked", []))
    removed = set()

    for entry in plan:
        if not isinstance(entry, Mapping):
            raise ValueError("each plan entry must be a mapping")
        sid = entry.get("sid")
        sub = entry.get("sub")
        client_id = entry.get("client_id")
        if isinstance(sid, str) and sid:
            owner = index.get(sid)
            if owner is None:
                for subject, by_session in sessions.items():
                    if sid in by_session:
                        owner = subject
                        break
            found = sid in index
            if owner is not None and sid in sessions.get(owner, {}):
                sessions[owner].pop(sid, None)
                found = True
            index.pop(sid, None)
            if found:
                removed.add(sid)
            continue
        if (
            isinstance(sub, str)
            and sub
            and isinstance(client_id, str)
            and client_id
        ):
            for target, client in list(sessions.get(sub, {}).items()):
                if client == client_id:
                    sessions[sub].pop(target, None)
                    index.pop(target, None)
                    removed.add(target)

    sessions = {
        subject: by_session
        for subject, by_session in sessions.items()
        if by_session
    }
    return {
        "sessions": sessions,
        "sid_index": index,
        "revoked": sorted(set(revoked) | removed),
    }


def batch_logout(items):
    """Validate and apply several independent logout requests."""
    if not isinstance(items, Sequence) or isinstance(items, (str, bytes)):
        raise ValueError("items must be a sequence")
    results = []
    for item in items:
        if not isinstance(item, Mapping):
            results.append(
                {"ok": False, "reason": "malformed", "plan": [], "state": None}
            )
            continue
        raw_policy = item.get("policy")
        policy = dict(raw_policy) if isinstance(raw_policy, Mapping) else {}
        try:
            verified = verify_logout_token(
                item.get("token"), item.get("keys", {}), policy
            )
        except ValueError:
            results.append(
                {"ok": False, "reason": "malformed", "plan": [], "state": None}
            )
            continue
        if not verified["ok"]:
            results.append(
                {
                    "ok": False,
                    "reason": verified["reason"],
                    "plan": [],
                    "state": None,
                }
            )
            continue
        plan = plan_fanout(verified["claims"], item.get("clients", []))
        state = item.get("state", {"sessions": {}, "sid_index": {}, "revoked": []})
        results.append(
            {
                "ok": True,
                "reason": None,
                "plan": plan,
                "state": apply_logout(state, plan),
            }
        )
    return results
