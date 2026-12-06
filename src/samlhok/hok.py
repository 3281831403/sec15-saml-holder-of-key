"""SAML holder-of-key confirmation.

Six ordered stages: assertion parse, confirmation method, key material,
signature, policy checks and session issue.
"""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid holder of key assertion"
STAGES = ("assertion", "confirmation", "key", "signature", "policy", "issue")
METHOD_HOK = "urn:oasis:names:tc:SAML:2.0:cm:holder-of-key"
METHOD_BEARER = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
METHODS = (METHOD_HOK, METHOD_BEARER)
KEY_TYPES = ("rsa", "ecdsa")
KEY_SIZE = {"rsa": (2048, 4096), "ecdsa": (256, 384)}
DIGESTS = ("sha256", "sha384")
MAX_AUDIENCES = 2
MIN_LIFETIME = 60
MAX_LIFETIME = 3600
IDENT = re.compile(r"^[A-Za-z0-9._-]{8,40}$")
NAME = re.compile(r"^[A-Za-z0-9._@:-]{1,64}$")
THUMB = re.compile(r"^[0-9a-f]{32}$")


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _object(value, required, optional=()):
    if not isinstance(value, dict):
        _fail()
    if not set(required) <= set(value) <= set(required) | set(optional):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def profile():
    """Report stage order, confirmation vocabulary and key budgets."""
    return {
        "stages": list(STAGES),
        "methods": list(METHODS),
        "key_types": list(KEY_TYPES),
        "digests": list(DIGESTS),
        "lifetime": [MIN_LIFETIME, MAX_LIFETIME],
    }


def compile_policy(document):
    """Validate the verifier policy for holder-of-key assertions."""
    if not isinstance(document, dict) or set(document) != {"verifier"}:
        _fail()
    raw = _exact(
        document["verifier"],
        (
            "entity_id",
            "issuer",
            "audiences",
            "confirmation",
            "key_types",
            "digest_algorithms",
            "allow_delegation",
            "clockskew",
            "max_lifetime",
        ),
    )
    entity = _text(raw["entity_id"], 96)
    if not entity.startswith("https://"):
        _fail()
    issuer = _text(raw["issuer"], 96)
    if not issuer.startswith("https://"):
        _fail()
    audiences = []
    for item in _items(raw["audiences"], 1, MAX_AUDIENCES):
        text = _text(item, 96)
        if text in audiences:
            _fail()
        audiences.append(text)
    if raw["confirmation"] not in METHODS:
        _fail()
    types = []
    for item in _items(raw["key_types"], 1, len(KEY_TYPES)):
        if item not in KEY_TYPES or item in types:
            _fail()
        types.append(item)
    digests = []
    for item in _items(raw["digest_algorithms"], 1, len(DIGESTS)):
        if item not in DIGESTS or item in digests:
            _fail()
        digests.append(item)
    if not isinstance(raw["allow_delegation"], bool):
        _fail()
    skew = _int(raw["clockskew"], 0, 5)
    lifetime = _int(raw["max_lifetime"], MIN_LIFETIME, MAX_LIFETIME)
    return {
        "state": "parsed",
        "stage": "assertion",
        "stages": list(STAGES[:1]),
        "entity_id": entity,
        "issuer": issuer,
        "audiences": audiences,
        "confirmation": raw["confirmation"],
        "key_types": types,
        "digests": digests,
        "allow_delegation": raw["allow_delegation"],
        "clockskew": skew,
        "max_lifetime": lifetime,
    }


def parse_assertion(parsed, assertion, now):
    """Parse the assertion document and its subject entry."""
    if parsed.get("state") != "parsed":
        return parsed
    body = _exact(
        assertion,
        (
            "id",
            "version",
            "issuer",
            "audience",
            "recipient",
            "not_before",
            "not_on_or_after",
            "subject",
            "signature",
        ),
    )
    if body["version"] != "2.0":
        _fail()
    ident = _text(body["id"], 40, 8)
    if IDENT.match(ident) is None:
        _fail()
    subject = _object(body["subject"], ("name", "confirmations"), ("delegated",))
    name = _text(subject["name"], 64)
    if NAME.match(name) is None:
        _fail()
    if "delegated" in subject and not isinstance(subject["delegated"], bool):
        _fail()
    state = dict(parsed)
    state.update(
        {
            "state": "parsed_assertion",
            "stage": "assertion",
            "stages": list(STAGES[:1]),
            "id": ident,
            "issuer_value": body["issuer"],
            "audience": body["audience"],
            "recipient": body["recipient"],
            "not_before": _int(body["not_before"], 0, 10 ** 9),
            "not_on_or_after": _int(body["not_on_or_after"], 0, 10 ** 9),
            "subject": name,
            "confirmations": subject["confirmations"],
            "delegated": subject.get("delegated", False),
            "signature": body["signature"],
            "now": _int(now, 0, 10 ** 9),
        }
    )
    return state


def check_confirmation(parsed_assertion):
    """Require exactly one confirmation whose method the policy accepts."""
    if parsed_assertion.get("state") != "parsed_assertion":
        return parsed_assertion
    entries = _items(parsed_assertion["confirmations"], 1, 1)
    entry = _exact(entries[0], ("method", "key"))
    method = _text(entry["method"], 96)
    if method != parsed_assertion["confirmation"]:
        return _skip("confirmation", "method")
    state = dict(parsed_assertion)
    state.update(
        {
            "state": "confirmed",
            "stage": "confirmation",
            "stages": list(STAGES[:2]),
            "method": method,
            "key": entry["key"],
        }
    )
    return state


def check_key(confirmed):
    """Validate key type, size and digest, then derive its thumbprint."""
    if confirmed.get("state") != "confirmed":
        return confirmed
    key = _exact(confirmed["key"], ("type", "size", "digest"))
    if key["type"] not in confirmed["key_types"]:
        return _skip("key", "type")
    low, high = KEY_SIZE[key["type"]]
    size = _int(key["size"], 0, 16384)
    if not low <= size <= high:
        return _skip("key", "size")
    if key["digest"] not in confirmed["digests"]:
        return _skip("key", "digest")
    material = "{}:{}:{}".format(key["type"], size, key["digest"])
    thumb = hashlib.sha256(material.encode("ascii")).hexdigest()[:32]
    state = dict(confirmed)
    state.update(
        {
            "state": "keyed",
            "stage": "key",
            "stages": list(STAGES[:3]),
            "thumbprint": thumb,
        }
    )
    return state


def check_signature(keyed, assertion):
    """Verify the assertion digest signature."""
    if keyed.get("state") != "keyed":
        return keyed
    signature = _exact(assertion["signature"], ("algorithm", "digest"))
    if signature["algorithm"] not in keyed["digests"]:
        _fail()
    expected = hashlib.sha256(keyed["id"].encode("ascii")).hexdigest()[:32]
    if signature["digest"] != expected:
        return _skip("signature", "digest")
    state = dict(keyed)
    state.update(
        {
            "state": "signed",
            "stage": "signature",
            "stages": list(STAGES[:4]),
        }
    )
    return state


def check_policy(signed):
    """Apply issuer, audience, recipient, delegation and time rules."""
    if signed.get("state") != "signed":
        return signed
    if signed["issuer_value"] != signed["issuer"]:
        return _skip("policy", "issuer")
    if signed["audience"] not in signed["audiences"]:
        return _skip("policy", "audience")
    if signed["recipient"] != signed["entity_id"]:
        return _skip("policy", "recipient")
    if signed["delegated"] and not signed["allow_delegation"]:
        return _skip("policy", "delegation")
    if signed["not_on_or_after"] <= signed["not_before"]:
        _fail()
    if signed["now"] < signed["not_before"] - signed["clockskew"]:
        return _skip("policy", "window")
    if signed["now"] >= signed["not_on_or_after"]:
        return _skip("policy", "window")
    state = dict(signed)
    state.update(
        {
            "state": "checked",
            "stage": "policy",
            "stages": list(STAGES[:5]),
        }
    )
    return state


def issue_session(checked):
    """Issue a session bound to the confirmation key thumbprint."""
    if checked.get("state") != "checked":
        return checked
    remaining = checked["not_on_or_after"] - checked["now"]
    lifetime = min(remaining, checked["max_lifetime"])
    if lifetime < MIN_LIFETIME:
        _fail()
    digest = hashlib.sha256(
        "{}:{}:{}".format(checked["id"], checked["thumbprint"], checked["now"]).encode("ascii")
    ).hexdigest()[:24]
    return {
        "state": "issued",
        "stage": "issue",
        "stages": list(STAGES),
        "allowed": True,
        "session": "hok_" + digest,
        "subject": checked["subject"],
        "issuer": checked["issuer"],
        "thumbprint": checked["thumbprint"],
        "lifetime": lifetime,
        "expires_at": checked["now"] + lifetime,
    }


def run_hok(document, assertion, now):
    """Drive assertion, confirmation, key, signature, policy and issue."""
    try:
        parsed = compile_policy(document)
    except (ValueError, TypeError):
        return _rejected("assertion", "malformed_policy")
    try:
        parsed_assertion = parse_assertion(parsed, assertion, now)
    except (ValueError, TypeError, KeyError):
        return _rejected("assertion", "malformed_assertion")
    if parsed_assertion["state"] != "parsed_assertion":
        return parsed_assertion
    try:
        confirmed = check_confirmation(parsed_assertion)
    except (ValueError, TypeError, KeyError):
        return _rejected("confirmation", "malformed_confirmation")
    if confirmed["state"] != "confirmed":
        return confirmed
    try:
        keyed = check_key(confirmed)
    except (ValueError, TypeError):
        return _rejected("key", "malformed_key")
    if keyed["state"] != "keyed":
        return keyed
    try:
        signed = check_signature(keyed, assertion)
    except (ValueError, TypeError, KeyError):
        return _rejected("signature", "malformed_signature")
    if signed["state"] != "signed":
        return signed
    try:
        checked = check_policy(signed)
    except (ValueError, TypeError):
        return _rejected("policy", "malformed_policy_document")
    if checked["state"] != "checked":
        return checked
    try:
        return issue_session(checked)
    except (ValueError, TypeError):
        return _rejected("issue", "malformed_session")