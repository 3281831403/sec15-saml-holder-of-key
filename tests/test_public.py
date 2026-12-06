"""Public acceptance tests for SAML holder-of-key confirmation."""

from __future__ import annotations

import hashlib

import pytest

from samlhok import (
    METHOD_HOK,
    STAGES,
    check_confirmation,
    check_key,
    check_policy,
    check_signature,
    compile_policy,
    issue_session,
    parse_assertion,
    profile,
    run_hok,
)

SP = "https://sp.example"
IDP = "https://idp.example"
AUD = SP
AID = "assertion-0001"
KEY = {"type": "rsa", "size": 2048, "digest": "sha256"}


def policy(**over):
    raw = {
        "entity_id": SP,
        "issuer": IDP,
        "audiences": [AUD],
        "confirmation": METHOD_HOK,
        "key_types": ["rsa", "ecdsa"],
        "digest_algorithms": ["sha256", "sha384"],
        "allow_delegation": False,
        "clockskew": 2,
        "max_lifetime": 3600,
    }
    raw.update(over)
    return {"verifier": raw}


def entry(**over):
    raw = {"method": METHOD_HOK, "key": dict(KEY)}
    raw.update(over)
    return raw


def assertion(method=METHOD_HOK, key=None, confirmations=None, delegated=None, **over):
    if confirmations is None:
        confirmations = [{"method": method, "key": key if key is not None else dict(KEY)}]
    subject = {"name": "user-42", "confirmations": confirmations}
    if delegated is not None:
        subject["delegated"] = delegated
    raw = {
        "id": AID,
        "version": "2.0",
        "issuer": IDP,
        "audience": AUD,
        "recipient": SP,
        "not_before": 900,
        "not_on_or_after": 2000,
        "subject": subject,
        "signature": {
            "algorithm": "sha256",
            "digest": hashlib.sha256(AID.encode("ascii")).hexdigest()[:32],
        },
    }
    raw.update(over)
    return raw


def parsed(cfg=None):
    return compile_policy(policy(**(cfg or {})))


def confirmed(now=1000, cfg=None, **over):
    return check_confirmation(parse_assertion(parsed(cfg), assertion(**over), now))


def keyed(now=1000, cfg=None, **over):
    return check_key(confirmed(now, cfg, **over))


def signed(now=1000, cfg=None, **over):
    return check_signature(keyed(now, cfg, **over), assertion(**over))


def checked(now=1000, cfg=None, **over):
    return check_policy(signed(now, cfg, **over))


def issued(now=1000, cfg=None, **over):
    return issue_session(checked(now, cfg, **over))


def test_policy_and_confirmation_count():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["lifetime"] == [60, 3600]
    assert front["methods"] == [METHOD_HOK, "urn:oasis:names:tc:SAML:2.0:cm:bearer"]
    assert parsed()["state"] == "parsed"

    with pytest.raises(ValueError):
        parsed({"max_lifetime": 3601})
    with pytest.raises(ValueError):
        confirmed(confirmations=[entry(), entry()])


def test_confirmation_method_must_be_exact():
    state = confirmed(method=METHOD_HOK + "-extra")
    assert state["state"] == "skipped" and state["reason"] == "method"
    assert confirmed()["state"] == "confirmed"


def test_key_size_floor_is_inclusive():
    assert keyed()["state"] == "keyed"
    small = keyed(key={"type": "rsa", "size": 2047, "digest": "sha256"})
    assert small["state"] == "skipped" and small["reason"] == "size"
    assert keyed(key={"type": "ecdsa", "size": 256, "digest": "sha256"})["state"] == "keyed"


def test_audience_must_be_declared():
    state = checked(audience="https://other.example")
    assert state["state"] == "skipped" and state["reason"] == "audience"
    assert checked()["state"] == "checked"


def test_session_uses_the_smallest_window():
    session = issued(now=1800)
    assert session["state"] == "issued" and session["stages"] == list(STAGES)
    assert session["lifetime"] == 200 and session["expires_at"] == 2000
    assert session["session"].startswith("hok_")
    assert issued(now=1800) == session