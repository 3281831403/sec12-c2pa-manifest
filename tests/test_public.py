"""Public smoke tests for C2PA manifest validation."""

from __future__ import annotations

import hashlib
import hmac
import json

import pytest

from c2paman import (
    STAGES,
    canonical_manifest,
    check_assertions,
    check_claim,
    judge_policy,
    parse_manifest,
    profile,
    run_validation,
    verify_binding,
    verify_signature,
)

ASSET = b"jpeg-payload-0001"
BIND = hashlib.sha256(ASSET).hexdigest()
KEY = "pub-signer-1"
NOW = 1_700_000_000
END = NOW + 1000
INSTANCE = "xmp:iid:" + "a1b2c3d4" * 4
TYPE = "c2pa.actions"


def pair(name):
    public = "pub-" + name
    return hashlib.sha256(public.encode("ascii")).hexdigest()[:32], public


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def assertions(binding=True, extra=None):
    items = [{"label": "c2pa.actions", "data": {"action": "c2pa.created"}}]
    if binding:
        items.insert(0, {"label": "c2pa.hash.data", "data": {"alg": "sha256", "digest": BIND}})
    if extra:
        items.extend(extra)
    return items


def ingredients():
    return [{"title": "source.jpg", "relationship": "parentOf", "digest": BIND}]


def claim(action="c2pa.created", instance=INSTANCE, title="photo.jpg", not_after=END):
    return {
        "generator": "make/1.0",
        "title": title,
        "instance": instance,
        "action": action,
        "not_after": not_after,
    }


def manifest(**kwargs):
    entries = kwargs.pop("assertion_list", None)
    parts = kwargs.pop("ingredient_list", None)
    fields = claim(**kwargs)
    items = assertions() if entries is None else entries
    sources = [] if parts is None else parts
    payload = {
        "claim": fields,
        "assertions": hashlib.sha256(canonical(sorted(items, key=lambda item: item["label"]))).hexdigest(),
        "ingredients": hashlib.sha256(canonical(sorted(sources, key=lambda item: item["title"]))).hexdigest(),
    }
    keyid, public = pair("signer-1")
    sig = hmac.new(public.encode("ascii"), canonical(payload), hashlib.sha256).hexdigest()
    return {
        "claim": fields,
        "assertions": items,
        "ingredients": sources,
        "signature": {"keyid": keyid, "sig": sig},
    }


def checked(document=None):
    parsed = parse_manifest(manifest() if document is None else document)
    return check_assertions(check_claim(parsed))


def test_profile_canonical_bytes_and_parse():
    front = profile()
    assert front["policy"] == "strict"
    assert front["binding_label"] == "c2pa.hash.data"
    assert front["stages"] == list(STAGES)
    assert canonical_manifest({"b": 1, "a": 2}) == b'{"a":2,"b":1}'
    parsed = parse_manifest(manifest(assertion_list=[assertions()[1], assertions()[0]]))
    assert parsed["state"] == "parsed" and parsed["stages"] == ["manifest"]
    assert [item["label"] for item in parsed["assertions"]] == ["c2pa.actions", "c2pa.hash.data"]
    assert len(parsed["payload"]["assertions"]) == 64
    with pytest.raises(ValueError):
        profile("loose")


def test_claim_identity_and_actions():
    claimed = check_claim(parse_manifest(manifest()))
    assert claimed["state"] == "claimed" and claimed["stages"] == list(STAGES[:2])

    with pytest.raises(ValueError):
        check_claim(parse_manifest(manifest(instance="urn:iid:" + "a1b2c3d4" * 4)))
    with pytest.raises(ValueError):
        check_claim(parse_manifest(manifest(instance=INSTANCE.upper() + "0")))
    with pytest.raises(ValueError):
        check_claim(parse_manifest(manifest(action="c2pa.replaced")))
    with pytest.raises(ValueError):
        check_claim(parse_manifest(manifest(title="x" * 97)))


def test_assertion_labels_binding_shape_and_ingredients():
    doubled = [assertions()[1], assertions()[1]]
    with pytest.raises(ValueError):
        check_assertions(check_claim(parse_manifest(manifest(assertion_list=doubled))))

    broken_binding = [
        {"label": "c2pa.hash.data", "data": {"alg": "sha512", "digest": BIND}},
        {"label": "c2pa.actions", "data": {"action": "c2pa.created"}},
    ]
    with pytest.raises(ValueError):
        check_assertions(check_claim(parse_manifest(manifest(assertion_list=broken_binding))))

    odd_relation = [{"title": "source.jpg", "relationship": "inputTo", "digest": BIND}]
    with pytest.raises(ValueError):
        check_assertions(check_claim(parse_manifest(manifest(ingredient_list=odd_relation))))

    twice = [
        {"title": "source.jpg", "relationship": "parentOf", "digest": BIND},
        {"title": "source.jpg", "relationship": "componentOf", "digest": BIND},
    ]
    with pytest.raises(ValueError):
        check_assertions(check_claim(parse_manifest(manifest(ingredient_list=twice))))

    upper = [{"title": "source.jpg", "relationship": "parentOf", "digest": BIND.upper()}]
    with pytest.raises(ValueError):
        check_assertions(check_claim(parse_manifest(manifest(ingredient_list=upper))))

    good = check_assertions(check_claim(parse_manifest(manifest(ingredient_list=ingredients()))))
    assert good["binding"] == BIND and good["stages"] == list(STAGES[:3])


def test_hard_binding_and_claim_signature():
    bound = verify_binding(checked(), ASSET)
    assert bound["state"] == "bound" and bound["stages"] == list(STAGES[:4])

    with pytest.raises(ValueError):
        verify_binding(checked(), b"another-payload")

    without = checked(manifest(assertion_list=[assertions()[1]]))
    with pytest.raises(ValueError):
        verify_binding(without, ASSET)

    signed = verify_signature(bound, KEY)
    assert signed["state"] == "signed" and signed["stages"] == list(STAGES[:5])

    with pytest.raises(ValueError):
        verify_signature(bound, "pub-other-key")

    shouty = manifest()
    shouty["signature"] = dict(shouty["signature"], sig=shouty["signature"]["sig"].upper())
    with pytest.raises(ValueError):
        verify_signature(verify_binding(checked(shouty), ASSET), KEY)

    tail = manifest()
    tail["signature"] = dict(tail["signature"], sig=tail["signature"]["sig"][:32] + "0" * 32)
    with pytest.raises(ValueError):
        verify_signature(verify_binding(checked(tail), ASSET), KEY)


def test_policy_freshness_and_edit_rule():
    document = manifest()
    assert run_validation(document, ASSET, KEY, "relaxed", now=END)["state"] == "validated"
    late = run_validation(document, ASSET, KEY, "relaxed", now=END + 1)
    assert late["state"] == "rejected" and late["stage"] == "policy"

    edited = manifest(action="c2pa.edited")
    strict = run_validation(edited, ASSET, KEY, "strict", now=NOW)
    assert strict["state"] == "rejected" and strict["stage"] == "policy"
    loose = run_validation(edited, ASSET, KEY, "relaxed", now=NOW)
    assert loose["state"] == "validated" and loose["ingredients"] == 0

    proven = manifest(action="c2pa.edited", ingredient_list=ingredients())
    passed = run_validation(proven, ASSET, KEY, "strict", now=NOW)
    assert passed["state"] == "validated" and passed["stages"] == list(STAGES)
    assert passed["labels"] == ["c2pa.actions", "c2pa.hash.data"]
    assert passed["ingredients"] == 1

    reordered = manifest(assertion_list=[assertions()[1], assertions()[0]])
    shuffled = run_validation(reordered, ASSET, KEY, "relaxed", now=NOW)
    assert shuffled["state"] == "validated"