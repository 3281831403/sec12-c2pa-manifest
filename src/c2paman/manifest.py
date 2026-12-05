"""C2PA manifests: claim checks, hard binding, signed assertion digests."""

from __future__ import annotations

import hashlib
import hmac
import json

ERROR = "invalid c2pa manifest"
STAGES = ("manifest", "claim", "assertions", "binding", "signature", "policy", "verdict")
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
HEX_CHARS = frozenset("0123456789abcdef")
ACTIONS = ("c2pa.created", "c2pa.edited")
RELATIONSHIPS = ("parentOf", "componentOf")
BINDING_LABEL = "c2pa.hash.data"
INSTANCE_PREFIX = "xmp:iid:"
MAX_ASSERTIONS = 8
MAX_INGREDIENTS = 4
MAX_LABEL = 64
MAX_TITLE = 96
MAX_GENERATOR = 48
MAX_INSTANCE = 40
HASH_ALGS = ("sha256",)


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _hexid(value, width):
    if not isinstance(value, str) or len(value) != width:
        raise ValueError(ERROR)
    if any(char not in HEX_CHARS for char in value):
        raise ValueError(ERROR)
    return value


def _label(value):
    text = _text(value, MAX_LABEL)
    if any(char not in "abcdefghijklmnopqrstuvwxyz0123456789.:-_" for char in text):
        raise ValueError(ERROR)
    return text


def canonical_manifest(document):
    """Serialize a document into canonical bytes.

    Canonical form uses lexicographically sorted object keys and no
    whitespace around separators, so equivalent documents always produce
    identical bytes regardless of key insertion order.
    """
    return json.dumps(
        document, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


def profile(policy=DEFAULT_POLICY):
    """Report the policy vocabulary and the manifest budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "actions": list(ACTIONS),
        "relationships": list(RELATIONSHIPS),
        "binding_label": BINDING_LABEL,
        "max_assertions": MAX_ASSERTIONS,
        "max_ingredients": MAX_INGREDIENTS,
        "stages": list(STAGES),
    }


def _parse_claim(raw):
    if not isinstance(raw, dict) or set(raw) != {"generator", "title", "instance", "action", "not_after"}:
        raise ValueError(ERROR)
    return {
        "generator": _text(raw["generator"], MAX_GENERATOR),
        "title": _text(raw["title"], MAX_TITLE),
        "instance": _text(raw["instance"], MAX_INSTANCE),
        "action": _text(raw["action"], MAX_LABEL),
        "not_after": _count(raw["not_after"], 0, 10**10),
    }


def _parse_assertions(raw):
    if not isinstance(raw, list) or not 1 <= len(raw) <= MAX_ASSERTIONS:
        raise ValueError(ERROR)
    out = []
    for entry in raw:
        if not isinstance(entry, dict) or set(entry) != {"label", "data"}:
            raise ValueError(ERROR)
        label = _label(entry["label"])
        data = entry["data"]
        if not isinstance(data, dict) or not data:
            raise ValueError(ERROR)
        clean = {}
        for name, value in data.items():
            clean[_text(name, 32)] = _text(value, 128) if isinstance(value, str) else value
        out.append({"label": label, "data": clean})
    return out


def _parse_ingredients(raw):
    if not isinstance(raw, list) or len(raw) > MAX_INGREDIENTS:
        raise ValueError(ERROR)
    out = []
    for entry in raw:
        if not isinstance(entry, dict) or set(entry) != {"title", "relationship", "digest"}:
            raise ValueError(ERROR)
        out.append(
            {
                "title": _text(entry["title"], MAX_TITLE),
                "relationship": _text(entry["relationship"], MAX_LABEL),
                "digest": _hexid(entry["digest"], 64),
            }
        )
    return out


def _parse_signature(raw):
    if not isinstance(raw, dict) or set(raw) != {"keyid", "sig"}:
        raise ValueError(ERROR)
    return {"keyid": _hexid(raw["keyid"], 32), "sig": raw["sig"]}


def parse_manifest(document):
    """Validate the manifest shape and derive the signed payload digests."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != {"claim", "assertions", "ingredients", "signature"}:
        raise ValueError(ERROR)
    claim = _parse_claim(document["claim"])
    assertions = _parse_assertions(document["assertions"])
    ingredients = _parse_ingredients(document["ingredients"])
    # Digests are taken over entries ordered by their stable key so that
    # the authoring order of assertions/ingredients cannot change the
    # signed canonical digest.
    ordered_assertions = sorted(assertions, key=lambda item: item["label"])
    ordered_ingredients = sorted(ingredients, key=lambda item: item["title"])
    payload = {
        "claim": claim,
        "assertions": hashlib.sha256(canonical_manifest(ordered_assertions)).hexdigest(),
        "ingredients": hashlib.sha256(canonical_manifest(ordered_ingredients)).hexdigest(),
    }
    return {
        "state": "parsed",
        "stage": "manifest",
        "stages": list(STAGES[:1]),
        "claim": claim,
        "assertions": ordered_assertions,
        "ingredients": ordered_ingredients,
        "payload": payload,
        "signature": _parse_signature(document["signature"]),
        "asset": "",
    }


def check_claim(state):
    """Check the claim vocabulary, identity shape and allowed actions."""
    if state.get("state") != "parsed":
        return state
    claim = state["claim"]
    instance = claim["instance"]
    # The instance id is exactly the fixed prefix followed by 32 lowercase
    # hex characters, i.e. 40 characters in total. A wrong prefix, an
    # uppercase hex letter or any length deviation is refused here.
    if not instance.startswith(INSTANCE_PREFIX) or len(instance) != MAX_INSTANCE:
        raise ValueError(ERROR)
    _hexid(instance[len(INSTANCE_PREFIX):], 32)
    if claim["action"] not in ACTIONS:
        raise ValueError(ERROR)
    out = dict(state)
    out["state"] = "claimed"
    out["stage"] = "claim"
    out["stages"] = list(STAGES[:2])
    return out


def check_assertions(state):
    """Check the assertion labels, hard binding shape and ingredient relations."""
    if state.get("state") != "claimed":
        return state
    labels = []
    binding = None
    for entry in state["assertions"]:
        label = entry["label"]
        if label in labels:
            raise ValueError(ERROR)
        labels.append(label)
        if label == BINDING_LABEL:
            data = entry["data"]
            if set(data) != {"alg", "digest"} or data["alg"] not in HASH_ALGS:
                raise ValueError(ERROR)
            binding = _hexid(data["digest"], 64)
    titles = []
    for entry in state["ingredients"]:
        title = entry["title"]
        if title in titles:
            raise ValueError(ERROR)
        titles.append(title)
        if entry["relationship"] not in RELATIONSHIPS:
            raise ValueError(ERROR)
        _hexid(entry["digest"], 64)
    out = dict(state)
    out["labels"] = labels
    out["binding"] = binding
    out["state"] = "checked"
    out["stage"] = "assertions"
    out["stages"] = list(STAGES[:3])
    return out


def verify_binding(state, asset):
    """Compare the hard binding digest with the asset bytes."""
    if state.get("state") != "checked":
        return state
    if not isinstance(asset, bytes) or not asset:
        # Empty material (or non-bytes material) can never match a digest.
        raise ValueError(ERROR)
    binding = state.get("binding")
    if binding is None:
        # The fixed-label hard binding assertion is mandatory and its absence
        # is refused at the binding stage rather than deferred to policy.
        raise ValueError(ERROR)
    digest = hashlib.sha256(asset).hexdigest()
    if not hmac.compare_digest(digest, binding):
        raise ValueError(ERROR)
    out = dict(state)
    out["asset"] = digest
    out["state"] = "bound"
    out["stage"] = "binding"
    out["stages"] = list(STAGES[:4])
    return out


def _proof(signature):
    if not isinstance(signature, str) or len(signature) != 64:
        raise ValueError(ERROR)
    if any(char not in HEX_CHARS for char in signature):
        raise ValueError(ERROR)
    return signature


def verify_signature(state, key):
    """Check the claim signature over the canonical signed payload."""
    if state.get("state") != "bound":
        return state
    if not isinstance(key, str) or not key.isascii():
        raise ValueError(ERROR)
    signature = _proof(state["signature"]["sig"])
    expected = hmac.new(
        key.encode("ascii"), canonical_manifest(state["payload"]), hashlib.sha256
    ).hexdigest()
    # Compare all 64 hex characters; the comparison is case-sensitive and
    # constant-time. The signature was already constrained to lowercase hex.
    if not hmac.compare_digest(expected, signature):
        raise ValueError(ERROR)
    out = dict(state)
    out["state"] = "signed"
    out["stage"] = "signature"
    out["stages"] = list(STAGES[:5])
    return out


def judge_policy(state, policy=DEFAULT_POLICY, now=0):
    """Judge freshness, provenance completeness and the strict edit rule."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if state.get("state") != "signed":
        return state
    # The expiry instant itself is still valid; only a time strictly beyond
    # not_after (even one unit past it) is refused.
    if now > state["claim"]["not_after"]:
        raise ValueError(ERROR)
    if policy == "strict":
        if state["claim"]["action"] == "c2pa.edited" and len(state.get("ingredients", ())) < 1:
            raise ValueError(ERROR)
        if state.get("binding") is None:
            raise ValueError(ERROR)
    out = dict(state)
    out["state"] = "judged"
    out["stage"] = "policy"
    out["stages"] = list(STAGES[:6])
    out["policy"] = policy
    return out


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "title": "",
        "instance": "",
        "action": "",
        "labels": [],
        "ingredients": 0,
    }


def run_validation(manifest, asset, key, policy=DEFAULT_POLICY, now=0):
    """Walk manifest, claim, assertions, binding, signature, policy and verdict."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        parsed = parse_manifest(manifest)
    except ValueError:
        return _reject("manifest", "malformed_manifest")
    try:
        claimed = check_claim(parsed)
    except ValueError:
        return _reject("claim", "claim_refused")
    try:
        checked = check_assertions(claimed)
    except ValueError:
        return _reject("assertions", "assertion_refused")
    try:
        bound = verify_binding(checked, asset)
    except ValueError:
        return _reject("binding", "binding_mismatch")
    try:
        signed = verify_signature(bound, key)
    except ValueError:
        return _reject("signature", "signature_mismatch")
    try:
        judged = judge_policy(signed, policy, now)
    except ValueError:
        return _reject("policy", "policy_denied")
    return {
        "state": "validated",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "title": judged["claim"]["title"],
        "instance": judged["claim"]["instance"],
        "action": judged["claim"]["action"],
        "labels": list(judged["labels"]),
        "ingredients": len(judged["ingredients"]),
        "policy": policy,
    }