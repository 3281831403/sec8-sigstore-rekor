"""Rekor transparency log entries: canonical JSON, RFC 6962 leaf hashes and
Merkle roots, inclusion proofs, signed entry timestamps, checkpoints and the
audit stage machine.

An audit walks ``fetched -> hashed -> included -> wrapped -> verified`` and a
failed stage leaves the session at the stage it already reached.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import re

STAGES = ("fetched", "hashed", "included", "wrapped", "verified")
MAX_TREE = 2 ** 20
MAX_TIME = 2 ** 63 - 1

_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_HEX = re.compile(r"[0-9a-f]+\Z")


def _hex(value, what, width=None):
    if not isinstance(value, str) or not value or not _HEX.match(value):
        raise ValueError("%s must be lowercase hex" % what)
    if len(value) % 2:
        raise ValueError("%s must contain whole bytes" % what)
    if width is not None and len(value) != width * 2:
        raise ValueError("%s must be %d bytes" % (what, width))
    return value


def canonical_json(value):
    """Serialize a value to its canonical, hashable JSON text."""
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise ValueError("value is not canonical JSON: %s" % exc)


def leaf_hash(body):
    """RFC 6962 leaf hash of an entry body."""
    if not isinstance(body, (bytes, bytearray)):
        raise ValueError("body must be bytes")
    return hashlib.sha256(b"\x00" + bytes(body)).hexdigest()


def merkle_root(leaves):
    """RFC 6962 Merkle tree root over lowercase hex leaf hashes."""
    if not isinstance(leaves, (list, tuple)) or not leaves:
        raise ValueError("a Merkle tree needs at least one leaf")
    if len(leaves) > MAX_TREE:
        raise ValueError("Merkle tree is too large")
    level = [bytes.fromhex(_hex(item, "leaf", 32)) for item in leaves]
    while len(level) > 1:
        merged = [
            hashlib.sha256(b"\x01" + level[index] + level[index + 1]).digest()
            for index in range(0, len(level) - 1, 2)
        ]
        if len(level) % 2:
            merged.append(level[-1])
        level = merged
    return level[0].hex()


def _expected_proof_length(index, size):
    target, last, depth = index, size - 1, 0
    while last > 0:
        depth += 1
        if target % 2 == 1 or target == last:
            while target % 2 == 0 and target != 0:
                target //= 2
                last //= 2
        target //= 2
        last //= 2
    return depth


def verify_inclusion(leaf, index, size, proof, root):
    """Verify an RFC 6962 inclusion proof."""
    leaf = _hex(leaf, "leaf", 32)
    root = _hex(root, "root", 32)
    if not isinstance(index, int) or isinstance(index, bool):
        raise ValueError("leaf index must be an integer")
    if not isinstance(size, int) or isinstance(size, bool):
        raise ValueError("tree size must be an integer")
    if not 1 <= size <= MAX_TREE:
        raise ValueError("tree size is out of range")
    if not 0 <= index < size:
        raise ValueError("leaf index is out of range")
    if not isinstance(proof, (list, tuple)):
        raise ValueError("inclusion proof must be a sequence")
    siblings = [_hex(item, "proof node", 32) for item in proof]
    if len(siblings) != _expected_proof_length(index, size):
        raise ValueError("inclusion proof has the wrong length")
    node = bytes.fromhex(leaf)
    target, last = index, size - 1
    for sibling in siblings:
        other = bytes.fromhex(sibling)
        if target % 2 == 1 or target == last:
            node = hashlib.sha256(b"\x01" + other + node).digest()
            while target % 2 == 0 and target != 0:
                target //= 2
                last //= 2
        else:
            node = hashlib.sha256(b"\x01" + node + other).digest()
        target //= 2
        last //= 2
    if target != 0 or last != 0:
        raise ValueError("inclusion proof walk did not finish")
    if node.hex() != root:
        raise ValueError("inclusion proof does not match the root")
    return True


def parse_entry(entry):
    """Validate and normalize one Rekor log entry."""
    if not isinstance(entry, dict):
        raise ValueError("entry must be a mapping")
    kind = entry.get("kind")
    if not isinstance(kind, str) or not kind:
        raise ValueError("entry kind must be a non-empty string")
    version = entry.get("apiVersion")
    if version not in ("0.0.1", "0.0.2"):
        raise ValueError("unsupported entry apiVersion: %r" % (version,))
    spec = entry.get("spec")
    if not isinstance(spec, dict):
        raise ValueError("entry spec must be a mapping")
    data = spec.get("data")
    signature = spec.get("signature")
    if not isinstance(data, dict) or not isinstance(signature, dict):
        raise ValueError("entry spec needs data and signature")
    digest = data.get("hash")
    if not isinstance(digest, dict) or digest.get("algorithm") != "sha256":
        raise ValueError("entry digest must use sha256")
    value = _hex(digest.get("value"), "digest", 32)
    content = _hex(signature.get("content"), "signature content")
    key = signature.get("publicKey")
    if not isinstance(key, dict):
        raise ValueError("signature needs a public key")
    key_content = _hex(key.get("content"), "public key content")
    index = entry.get("logIndex")
    if not isinstance(index, int) or isinstance(index, bool):
        raise ValueError("log index must be an integer")
    if index < 0:
        raise ValueError("log index must not be negative")
    integrated = entry.get("integratedTime")
    if not isinstance(integrated, int) or isinstance(integrated, bool):
        raise ValueError("integrated time must be an integer")
    if not 0 <= integrated <= MAX_TIME:
        raise ValueError("integrated time is out of range")
    log_id = _hex(entry.get("logID"), "log id", 32)
    body = _hex(entry.get("body"), "body")
    set_value = _hex(entry.get("set"), "signed entry timestamp", 32)
    return {
        "kind": kind,
        "apiVersion": version,
        "digest": value,
        "signature": content,
        "public_key": key_content,
        "logIndex": index,
        "integratedTime": integrated,
        "logID": log_id,
        "body": body,
        "set": set_value,
    }


def verify_set(entry, key_id):
    """Verify the signed entry timestamp over the canonicalized payload."""
    if not isinstance(entry, dict):
        raise ValueError("entry must be a mapping")
    key_id = _hex(key_id, "log key", 32)
    for field in ("body", "integratedTime", "logIndex", "logID", "set"):
        if field not in entry:
            raise ValueError("entry is missing %s" % field)
    payload = canonical_json(
        {
            "body": entry["body"],
            "integratedTime": entry["integratedTime"],
            "logID": entry["logID"],
            "logIndex": entry["logIndex"],
        }
    ).encode("utf-8")
    expected = hashlib.sha256(payload + bytes.fromhex(key_id)).hexdigest()
    if not hmac.compare_digest(expected, entry["set"]):
        raise ValueError("signed entry timestamp does not match")
    return True


def _checkpoint(value, what):
    if not isinstance(value, dict):
        raise ValueError("%s must be a mapping" % what)
    if set(value) != {"origin", "tree_size", "root"}:
        raise ValueError("%s needs origin, tree_size and root" % what)
    origin = _hex(value["origin"], what + " origin", 32)
    size = value["tree_size"]
    if not isinstance(size, int) or isinstance(size, bool):
        raise ValueError("%s tree size must be an integer" % what)
    if not 0 <= size <= MAX_TREE:
        raise ValueError("%s tree size is out of range" % what)
    root = _hex(value["root"], what + " root", 32)
    return {"origin": origin, "tree_size": size, "root": root}


def open_audit(bundle):
    """Open an audit session in the fetched stage."""
    if not isinstance(bundle, dict):
        raise ValueError("bundle must be a mapping")
    if set(bundle) not in (
        {"entry", "proof", "tree_size", "root", "key_id", "checkpoint"},
        {"entry", "proof", "tree_size", "root", "key_id", "checkpoint", "previous"},
    ):
        raise ValueError("bundle has an unexpected shape")
    entry = bundle["entry"]
    if not isinstance(entry, dict):
        raise ValueError("bundle entry must be a mapping")
    proof = bundle["proof"]
    if not isinstance(proof, (list, tuple)):
        raise ValueError("bundle proof must be a sequence")
    size = bundle["tree_size"]
    if not isinstance(size, int) or isinstance(size, bool) or not 1 <= size <= MAX_TREE:
        raise ValueError("bundle tree size is out of range")
    root = _hex(bundle["root"], "bundle root", 32)
    key_id = _hex(bundle["key_id"], "log key", 32)
    checkpoint = _checkpoint(bundle["checkpoint"], "checkpoint")
    previous = None
    if "previous" in bundle:
        previous = _checkpoint(bundle["previous"], "previous checkpoint")
    return {
        "stage": "fetched",
        "entry": copy.deepcopy(entry),
        "proof": list(proof),
        "tree_size": size,
        "root": root,
        "key_id": key_id,
        "checkpoint": checkpoint,
        "previous": previous,
        "leaf": None,
        "digest": None,
        "verified": False,
    }


def advance_audit(session, stage, payload=None):
    """Return a new audit session moved exactly one stage forward."""
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError("session must be a live audit")
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError("unknown stage")
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    if target != current + 1:
        raise ValueError("audit stages advance one step at a time")
    state = copy.deepcopy(session)
    if stage == "hashed":
        if payload is not None:
            raise ValueError("hashing takes no payload")
        parsed = parse_entry(state["entry"])
        state["parsed"] = parsed
        body = bytes.fromhex(parsed["body"])
        state["digest"] = hashlib.sha256(body).hexdigest()
        if state["digest"] != parsed["digest"]:
            raise ValueError("entry body does not match the declared digest")
        state["leaf"] = leaf_hash(body)
    elif stage == "included":
        if payload is not None:
            raise ValueError("inclusion takes no payload")
        verify_inclusion(
            state["leaf"],
            state["parsed"]["logIndex"],
            state["tree_size"],
            state["proof"],
            state["root"],
        )
    elif stage == "wrapped":
        if payload is not None:
            raise ValueError("wrapping takes no payload")
        verify_set(state["parsed"], state["key_id"])
    else:
        if payload is not None:
            raise ValueError("verification takes no payload")
        checkpoint = state["checkpoint"]
        if checkpoint["origin"] != state["parsed"]["logID"]:
            raise ValueError("checkpoint origin does not match the log id")
        if checkpoint["tree_size"] != state["tree_size"]:
            raise ValueError("checkpoint tree size does not match the bundle")
        if checkpoint["root"] != state["root"]:
            raise ValueError("checkpoint root does not match the bundle")
        previous = state["previous"]
        if previous is not None:
            if previous["origin"] != checkpoint["origin"]:
                raise ValueError("previous checkpoint belongs to another log")
            if previous["tree_size"] > checkpoint["tree_size"]:
                raise ValueError("checkpoint tree size went backwards")
            if previous["tree_size"] == 0:
                empty = hashlib.sha256(b"").hexdigest()
                if previous["root"] != empty:
                    raise ValueError("empty checkpoint root is not canonical")
            elif previous["tree_size"] == checkpoint["tree_size"]:
                if previous["root"] != checkpoint["root"]:
                    raise ValueError("same size checkpoints disagree on the root")
        state["verified"] = True
    state["stage"] = stage
    return state


def verify_bundle(bundle):
    """Run the whole audit pipeline in one call."""
    session = open_audit(bundle)
    session = advance_audit(session, "hashed")
    session = advance_audit(session, "included")
    session = advance_audit(session, "wrapped")
    session = advance_audit(session, "verified")
    return {
        "verified": True,
        "leaf": session["leaf"],
        "digest": session["digest"],
        "log_index": session["parsed"]["logIndex"],
        "tree_size": session["tree_size"],
        "root": session["root"],
    }