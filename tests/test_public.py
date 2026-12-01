"""Public contract tests for Rekor transparency log entries."""

from __future__ import annotations

import hashlib

import pytest

from rekorlog import (
    advance_audit,
    canonical_json,
    leaf_hash,
    merkle_root,
    open_audit,
    parse_entry,
    verify_bundle,
    verify_inclusion,
    verify_set,
)

LOG_ID = "ab" * 32
KEY_ID = "cd" * 32
BODY = b"payload"


def _h(left, right):
    return hashlib.sha256(b"\x01" + left + right).digest()


def _leaf(body):
    return hashlib.sha256(b"\x00" + body).digest()


def make_entry(body=BODY, log_index=1, integrated=1700000000):
    body_hex = body.hex()
    digest = hashlib.sha256(body).hexdigest()
    payload = canonical_json(
        {
            "body": body_hex,
            "integratedTime": integrated,
            "logID": LOG_ID,
            "logIndex": log_index,
        }
    ).encode("utf-8")
    signed = hashlib.sha256(payload + bytes.fromhex(KEY_ID)).hexdigest()
    return {
        "kind": "hashedrekord",
        "apiVersion": "0.0.1",
        "spec": {
            "data": {"hash": {"algorithm": "sha256", "value": digest}},
            "signature": {"content": "3045", "publicKey": {"content": "aabb"}},
        },
        "logIndex": log_index,
        "integratedTime": integrated,
        "logID": LOG_ID,
        "body": body_hex,
        "set": signed,
    }


def make_bundle(body=BODY):
    entry = make_entry(body=body)
    leaves = [_leaf(b"a"), _leaf(body), _leaf(b"c"), _leaf(b"d")]
    root = _h(_h(leaves[0], leaves[1]), _h(leaves[2], leaves[3]))
    return {
        "entry": entry,
        "proof": [leaves[0].hex(), _h(leaves[2], leaves[3]).hex()],
        "tree_size": 4,
        "root": root.hex(),
        "key_id": KEY_ID,
        "checkpoint": {"origin": LOG_ID, "tree_size": 4, "root": root.hex()},
    }


def test_canonical_json_and_leaf_hash() -> None:
    assert canonical_json({"b": 1, "a": [2, 3]}) == '{"a":[2,3],"b":1}'
    assert canonical_json({"x": {"b": 0, "a": 1}}) == '{"x":{"a":1,"b":0}}'
    assert canonical_json("é") == '"é"'
    expected = hashlib.sha256(b'\x00{"a":[2,3],"b":1}').hexdigest()
    assert leaf_hash(b'{"a":[2,3],"b":1}') == expected
    with pytest.raises(ValueError):
        canonical_json({"x": float("nan")})
    with pytest.raises(ValueError):
        canonical_json({"x": object()})
    with pytest.raises(ValueError):
        leaf_hash('{"a":1}')


def test_merkle_roots_follow_rfc6962() -> None:
    leaves = [_leaf(item) for item in (b"a", b"b", b"c", b"d", b"e")]
    assert merkle_root([leaves[0].hex()]) == leaves[0].hex()
    assert merkle_root([leaves[0].hex(), leaves[1].hex()]) == _h(
        leaves[0], leaves[1]
    ).hex()
    assert merkle_root([item.hex() for item in leaves[:3]]) == _h(
        _h(leaves[0], leaves[1]), leaves[2]
    ).hex()
    assert merkle_root([item.hex() for item in leaves[:4]]) == _h(
        _h(leaves[0], leaves[1]), _h(leaves[2], leaves[3])
    ).hex()
    with pytest.raises(ValueError):
        merkle_root([])
    with pytest.raises(ValueError):
        merkle_root(["00"])
    with pytest.raises(ValueError):
        merkle_root([leaves[0].hex().upper()])


def test_inclusion_proofs_are_verified() -> None:
    leaves = [_leaf(item) for item in (b"a", BODY, b"c", b"d")]
    root = _h(_h(leaves[0], leaves[1]), _h(leaves[2], leaves[3]))
    proof = [leaves[0].hex(), _h(leaves[2], leaves[3]).hex()]
    assert verify_inclusion(leaves[1].hex(), 1, 4, proof, root.hex()) is True
    assert (
        verify_inclusion(
            leaves[2].hex(),
            2,
            4,
            [leaves[3].hex(), _h(leaves[0], leaves[1]).hex()],
            root.hex(),
        )
        is True
    )
    with pytest.raises(ValueError):
        verify_inclusion(leaves[1].hex(), 0, 4, proof, root.hex())
    with pytest.raises(ValueError):
        verify_inclusion(leaves[1].hex(), 1, 4, proof[:1], root.hex())
    with pytest.raises(ValueError):
        verify_inclusion(leaves[1].hex(), 1, 4, proof + [leaves[0].hex()], root.hex())
    with pytest.raises(ValueError):
        verify_inclusion(leaves[1].hex(), 4, 4, proof, root.hex())
    with pytest.raises(ValueError):
        verify_inclusion(leaves[1].hex(), 1, 4, proof, root.hex().upper())


def test_entry_structure_is_pinned() -> None:
    parsed = parse_entry(make_entry())
    assert parsed["logIndex"] == 1
    assert parsed["logID"] == LOG_ID
    assert parsed["digest"] == hashlib.sha256(BODY).hexdigest()
    good = make_entry()
    for bad in (
        {**good, "logIndex": -1},
        {**good, "apiVersion": "9.9.9"},
        {**good, "body": good["body"] + "0"},
        {
            **good,
            "spec": {
                "data": {"hash": {"algorithm": "sha1", "value": "00" * 20}},
                "signature": good["spec"]["signature"],
            },
        },
        {
            **good,
            "spec": {
                "data": {
                    "hash": {
                        "algorithm": "sha256",
                        "value": hashlib.sha256(BODY).hexdigest().upper(),
                    }
                },
                "signature": good["spec"]["signature"],
            },
        },
    ):
        with pytest.raises(ValueError):
            parse_entry(bad)


def test_audit_pipeline_is_ordered_and_atomic() -> None:
    bundle = make_bundle()
    session = open_audit(bundle)
    assert session["stage"] == "fetched"
    hashed = advance_audit(session, "hashed")
    assert hashed["leaf"] == leaf_hash(BODY)
    with pytest.raises(ValueError):
        advance_audit(hashed, "wrapped")
    with pytest.raises(ValueError):
        advance_audit(hashed, "hashed")
    included = advance_audit(hashed, "included")
    with pytest.raises(ValueError):
        advance_audit(included, "verified")
    wrapped = advance_audit(included, "wrapped")
    final = advance_audit(wrapped, "verified")
    assert final["verified"] is True
    assert session["stage"] == "fetched"
    assert session["leaf"] is None
    result = verify_bundle(bundle)
    assert result["verified"] is True
    assert result["log_index"] == 1
    assert result["leaf"] == leaf_hash(BODY)
    with pytest.raises(ValueError):
        verify_bundle({**bundle, "root": _h(_leaf(b"a"), _leaf(BODY)).hex()})
    assert verify_set(parse_entry(make_entry()), KEY_ID) is True
    with pytest.raises(ValueError):
        verify_set(parse_entry(make_entry()).copy(), "ef" * 32)