"""Tests for the certificate-replacement acceptance API.

Uses a throwaway SQLite file per test (via ACCEPTANCE_DB_PATH) and resets the
process-wide store cache so env redirection takes effect immediately.
"""

from __future__ import annotations

from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from app.acceptance_store import reset_store
from app.main import app


# ---------------------------------------------------------------------------
# PKI helpers
# ---------------------------------------------------------------------------


def make_leaf(cn: str = "gw-1") -> tuple[str, str]:
    key = ed25519.Ed25519PrivateKey.generate()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime(2026, 1, 1, tzinfo=timezone.utc))
        .not_valid_after(datetime(2027, 1, 1, tzinfo=timezone.utc))
        .sign(key, None)
    )
    pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    fp = cert.fingerprint(hashes.SHA256()).hex()
    return pem, fp


OTHER_FP = "9f" * 32


@pytest.fixture()
def client(tmp_path, monkeypatch):
    db_path = tmp_path / "acceptance.db"
    monkeypatch.setenv("ACCEPTANCE_DB_PATH", str(db_path))
    reset_store()
    with TestClient(app) as c:
        yield c
    reset_store()


def register_batch(client, batch="b1", gateways=None):
    if gateways is None:
        pem, fp = make_leaf()
        gateways = [{"gateway_id": "gw1", "target_pem": pem}]
    r = client.post("/batches", json={"batch_id": batch, "gateways": gateways})
    assert r.status_code == 200, r.text
    return r.json()


def claim(client, batch="b1", gw="gw1"):
    r = client.post(f"/batches/{batch}/gateways/{gw}/attempts")
    assert r.status_code == 200, r.text
    return r.json()["attempt_number"]


def report(client, kind, fp, *, batch="b1", gw="gw1", attempt=1, **extra):
    payload = {"batch_id": batch, "gateway_id": gw, "attempt_number": attempt,
               "fingerprint": fp, **extra}
    return client.post(f"/receipts/{kind}", json=payload)


# ---------------------------------------------------------------------------
# Registration / target fingerprint
# ---------------------------------------------------------------------------


def test_register_batch_derives_target_sha256_from_pem(client):
    pem, fp = make_leaf("gw-x")
    body = register_batch(
        client, "batch-x", [{"gateway_id": "gw-x", "pem": pem}]
    )
    gw = body["gateways"][0]
    assert gw["target_fingerprint"] == fp
    assert gw["latest_attempt"] is None
    assert gw["ready"] is False
    assert set(gw["missing"]) == {"installed", "handshake"}
    assert body["sealed"] is False
    assert body["status"] == "open"


def test_register_with_explicit_target_fingerprint(client):
    body = register_batch(
        client, "b-fp", [{"gatewayId": "g", "target_fingerprint": "AB:" * 32}])
    # "AB:" * 32 -> 32 bytes 0xAB after stripping colons
    assert body["gateways"][0]["target_fingerprint"] == "ab" * 32


def test_register_rejects_bad_pem(client):
    r = client.post(
        "/batches",
        json={"batch_id": "bad", "gateways": [{"gateway_id": "g", "pem": "not a cert"}]},
    )
    assert r.status_code == 422


def test_duplicate_batch_conflicts(client):
    register_batch(client, "dup")
    r = client.post("/batches", json={"batch_id": "dup", "gateways": []})
    assert r.status_code == 409


# ---------------------------------------------------------------------------
# Attempt numbers
# ---------------------------------------------------------------------------


def test_attempt_numbers_are_monotonic_and_per_gateway(client):
    pem, fp = make_leaf()
    register_batch(client, "b", [
        {"gateway_id": "g1", "target_pem": pem},
        {"gateway_id": "g2", "target_pem": pem},
    ])
    assert claim(client, "b", "g1") == 1
    assert claim(client, "b", "g1") == 2
    assert claim(client, "b", "g2") == 1
    q = client.get("/batches/b").json()
    assert q["latest_attempts"] == {"g1": 2, "g2": 1}


def test_unknown_gateway_attempt_is_404(client):
    r = client.post("/batches/b/gateways/ghost/attempts")
    assert r.status_code == 404


# ---------------------------------------------------------------------------
# Receipts: out-of-order, replay, conflict
# ---------------------------------------------------------------------------


def test_receipts_out_of_order_then_replay_and_conflict(client):
    pem, fp = make_leaf()
    register_batch(client, gateways=[{"gateway_id": "gw1", "target_pem": pem}])
    n = claim(client)

    # handshake arrives before the install receipt.
    r = report(client, "handshake", fp, attempt=n)
    assert r.status_code == 200, r.text
    assert r.json()["matches_target"] is True
    assert r.json()["replayed"] is False

    # exact retransmission is accepted and flagged as a replay.
    r2 = report(client, "tls", fp, attempt=n)  # type alias
    assert r2.status_code == 200
    assert r2.json()["duplicate"] is True

    # same number + same kind, changed value -> 409 conflict.
    r3 = report(client, "installed", OTHER_FP, attempt=n)
    assert r3.status_code == 200  # first installed receipt: stored, just mismatched
    r4 = report(client, "installed", fp, attempt=n)
    assert r4.status_code == 409
    body = r4.json()
    assert body["code"] == "receipt_conflict"
    assert body["existing_fingerprint"] == OTHER_FP
    assert body["submitted_fingerprint"] == fp


def test_conflict_is_on_same_kind_only(client):
    _, fp = make_leaf()
    register_batch(client)
    n = claim(client)
    assert report(client, "installed", fp, attempt=n).status_code == 200
    # different kind with same value is independent
    assert report(client, "handshake", fp, attempt=n).status_code == 200


def test_fingerprint_format_tolerance(client):
    pem, fp = make_leaf()
    register_batch(client, gateways=[{"gateway_id": "gw1", "target_pem": pem}])
    n = claim(client)
    colon_upper = ":".join(fp[i:i + 2] for i in range(0, 64, 2)).upper()
    r = report(client, "installed", f"sha256:{colon_upper}", attempt=n)
    assert r.status_code == 200, r.text
    assert r.json()["fingerprint"] == fp


def test_invalid_fingerprint_is_422(client):
    register_batch(client)
    claim(client)
    r = report(client, "installed", "not-a-fingerprint")
    assert r.status_code == 422


def test_receipt_for_unknown_attempt_is_404(client):
    register_batch(client)
    r = report(client, "installed", "aa" * 32, attempt=99)
    assert r.status_code == 404


# ---------------------------------------------------------------------------
# Query: missing / mismatch / latest-only
# ---------------------------------------------------------------------------


def test_query_reports_missing_and_mismatch(client):
    _, target_fp = make_leaf()
    register_batch(client, gateways=[{"gateway_id": "gw1", "target_fingerprint": target_fp}])
    n = claim(client)

    q = client.get("/batches/b1").json()
    g = q["gateways"][0]
    assert g["latest_attempt"] == 1
    assert "installed" in g["missing"] and "handshake" in g["missing"]

    report(client, "installed", OTHER_FP, attempt=n)
    g = client.get("/batches/b1").json()["gateways"][0]
    assert g["missing"] == ["handshake"]
    assert g["mismatched"] == ["installed"]
    assert g["installed_match"] is False
    assert g["ready"] is False

    report(client, "handshake", target_fp, attempt=n)
    g = client.get("/batches/b1").json()["gateways"][0]
    assert g["missing"] == []
    assert g["mismatched"] == ["installed"]
    assert g["ready"] is False


def test_only_latest_attempt_counts(client):
    pem, fp = make_leaf()
    register_batch(client, gateways=[{"gateway_id": "gw1", "target_pem": pem}])
    n1 = claim(client)
    report(client, "installed", fp, attempt=n1)
    report(client, "handshake", fp, attempt=n1)
    assert client.get("/batches/b1").json()["gateways"][0]["ready"] is True

    n2 = claim(client)  # reload again; new attempt has no receipts yet
    g = client.get("/batches/b1").json()["gateways"][0]
    assert g["latest_attempt"] == n2
    assert g["ready"] is False
    assert set(g["missing"]) == {"installed", "handshake"}

    report(client, "installed", fp, attempt=n2)
    report(client, "handshake", fp, attempt=n2)
    assert client.get("/batches/b1").json()["gateways"][0]["ready"] is True


# ---------------------------------------------------------------------------
# Seal / acceptance
# ---------------------------------------------------------------------------


def _ready_two_gateways(client):
    pem1, fp1 = make_leaf("gw1")
    pem2, fp2 = make_leaf("gw2")
    register_batch(client, "b1", [
        {"gateway_id": "gw1", "target_pem": pem1},
        {"gateway_id": "gw2", "target_pem": pem2},
    ])
    n1 = claim(client, gw="gw1")
    n2 = claim(client, gw="gw2")
    for gw, n, fp in (("gw1", n1, fp1), ("gw2", n2, fp2)):
        report(client, "installed", fp, gw=gw, attempt=n)
        report(client, "handshake", fp, gw=gw, attempt=n)
    return {"gw1": n1, "gw2": n2}, (fp1, fp2)


def test_seal_requires_every_gateway_ready(client):
    attempts, _ = _ready_two_gateways(client)
    # break gw2 handshake with a mismatching first value scenario:
    # instead create a fresh batch where gw2 only has install receipt.
    pem, fp = make_leaf("z")
    register_batch(client, "bad", [{"gateway_id": "z", "target_pem": pem}])
    n = claim(client, "bad", "z")
    report(client, "installed", fp, batch="bad", gw="z", attempt=n)
    r = client.post(f"/batches/bad/acceptance", json={"attempts": {"z": n}})
    assert r.status_code == 409
    assert r.json()["code"] == "acceptance_criteria_not_met"
    assert r.json()["blockers"][0]["missing"] == ["handshake"]
    assert client.get("/batches/bad").json()["sealed"] is False


def test_seal_with_seen_attempts_then_blocks_new_attempts(client):
    attempts, _ = _ready_two_gateways(client)

    # Officer queried and confirms with the exact attempt map.
    r = client.post("/batches/b1/acceptance", json={"attempts": attempts})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["sealed"] is True
    assert body["status"] == "sealed"
    assert body["sealed_at"]

    # sealed batches reject new attempt numbers
    r = client.post("/batches/b1/gateways/gw1/attempts")
    assert r.status_code == 409
    assert r.json()["code"] == "batch_sealed"

    # query reports sealed
    assert client.get("/batches/b1").json()["sealed"] is True


def test_stale_seen_attempt_is_conflict(client):
    attempts, _ = _ready_two_gateways(client)
    # gateway 1 moves to a new attempt after the officer's query
    newer = claim(client, gw="gw1")
    assert newer == attempts["gw1"] + 1

    r = client.post("/batches/b1/seal", json={"attempts": attempts})
    assert r.status_code == 409
    body = r.json()
    assert body["code"] == "attempt_changed"
    assert body["stale"][0]["gateway_id"] == "gw1"
    assert body["stale"][0]["latest_attempt"] == newer
    assert client.get("/batches/b1").json()["sealed"] is False


def test_seal_accepts_gateway_list_shape(client):
    attempts, _ = _ready_two_gateways(client)
    r = client.post(
        "/batches/b1/confirm",
        json={"gateways": [
            {"gateway_id": gid, "attempt_number": n} for gid, n in attempts.items()
        ]},
    )
    assert r.status_code == 200, r.text
    assert r.json()["sealed"] is True


def test_repeat_seal_is_idempotent(client):
    attempts, _ = _ready_two_gateways(client)
    assert client.post("/batches/b1/accept", json={"attempts": attempts}).status_code == 200
    r = client.post("/batches/b1/accept", json={"attempts": attempts})
    assert r.status_code == 200
    assert r.json()["sealed"] is True
    assert r.json().get("already_sealed") is True


# ---------------------------------------------------------------------------
# Persistence across restart
# ---------------------------------------------------------------------------


def test_sqlite_persistence_across_restart(tmp_path, monkeypatch):
    db_path = tmp_path / "persist.db"
    monkeypatch.setenv("ACCEPTANCE_DB_PATH", str(db_path))
    reset_store()

    with TestClient(app) as c:
        pem, fp = make_leaf("persist-gw")
        c.post("/batches", json={"batch_id": "p1",
                                 "gateways": [{"gateway_id": "g", "target_pem": pem}]})
        n = c.post("/batches/p1/gateways/g/attempts").json()["attempt_number"]
        report(c, "installed", fp, batch="p1", gw="g", attempt=n)

    # "restart": drop cached store and create a brand new client
    reset_store()
    with TestClient(app) as c:
        q = c.get("/batches/p1")
        assert q.status_code == 200
        g = q.json()["gateways"][0]
        assert g["latest_attempt"] == 1
        assert g["installed"]["fingerprint"] == fp
        assert g["handshake"] is None
        assert "handshake" in g["missing"]

        # finish acceptance after restart and seal
        report(c, "handshake", fp, batch="p1", gw="g", attempt=1)
        r = c.post("/batches/p1/acceptance", json={"attempts": {"g": 1}})
        assert r.status_code == 200, r.text
        assert r.json()["sealed"] is True
        assert c.post("/batches/p1/gateways/g/attempts").status_code == 409
    reset_store()


# ---------------------------------------------------------------------------
# Concurrency: attempt numbers stay unique
# ---------------------------------------------------------------------------


def test_concurrent_attempt_claims_are_unique(client):
    register_batch(client, "conc", [{"gateway_id": "g", "target_fingerprint": "ab" * 32}])

    def claim_once(_):
        # Each request goes through the same process-wide store + RLock.
        r = client.post("/batches/conc/gateways/g/attempts")
        assert r.status_code == 200, r.text
        return r.json()["attempt_number"]

    with ThreadPoolExecutor(max_workers=8) as pool:
        numbers = list(pool.map(claim_once, range(20)))
    assert sorted(numbers) == list(range(1, 21))


# ---------------------------------------------------------------------------
# Route / naming compatibility smoke
# ---------------------------------------------------------------------------


def test_receipt_nested_under_attempt_path(client):
    pem, fp = make_leaf()
    register_batch(client, gateways=[{"gateway_id": "gw1", "target_pem": pem}])
    n = claim(client)
    r = client.post(
        f"/batches/b1/gateways/gw1/attempts/{n}/receipts/installed",
        json={"fingerprint": fp},
    )
    assert r.status_code == 200, r.text
    assert r.json()["attempt_number"] == n
    r = client.post(
        f"/gateways/gw1/attempts/{n}/receipts/handshake",
        json={"batch_id": "b1", "sha256": fp},
    )
    assert r.status_code == 200, r.text
    assert client.get("/batches/b1").json()["gateways"][0]["ready"] is True


def test_attempts_listing_endpoint(client):
    register_batch(client)
    claim(client)
    claim(client)
    r = client.get("/batches/b1/gateways/gw1/attempts")
    assert r.status_code == 200
    assert r.json()["attempt_numbers"] == [1, 2]
    assert r.json()["latest_attempt"] == 2


def test_namespace_prefix_rewrite(client):
    pem, fp = make_leaf()
    r = client.post(
        "/acceptance/batches",
        json={"batch_id": "ns", "gateways": [{"gateway_id": "g", "pem": pem}]},
    )
    assert r.status_code == 200, r.text
    n = client.post("/api/acceptance/batches/ns/gateways/g/attempts").json()["attempt_number"]
    r = client.post(f"/acceptance/receipts/installed?batch_id=ns&gateway_id=g&attempt_number={n}&fingerprint={fp}")
    assert r.status_code == 200, r.text
    assert client.get("/acceptance/batches/ns").status_code == 200
    # flat /acceptance/{batch_id} still resolves a batch id
    assert client.get("/acceptance/ns").json()["batch_id"] == "ns"


def test_api_prefix_and_flat_receipt_endpoints(client):
    pem, fp = make_leaf()
    r = client.post("/api/v1/batches",
                    json={"batch_id": "pref", "gateways": [{"gateway_id": "g", "pem": pem}]})
    assert r.status_code == 200
    n = client.post("/api/batches/pref/gateways/g/attempts").json()["attempt_number"]

    r = client.post("/receipts", json={
        "batchId": "pref", "gatewayId": "g", "attemptNumber": n,
        "receiptType": "disk", "sha256": fp,
    })
    assert r.status_code == 200, r.text
    assert r.json()["kind"] == "installed"

    r = client.post("/tls-receipts", json={
        "batch_id": "pref", "gateway": "g", "attempt": n, "fingerprint": fp,
    })
    assert r.status_code == 200
    assert r.json()["kind"] == "handshake"

    q = client.get("/api/v1/batches/pref").json()
    assert q["gateways"][0]["ready"] is True
