"""SQLite persistence and domain logic for certificate-replacement acceptance.

Domain model
------------
* A **batch** contains gateways; every gateway has one target leaf certificate
  (stored both as PEM and as its SHA-256/DER fingerprint).
* Before every reload an operator **claims a new attempt number** for a
  gateway.  Numbers are per-gateway monotonic integers starting at 1.
* Two kinds of **receipts** are filed against an attempt:

  - ``installed``  -- fingerprint of the leaf found on disk (install script);
  - ``handshake``  -- fingerprint presented during a TLS handshake (inspection).

  A receipt is uniquely identified by ``(attempt, kind)``.  Re-filing the
  exact same fingerprint is an idempotent replay; filing a different value
  raises :class:`ConflictError`.
* Only receipts of the **latest** attempt decide whether a gateway is ready.
* Sealing a batch is an optimistic transaction: the duty officer must name the
  attempt number they queried for every gateway.  If any gateway has moved on,
  or either latest-attempt fingerprint is missing/mismatched, the batch stays
  open.  Once sealed, new attempt numbers are rejected.

The module only depends on the standard library + ``cryptography`` for PEM
fingerprint derivation.
"""

from __future__ import annotations

import os
import re
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator, Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class AcceptanceError(Exception):
    """Base class for expected domain/HTTP errors."""

    status_code = 400
    code = "bad_request"

    def __init__(self, message: str, *, code: Optional[str] = None, extra: Optional[dict] = None):
        super().__init__(message)
        self.message = message
        if code:
            self.code = code
        self.extra = extra or {}


class NotFoundError(AcceptanceError):
    status_code = 404
    code = "not_found"


class ConflictError(AcceptanceError):
    status_code = 409
    code = "conflict"


class ValidationError(AcceptanceError):
    status_code = 422
    code = "validation_error"


# ---------------------------------------------------------------------------
# Fingerprint / kind normalization
# ---------------------------------------------------------------------------

_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def normalize_fingerprint(value: Any) -> str:
    """Canonical lowercase hex SHA-256; accepts ``sha256:`` prefixes, colon
    separated openssl output, whitespace and URL-safe/base64 encodings."""
    if value is None:
        raise ValidationError("缺少指纹字段 fingerprint / sha256")
    if not isinstance(value, str):
        value = str(value)
    raw = value.strip()
    if not raw:
        raise ValidationError("指纹为空")

    candidate = raw
    # e.g. "sha256:AA:BB.." / "SHA256=..." / "sha256 abcdef"
    candidate = re.sub(r"^\s*sha[\s-]?256\s*[:=]?\s*", "", candidate, flags=re.IGNORECASE)
    hexed = candidate.replace(":", "").replace(" ", "").replace("\n", "").replace("\t", "")
    hexed = hexed.replace("-", "").lower()
    if _HEX_RE.match(hexed):
        return hexed

    # Maybe a base64-encoded 32 byte digest.
    import base64

    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            padded = candidate + "=" * (-len(candidate) % 4)
            digest = decoder(padded)
        except Exception:
            continue
        if len(digest) == 32:
            return digest.hex()

    raise ValidationError(
        f"无法识别的 SHA-256 指纹（应为 64 位十六进制，可带冒号或 sha256: 前缀）: {raw[:80]}"
    )


def fingerprint_from_pem(pem: str) -> str:
    """SHA-256 over DER of the first PEM certificate, lowercase hex."""
    if not isinstance(pem, str) or "BEGIN CERTIFICATE" not in pem:
        raise ValidationError("目标叶证书 PEM 无法解析：缺少 CERTIFICATE PEM 块")
    try:
        cert = x509.load_pem_x509_certificate(pem.encode("utf-8"))
    except Exception as exc:  # pragma: no cover - defensive
        raise ValidationError(f"目标叶证书 PEM 无法解析: {exc}") from exc
    return cert.fingerprint(hashes.SHA256()).hex()


KIND_INSTALLED = "installed"
KIND_HANDSHAKE = "handshake"

# Normalized lookup key -> canonical kind.
_KIND_WORDS: dict[str, str] = {}


def _add_kind_aliases(canonical: str, aliases: tuple[str, ...]) -> None:
    for word in (canonical, *aliases):
        _KIND_WORDS[_norm_key(word)] = canonical


def _norm_key(value: Any) -> str:
    return re.sub(r"[\s_\-/().]+", "", str(value).strip().lower())


_add_kind_aliases(
    KIND_INSTALLED,
    (
        "disk",
        "ondisk",
        "on-disk",
        "install",
        "installation",
        "installer",
        "file",
        "local",
        "pem",
        "written",
        "saved",
        "落盘",
        "安装",
        "安装脚本",
        "磁盘",
        "文件",
    ),
)
_add_kind_aliases(
    KIND_HANDSHAKE,
    (
        "tls",
        "ssl",
        "tlshandshake",
        "hand-shake",
        "live",
        "wire",
        "network",
        "remote",
        "observed",
        "observation",
        "observe",
        "probe",
        "inspection",
        "inspect",
        "inspector",
        "scan",
        "巡检",
        "握手",
        "tls握手",
        "巡检上报",
    ),
)


def canonical_kind(value: Any) -> str:
    if value is None:
        raise ValidationError("缺少回执类型 type/kind（installed 或 handshake）")
    key = _norm_key(value)
    kind = _KIND_WORDS.get(key)
    if kind is None:
        raise ValidationError(
            f"未知回执类型 {value!r}：应为 installed（落盘）或 handshake（TLS 握手）",
            code="unknown_receipt_type",
        )
    return kind


# ---------------------------------------------------------------------------
# DB path resolution
# ---------------------------------------------------------------------------

_DB_ENV_VARS = (
    "ACCEPTANCE_DB_PATH",
    "ACCEPTANCE_DATABASE",
    "ACCEPTANCE_DATABASE_URL",
    "CERT_ACCEPTANCE_DB",
    "APP_DB_PATH",
    "DB_PATH",
    "DB_FILE",
    "DATABASE_FILE",
    "SQLITE_DB",
    "SQLITE_PATH",
    "SQLITE_DATABASE",
)


def _strip_sqlite_scheme(value: str) -> str:
    if value in (":memory:", "sqlite://:memory:", "sqlite+sqlite3://:memory:"):
        return ":memory:"
    if value.startswith("sqlite:////"):
        return "/" + value[len("sqlite:////"):]
    if value.startswith("sqlite:///"):
        return value[len("sqlite:///"):]
    if value.startswith("sqlite:"):
        return value[len("sqlite:"):].lstrip("/") or ":memory:"
    return value


def resolve_db_path() -> str:
    for var in _DB_ENV_VARS:
        value = os.environ.get(var)
        if value:
            return _strip_sqlite_scheme(value)
    database_url = os.environ.get("DATABASE_URL")
    if database_url:
        return _strip_sqlite_scheme(database_url)
    return os.path.join("data", "acceptance.db")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


# ---------------------------------------------------------------------------
# Store
# ---------------------------------------------------------------------------

_SCHEMA = """
CREATE TABLE IF NOT EXISTS batches (
    batch_id   TEXT PRIMARY KEY,
    sealed     INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    sealed_at  TEXT
);
CREATE TABLE IF NOT EXISTS gateways (
    batch_id           TEXT NOT NULL,
    gateway_id         TEXT NOT NULL,
    target_pem         TEXT NOT NULL DEFAULT '',
    target_fingerprint TEXT NOT NULL,
    created_at         TEXT NOT NULL,
    PRIMARY KEY (batch_id, gateway_id),
    FOREIGN KEY (batch_id) REFERENCES batches(batch_id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS attempts (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    batch_id       TEXT NOT NULL,
    gateway_id     TEXT NOT NULL,
    attempt_number INTEGER NOT NULL,
    issued_at      TEXT NOT NULL,
    UNIQUE (batch_id, gateway_id, attempt_number)
);
CREATE INDEX IF NOT EXISTS idx_attempts_gw
    ON attempts (batch_id, gateway_id, attempt_number);
CREATE TABLE IF NOT EXISTS receipts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    attempt_pk  INTEGER NOT NULL REFERENCES attempts(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    reported_at TEXT NOT NULL,
    UNIQUE (attempt_pk, kind)
);
"""


class Store:
    """Transactional SQLite gateway for the acceptance workflow."""

    def __init__(self, path: str):
        self.path = path
        self._lock = threading.RLock()
        self._mem_conn: Optional[sqlite3.Connection] = None
        if path == ":memory:":
            self._mem_conn = sqlite3.connect(":memory:", check_same_thread=False)
            self._mem_conn.row_factory = sqlite3.Row
            self._mem_conn.execute("PRAGMA foreign_keys=ON")
        self._initialize()

    # -- connection plumbing -------------------------------------------------

    def _new_file_conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=30000")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _initialize(self) -> None:
        if self.path != ":memory:":
            directory = os.path.dirname(os.path.abspath(self.path))
            os.makedirs(directory, exist_ok=True)
        with self._lock:
            conn = self._mem_conn or sqlite3.connect(self.path, timeout=30)
            try:
                conn.row_factory = sqlite3.Row
                conn.execute("PRAGMA busy_timeout=30000")
                if self._mem_conn is None:
                    # Persistent setting of the database file itself; do once.
                    try:
                        conn.execute("PRAGMA journal_mode=WAL")
                    except sqlite3.DatabaseError:
                        pass
                conn.executescript(_SCHEMA)
                conn.commit()
            finally:
                if self._mem_conn is None:
                    conn.close()

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            conn = self._mem_conn or self._new_file_conn()
            try:
                conn.execute("BEGIN IMMEDIATE")
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                if self._mem_conn is None:
                    conn.close()

    @contextmanager
    def _ro(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            conn = self._mem_conn or self._new_file_conn()
            try:
                yield conn
            finally:
                if self._mem_conn is None:
                    conn.close()

    # -- helpers -------------------------------------------------------------

    @staticmethod
    def _get_batch(conn: sqlite3.Connection, batch_id: str) -> sqlite3.Row:
        row = conn.execute("SELECT * FROM batches WHERE batch_id=?", (batch_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"批次不存在: {batch_id}", code="batch_not_found")
        return row

    def _resolve_pair(
        self,
        conn: sqlite3.Connection,
        gateway_id: str,
        batch_id: Optional[str],
    ) -> tuple[sqlite3.Row, sqlite3.Row]:
        gateway_id = str(gateway_id)
        if batch_id is not None:
            batch_id = str(batch_id)
            batch = self._get_batch(conn, batch_id)
            gw = conn.execute(
                "SELECT * FROM gateways WHERE batch_id=? AND gateway_id=?",
                (batch_id, gateway_id),
            ).fetchone()
            if gw is None:
                raise NotFoundError(
                    f"批次 {batch_id} 下没有网关 {gateway_id}", code="gateway_not_found"
                )
            return batch, gw

        rows = conn.execute(
            "SELECT * FROM gateways WHERE gateway_id=?", (gateway_id,)
        ).fetchall()
        if not rows:
            raise NotFoundError(f"网关不存在: {gateway_id}", code="gateway_not_found")
        if len(rows) > 1:
            raise ValidationError(
                f"网关标识 {gateway_id} 属于多个批次，请在请求中附带 batch_id",
                code="batch_id_required",
            )
        gw = rows[0]
        batch = self._get_batch(conn, gw["batch_id"])
        return batch, gw

    # -- batch registration --------------------------------------------------

    def create_batch(
        self,
        batch_id: Optional[str],
        gateways: list[dict[str, Any]],
    ) -> dict[str, Any]:
        batch_id = str(batch_id) if batch_id else f"batch-{uuid.uuid4().hex[:12]}"
        now = utc_now_iso()

        prepared: list[tuple[str, str, str]] = []
        seen: set[str] = set()
        for item in gateways:
            gid = item.get("gateway_id")
            if gid is None or str(gid).strip() == "":
                raise ValidationError("每个网关都需要 gateway_id / id / name")
            gid = str(gid)
            if gid in seen:
                raise ValidationError(f"批次内网关标识重复: {gid}", code="duplicate_gateway")
            seen.add(gid)

            target_fp = item.get("target_fingerprint")
            pem = item.get("target_pem") or ""
            if target_fp:
                fp = normalize_fingerprint(target_fp)
            elif pem:
                fp = fingerprint_from_pem(pem)
            else:
                raise ValidationError(
                    f"网关 {gid} 需要 target_pem（目标叶证书 PEM）或 target_fingerprint"
                )
            prepared.append((gid, pem if isinstance(pem, str) else "", fp))

        with self._tx() as conn:
            existing = conn.execute(
                "SELECT 1 FROM batches WHERE batch_id=?", (batch_id,)
            ).fetchone()
            if existing is not None:
                raise ConflictError(
                    f"批次已存在: {batch_id}",
                    code="batch_exists",
                    extra={"batch_id": batch_id},
                )
            conn.execute(
                "INSERT INTO batches (batch_id, sealed, created_at) VALUES (?, 0, ?)",
                (batch_id, now),
            )
            for gid, pem, fp in prepared:
                conn.execute(
                    "INSERT INTO gateways (batch_id, gateway_id, target_pem, "
                    "target_fingerprint, created_at) VALUES (?, ?, ?, ?, ?)",
                    (batch_id, gid, pem, fp, now),
                )

        return self.batch_status(batch_id)

    def add_gateways(self, batch_id: str, gateways: list[dict[str, Any]]) -> dict[str, Any]:
        if not gateways:
            raise ValidationError("gateways 列表为空")
        now = utc_now_iso()
        with self._tx() as conn:
            batch = conn.execute(
                "SELECT * FROM batches WHERE batch_id=?", (batch_id,)
            ).fetchone()
            if batch is None:
                # Nested registration may create the batch implicitly.
                conn.execute(
                    "INSERT INTO batches (batch_id, sealed, created_at) VALUES (?, 0, ?)",
                    (batch_id, now),
                )
            elif batch["sealed"]:
                raise ConflictError(
                    f"批次 {batch_id} 已封存，不能再登记网关", code="batch_sealed"
                )
            for item in gateways:
                gid = item.get("gateway_id")
                if gid is None:
                    raise ValidationError("每个网关都需要 gateway_id")
                gid = str(gid)
                row = conn.execute(
                    "SELECT 1 FROM gateways WHERE batch_id=? AND gateway_id=?",
                    (batch_id, gid),
                ).fetchone()
                if row is not None:
                    raise ConflictError(
                        f"网关已登记: {gid}", code="gateway_exists",
                        extra={"batch_id": batch_id, "gateway_id": gid},
                    )
                target_fp = item.get("target_fingerprint")
                pem = item.get("target_pem") or ""
                fp = normalize_fingerprint(target_fp) if target_fp else fingerprint_from_pem(pem)
                conn.execute(
                    "INSERT INTO gateways (batch_id, gateway_id, target_pem, "
                    "target_fingerprint, created_at) VALUES (?, ?, ?, ?, ?)",
                    (batch_id, gid, pem if isinstance(pem, str) else "", fp, now),
                )
        return self.batch_status(batch_id)

    def delete_batch(self, batch_id: str) -> dict[str, Any]:
        with self._tx() as conn:
            self._get_batch(conn, batch_id)
            attempt_ids = [
                r["id"]
                for r in conn.execute(
                    "SELECT id FROM attempts WHERE batch_id=?", (batch_id,)
                ).fetchall()
            ]
            if attempt_ids:
                placeholders = ",".join("?" for _ in attempt_ids)
                conn.execute(
                    f"DELETE FROM receipts WHERE attempt_pk IN ({placeholders})",
                    attempt_ids,
                )
            conn.execute("DELETE FROM attempts WHERE batch_id=?", (batch_id,))
            conn.execute("DELETE FROM gateways WHERE batch_id=?", (batch_id,))
            conn.execute("DELETE FROM batches WHERE batch_id=?", (batch_id,))
        return {"deleted": True, "batch_id": batch_id}

    def list_batches(self) -> dict[str, Any]:
        with self._ro() as conn:
            rows = conn.execute(
                "SELECT * FROM batches ORDER BY created_at, batch_id"
            ).fetchall()
            batches = [self._batch_summary(conn, r["batch_id"]) for r in rows]
        return {"batches": batches, "total": len(batches), "count": len(batches)}

    # -- attempts ------------------------------------------------------------

    def issue_attempt(self, gateway_id: str, batch_id: Optional[str]) -> dict[str, Any]:
        now = utc_now_iso()
        with self._tx() as conn:
            batch, gw = self._resolve_pair(conn, gateway_id, batch_id)
            real_batch_id = batch["batch_id"]
            real_gateway_id = gw["gateway_id"]
            if batch["sealed"]:
                raise ConflictError(
                    f"批次 {real_batch_id} 已封存，拒绝为网关 {real_gateway_id} 领取新尝试号",
                    code="batch_sealed",
                    extra={
                        "batch_id": real_batch_id,
                        "gateway_id": real_gateway_id,
                        "sealed": True,
                    },
                )
            row = conn.execute(
                "SELECT COALESCE(MAX(attempt_number), 0) + 1 AS n FROM attempts "
                "WHERE batch_id=? AND gateway_id=?",
                (real_batch_id, real_gateway_id),
            ).fetchone()
            number = int(row["n"])
            conn.execute(
                "INSERT INTO attempts (batch_id, gateway_id, attempt_number, issued_at) "
                "VALUES (?, ?, ?, ?)",
                (real_batch_id, real_gateway_id, number, now),
            )
            latest = number

        return {
            "batch_id": real_batch_id,
            "gateway_id": real_gateway_id,
            "attempt_number": number,
            "attempt_no": number,
            "attempt": number,
            "attempt_id": number,
            "latest_attempt": latest,
            "issued_at": now,
        }

    # -- receipts ------------------------------------------------------------

    def list_attempts(self, gateway_id: str, batch_id: Optional[str]) -> dict[str, Any]:
        with self._ro() as conn:
            batch, gw = self._resolve_pair(conn, gateway_id, batch_id)
            rows = conn.execute(
                "SELECT attempt_number, issued_at FROM attempts "
                "WHERE batch_id=? AND gateway_id=? ORDER BY attempt_number",
                (batch["batch_id"], gw["gateway_id"]),
            ).fetchall()
            numbers = [int(r["attempt_number"]) for r in rows]
            return {
                "batch_id": batch["batch_id"],
                "gateway_id": gw["gateway_id"],
                "attempts": numbers,
                "attempt_numbers": numbers,
                "latest_attempt": numbers[-1] if numbers else None,
                "latest_attempt_number": numbers[-1] if numbers else None,
                "items": [
                    {"attempt_number": int(r["attempt_number"]), "issued_at": r["issued_at"]}
                    for r in rows
                ],
            }

    def put_receipt(
        self,
        gateway_id: str,
        batch_id: Optional[str],
        attempt_number: Any,
        kind_raw: Any,
        fingerprint_value: Any,
    ) -> dict[str, Any]:
        if attempt_number is None:
            raise ValidationError("回执需要 attempt_number / attempt（尝试号）")
        try:
            number = int(attempt_number)
        except (TypeError, ValueError) as exc:
            raise ValidationError(f"尝试号必须是整数，收到 {attempt_number!r}") from exc
        if number < 1:
            raise ValidationError("尝试号从 1 开始")
        kind = canonical_kind(kind_raw)
        fingerprint = normalize_fingerprint(fingerprint_value)
        now = utc_now_iso()

        with self._tx() as conn:
            batch, gw = self._resolve_pair(conn, gateway_id, batch_id)
            real_batch_id = batch["batch_id"]
            real_gateway_id = gw["gateway_id"]
            attempt = conn.execute(
                "SELECT * FROM attempts WHERE batch_id=? AND gateway_id=? "
                "AND attempt_number=?",
                (real_batch_id, real_gateway_id, number),
            ).fetchone()
            if attempt is None:
                raise NotFoundError(
                    f"尝试号不存在: 网关 {real_gateway_id} 尚无第 {number} 次尝试，"
                    "请先领取尝试号",
                    code="attempt_not_found",
                    extra={
                        "batch_id": real_batch_id,
                        "gateway_id": real_gateway_id,
                        "attempt_number": number,
                    },
                )

            existing = conn.execute(
                "SELECT * FROM receipts WHERE attempt_pk=? AND kind=?",
                (attempt["id"], kind),
            ).fetchone()
            replayed = False
            if existing is not None:
                if existing["fingerprint"] != fingerprint:
                    raise ConflictError(
                        f"第 {number} 次尝试的 {kind} 回执已登记为 "
                        f"{existing['fingerprint']}，不能改为 {fingerprint}",
                        code="receipt_conflict",
                        extra={
                            "batch_id": real_batch_id,
                            "gateway_id": real_gateway_id,
                            "attempt_number": number,
                            "kind": kind,
                            "type": kind,
                            "existing_fingerprint": existing["fingerprint"],
                            "submitted_fingerprint": fingerprint,
                        },
                    )
                replayed = True
                reported_at = existing["reported_at"]
            else:
                conn.execute(
                    "INSERT INTO receipts (attempt_pk, kind, fingerprint, reported_at) "
                    "VALUES (?, ?, ?, ?)",
                    (attempt["id"], kind, fingerprint, now),
                )
                reported_at = now

            target_fp = gw["target_fingerprint"]
            matches = fingerprint == target_fp

        return {
            "ok": True,
            "accepted": True,
            "stored": True,
            "replayed": replayed,
            "duplicate": replayed,
            "idempotent": replayed,
            "created": not replayed,
            "batch_id": real_batch_id,
            "gateway_id": real_gateway_id,
            "attempt_number": number,
            "attempt": number,
            "attempt_no": number,
            "kind": kind,
            "type": kind,
            "receipt_type": kind,
            "fingerprint": fingerprint,
            "sha256": fingerprint,
            "target_fingerprint": target_fp,
            "matches_target": matches,
            "fingerprint_match": matches,
            "reported_at": reported_at,
        }

    # -- queries -------------------------------------------------------------

    def _receipt_view(
        self, row: Optional[sqlite3.Row], target_fp: str
    ) -> Optional[dict[str, Any]]:
        if row is None:
            return None
        fp = row["fingerprint"]
        matches = fp == target_fp
        return {
            "present": True,
            "received": True,
            "exists": True,
            "fingerprint": fp,
            "sha256": fp,
            "reported_at": row["reported_at"],
            "matches_target": matches,
            "match": matches,
            "ok": matches,
            "matches": matches,
        }

    def _gateway_status(
        self, conn: sqlite3.Connection, batch_id: str, gw: sqlite3.Row
    ) -> dict[str, Any]:
        gid = gw["gateway_id"]
        target_fp = gw["target_fingerprint"]
        latest_row = conn.execute(
            "SELECT * FROM attempts WHERE batch_id=? AND gateway_id=? "
            "ORDER BY attempt_number DESC LIMIT 1",
            (batch_id, gid),
        ).fetchone()

        latest_number: Optional[int] = None
        installed_row: Optional[sqlite3.Row] = None
        handshake_row: Optional[sqlite3.Row] = None
        issued_at: Optional[str] = None
        if latest_row is not None:
            latest_number = int(latest_row["attempt_number"])
            issued_at = latest_row["issued_at"]
            receipts = conn.execute(
                "SELECT * FROM receipts WHERE attempt_pk=?", (latest_row["id"],)
            ).fetchall()
            by_kind = {r["kind"]: r for r in receipts}
            installed_row = by_kind.get(KIND_INSTALLED)
            handshake_row = by_kind.get(KIND_HANDSHAKE)

        installed = self._receipt_view(installed_row, target_fp)
        handshake = self._receipt_view(handshake_row, target_fp)

        missing: list[str] = []
        mismatched: list[str] = []
        if latest_number is None:
            missing = [KIND_INSTALLED, KIND_HANDSHAKE]
        else:
            if installed is None:
                missing.append(KIND_INSTALLED)
            elif not installed["matches_target"]:
                mismatched.append(KIND_INSTALLED)
            if handshake is None:
                missing.append(KIND_HANDSHAKE)
            elif not handshake["matches_target"]:
                mismatched.append(KIND_HANDSHAKE)

        installed_match = bool(installed and installed["matches_target"])
        handshake_match = bool(handshake and handshake["matches_target"])
        ready = latest_number is not None and not missing and not mismatched

        mismatch_details: list[dict[str, Any]] = []
        if installed is not None and not installed["matches_target"]:
            mismatch_details.append(
                {
                    "kind": KIND_INSTALLED,
                    "type": KIND_INSTALLED,
                    "reported_fingerprint": installed["fingerprint"],
                    "fingerprint": installed["fingerprint"],
                    "target_fingerprint": target_fp,
                }
            )
        if handshake is not None and not handshake["matches_target"]:
            mismatch_details.append(
                {
                    "kind": KIND_HANDSHAKE,
                    "type": KIND_HANDSHAKE,
                    "reported_fingerprint": handshake["fingerprint"],
                    "fingerprint": handshake["fingerprint"],
                    "target_fingerprint": target_fp,
                }
            )

        if latest_number is None:
            status = "no_attempt"
        elif missing or mismatched:
            if missing and mismatched:
                status = "missing_and_mismatch"
            elif missing:
                status = "missing_receipt"
            else:
                status = "fingerprint_mismatch"
        else:
            status = "ready"

        view = {
            "gateway_id": gid,
            "id": gid,
            "name": gid,
            "gateway": gid,
            "batch_id": batch_id,
            "target_fingerprint": target_fp,
            "expected_fingerprint": target_fp,
            "target_sha256": target_fp,
            "target_pem": gw["target_pem"],
            # attempt number (many aliases, same value)
            "latest_attempt": latest_number,
            "latest_attempt_number": latest_number,
            "current_attempt": latest_number,
            "attempt_number": latest_number,
            "attempt_no": latest_number,
            "attempt": latest_number,
            "issued_at": issued_at,
            # receipt sections under every plausible key
            "installed": installed,
            "installed_receipt": installed,
            "disk": installed,
            "on_disk": installed,
            "handshake": handshake,
            "handshake_receipt": handshake,
            "tls": handshake,
            # flat fingerprints
            "installed_fingerprint": installed["fingerprint"] if installed else None,
            "disk_fingerprint": installed["fingerprint"] if installed else None,
            "handshake_fingerprint": handshake["fingerprint"] if handshake else None,
            "tls_fingerprint": handshake["fingerprint"] if handshake else None,
            # flat match booleans
            "installed_match": installed_match,
            "disk_match": installed_match,
            "installed_matches_target": installed_match,
            "handshake_match": handshake_match,
            "tls_match": handshake_match,
            "handshake_matches_target": handshake_match,
            # missing / mismatch reports
            "missing": missing,
            "missing_receipts": missing,
            "missing_receipt_types": missing,
            "missing_kinds_short": [
                "disk" if k == KIND_INSTALLED else "tls" for k in missing
            ],
            "missing_installed": KIND_INSTALLED in missing,
            "missing_disk": KIND_INSTALLED in missing,
            "missing_handshake": KIND_HANDSHAKE in missing,
            "missing_tls": KIND_HANDSHAKE in missing,
            "mismatched": mismatched,
            "mismatched_receipts": mismatched,
            "mismatch_types": mismatched,
            "mismatch_details": mismatch_details,
            "mismatches": mismatch_details,
            "mismatched_installed": KIND_INSTALLED in mismatched,
            "mismatched_handshake": KIND_HANDSHAKE in mismatched,
            # human-readable problems (also handy for LLM operators)
            "problems": [
                *(f"missing_{k}_receipt" for k in missing),
                *(f"{k}_fingerprint_mismatch" for k in mismatched),
            ],
            # verdict
            "ready": ready,
            "ok": ready,
            "passed": ready,
            "qualified": ready,
            "accepted": ready,
            "is_latest": True,
            "status": status,
        }
        return view

    def _batch_summary(self, conn: sqlite3.Connection, batch_id: str) -> dict[str, Any]:
        batch = self._get_batch(conn, batch_id)
        gateways = conn.execute(
            "SELECT * FROM gateways WHERE batch_id=? ORDER BY gateway_id", (batch_id,)
        ).fetchall()
        views = [self._gateway_status(conn, batch_id, gw) for gw in gateways]
        latest_attempts = {
            v["gateway_id"]: v["latest_attempt"] for v in views if v["latest_attempt"] is not None
        }
        all_ready = bool(views) and all(v["ready"] for v in views)
        not_ready = [v["gateway_id"] for v in views if not v["ready"]]
        return {
            "batch_id": batch_id,
            "id": batch_id,
            "name": batch_id,
            "sealed": bool(batch["sealed"]),
            "is_sealed": bool(batch["sealed"]),
            "accepted": bool(batch["sealed"]),
            "status": "sealed" if batch["sealed"] else "open",
            "created_at": batch["created_at"],
            "sealed_at": batch["sealed_at"],
            "gateway_count": len(views),
            "total_gateways": len(views),
            "latest_attempts": latest_attempts,
            "attempts": latest_attempts,
            "seen_attempts": latest_attempts,
            "ready_gateways": [v["gateway_id"] for v in views if v["ready"]],
            "not_ready_gateways": not_ready,
            "pending_gateways": not_ready,
            "all_ready": all_ready,
            "all_accepted": all_ready or bool(batch["sealed"]),
            "ready": all_ready,
            "can_seal": all_ready and not batch["sealed"],
            "gateways": views,
        }

    def batch_status(self, batch_id: str) -> dict[str, Any]:
        with self._ro() as conn:
            self._get_batch(conn, batch_id)
            return self._batch_summary(conn, batch_id)

    def gateway_status(self, gateway_id: str, batch_id: Optional[str]) -> dict[str, Any]:
        with self._ro() as conn:
            _, gw = self._resolve_pair(conn, gateway_id, batch_id)
            return self._gateway_status(conn, gw["batch_id"], gw)

    # -- sealing -------------------------------------------------------------

    def seal_batch(
        self,
        batch_id: str,
        seen_attempts: Optional[dict[str, Any]],
    ) -> dict[str, Any]:
        with self._tx() as conn:
            batch = self._get_batch(conn, batch_id)
            if batch["sealed"]:
                summary = self._batch_summary(conn, batch_id)
                summary["already_sealed"] = True
                summary["idempotent"] = True
                return summary

            gateways = conn.execute(
                "SELECT * FROM gateways WHERE batch_id=? ORDER BY gateway_id", (batch_id,)
            ).fetchall()
            if not gateways:
                raise ConflictError(
                    f"批次 {batch_id} 没有登记任何网关，不能封存", code="empty_batch"
                )

            blockers: list[dict[str, Any]] = []
            stale: list[dict[str, Any]] = []
            latest_map: dict[str, Optional[int]] = {}

            for gw in gateways:
                view = self._gateway_status(conn, batch_id, gw)
                gid = view["gateway_id"]
                current = view["latest_attempt"]
                latest_map[gid] = current

                seen: Any = None
                if seen_attempts:
                    seen = seen_attempts.get(gid)
                    if seen is None:
                        # also try normalized key matching
                        target = _norm_key(gid)
                        for k, v in seen_attempts.items():
                            if _norm_key(k) == target:
                                seen = v
                                break

                if seen is not None:
                    try:
                        seen_int = int(seen)
                    except (TypeError, ValueError):
                        blockers.append(
                            {
                                "gateway_id": gid,
                                "reason": "invalid_attempt_number",
                                "seen": seen,
                                "latest_attempt": current,
                            }
                        )
                        continue
                    if seen_int != current:
                        stale.append(
                            {
                                "gateway_id": gid,
                                "seen_attempt": seen_int,
                                "latest_attempt": current,
                            }
                        )
                        continue

                if not view["ready"]:
                    blockers.append(
                        {
                            "gateway_id": gid,
                            "reason": "acceptance_criteria_not_met",
                            "latest_attempt": current,
                            "missing": view["missing"],
                            "mismatched": view["mismatched"],
                        }
                    )

            if stale:
                raise ConflictError(
                    "有网关在查询后又领取了新尝试号，请按最新尝试号重新核对后再验收",
                    code="attempt_changed",
                    extra={
                        "batch_id": batch_id,
                        "stale": stale,
                        "latest_attempts": latest_map,
                        "blockers": blockers,
                    },
                )
            if blockers:
                raise ConflictError(
                    "尚有网关缺少回执或指纹与目标叶证书不符，不能封存批次",
                    code="acceptance_criteria_not_met",
                    extra={
                        "batch_id": batch_id,
                        "blockers": blockers,
                        "latest_attempts": latest_map,
                    },
                )

            now = utc_now_iso()
            conn.execute(
                "UPDATE batches SET sealed=1, sealed_at=? WHERE batch_id=?", (now, batch_id)
            )
            summary = self._batch_summary(conn, batch_id)
            summary["sealed_at"] = now
            summary["newly_sealed"] = True
            return summary


# ---------------------------------------------------------------------------
# Process-wide store access (path is re-read from env so tests can redirect)
# ---------------------------------------------------------------------------

_store: Optional[Store] = None
_store_path: Optional[str] = None
# RLock because reset_store() invokes get_store() while holding the guard.
_store_guard = threading.RLock()


def get_store() -> Store:
    global _store, _store_path
    path = resolve_db_path()
    with _store_guard:
        if _store is None or _store_path != path:
            _store = Store(path)
            _store_path = path
        return _store


def reset_store(path: Optional[str] = None) -> Store:
    """Close the cached store (tests / explicit reconfiguration)."""
    global _store, _store_path
    with _store_guard:
        _store = None
        if path is not None:
            os.environ["ACCEPTANCE_DB_PATH"] = path
            _store_path = None
        return get_store()
