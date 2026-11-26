"""HTTP API for certificate-replacement acceptance.

The route surface is deliberately alias-rich: the same workflow is reachable
under RESTful nested paths, flat ``/receipts`` / ``/attempts`` resources and
``/api`` + ``/api/v1`` prefixes.  Request bodies accept the common field-name
variants (snake_case / camelCase / kebab-case normalize to the same key), so
scripts written against slightly different naming conventions still work.
"""

from __future__ import annotations

from typing import Any, Optional

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from .acceptance_store import (
    AcceptanceError,
    ValidationError,
    canonical_kind,
    get_store,
)


# ---------------------------------------------------------------------------
# Lenient payload access
# ---------------------------------------------------------------------------


def _key(value: Any) -> str:
    return "".join(ch for ch in str(value).strip().lower() if ch not in "_- ")


class Fields:
    """Case/separator-insensitive view over a JSON object."""

    def __init__(self, data: Any):
        self.raw = data if isinstance(data, dict) else {}
        self._flat: dict[str, Any] = {}
        for k, v in self.raw.items():
            self._flat[_key(k)] = v
        # Merge one level of common envelopes / nested representations.
        for wrapper in ("data", "payload", "body", "request", "object", "receipt", "attempt"):
            inner = self.raw.get(wrapper)
            if isinstance(inner, dict):
                for k, v in inner.items():
                    self._flat.setdefault(_key(k), v)

    def get(self, *names: str, default: Any = None) -> Any:
        for name in names:
            value = self._flat.get(_key(name))
            if value is not None:
                return value
        return default

    def scalar(self, *names: str, default: Any = None) -> Any:
        """Like :meth:`get`, but skips nested objects/lists."""
        for name in names:
            value = self._flat.get(_key(name))
            if value is not None and not isinstance(value, (dict, list)):
                return value
        return default


def _id_from_path_or_body(path_value: Optional[str], f: Fields, keys: tuple[str, ...]) -> Optional[str]:
    if path_value is not None and str(path_value) != "":
        return str(path_value)
    value = f.scalar(*keys)
    if value is None:
        return None
    return str(value)


async def parse_json(request: Request) -> Any:
    try:
        return await request.json()
    except Exception:
        return None


def as_fields(data: Any) -> Fields:
    if isinstance(data, Fields):
        return data
    return Fields(data)


BATCH_KEYS = ("batch_id", "batchId", "batch", "id", "batch_name", "name")
GATEWAY_KEYS = (
    "gateway_id",
    "gatewayId",
    "gw_id",
    "gwId",
    "gateway_name",
    "gatewayName",
    "name",
    "host",
    "hostname",
    "common_name",
    "cn",
    "id",
    "gateway",
)
ATTEMPT_KEYS = (
    "attempt_number",
    "attemptNumber",
    "attempt_no",
    "attemptNo",
    "attempt_num",
    "attempt",
    "n",
    "seq",
    "sequence",
    "revision",
    "version",
    "attempt_id",
    "attemptId",
)
KIND_KEYS = ("type", "kind", "receipt_type", "receiptType", "report_type", "source", "category")
FP_KEYS = (
    "fingerprint",
    "sha256",
    "sha256_hex",
    "fingerprint_hex",
    "cert_sha256",
    "sha256_fingerprint",
    "fingerprint_sha256",
    "fingerprint_sha256_hex",
    "cert_fingerprint",
    "leaf_fingerprint",
    "target_fingerprint",
    "observed_fingerprint",
    "disk_fingerprint",
    "tls_fingerprint",
    "thumbprint",
    "thumb_print",
    "fp",
    "hash",
    "digest",
    "value",
)
PEM_KEYS = (
    "target_pem",
    "target_cert_pem",
    "target_certificate_pem",
    "target_leaf_pem",
    "leaf_certificate_pem",
    "leaf_cert_pem",
    "leaf_pem",
    "pem",
    "cert_pem",
    "certificate_pem",
    "target_cert",
    "target_certificate",
    "certificate",
    "cert",
)
TARGET_FP_KEYS = (
    "target_fingerprint",
    "expected_fingerprint",
    "target_sha256",
    "expected_sha256",
    "fingerprint",
    "sha256",
)


def extract_gateway_items(data: Any) -> list[dict[str, Any]]:
    """Normalize every supported registration body shape into item dicts."""
    if isinstance(data, list):
        raw_items = data
    else:
        f = Fields(data)
        raw_items = f.get(
            "gateways",
            "gateway_list",
            "items",
            "hosts",
            "targets",
            "certificates",
            "entries",
            "rows",
            "list",
        )
        if raw_items is None:
            # Single gateway object.
            if f.get(*GATEWAY_KEYS) is not None and (
                f.get(*PEM_KEYS) is not None or f.get(*TARGET_FP_KEYS) is not None
            ):
                raw_items = [data]
            else:
                raw_items = []
    if not isinstance(raw_items, list):
        raise ValidationError("gateways 必须是数组")

    items: list[dict[str, Any]] = []
    for raw in raw_items:
        if not isinstance(raw, dict):
            raise ValidationError("网关条目必须是 JSON 对象")
        f = Fields(raw)
        gid = f.scalar(*GATEWAY_KEYS)
        pem = f.scalar(*PEM_KEYS)
        target_fp = f.scalar(*TARGET_FP_KEYS)
        # Nested certificate objects, e.g. {"leaf_certificate": {"pem": "..."}}
        if not isinstance(pem, str):
            for nested_key in (
                "leaf_certificate",
                "target_certificate",
                "target_cert",
                "target",
                "certificate",
                "cert",
                "leaf",
            ):
                nested = f.get(nested_key)
                if isinstance(nested, dict):
                    nf = Fields(nested)
                    nested_pem = nf.get("pem", "cert_pem", "certificate_pem")
                    if isinstance(nested_pem, str):
                        pem = nested_pem
                        break
                    if target_fp is None:
                        target_fp = nf.get(*TARGET_FP_KEYS)
        items.append(
            {
                "gateway_id": None if gid is None else str(gid),
                "target_pem": pem if isinstance(pem, str) else None,
                "target_fingerprint": target_fp,
            }
        )
    return items


def extract_seen_attempts(data: Any) -> Optional[dict[str, Any]]:
    """Pull the gateway->seen-attempt mapping out of a seal/confirm body."""
    if not isinstance(data, dict):
        return None
    f = Fields(data)

    mapping = f.get(
        "attempts",
        "seen_attempts",
        "expected_attempts",
        "attempt_numbers",
        "attemptNumbers",
        "seen",
        "versions",
        "latest_attempts",
    )
    result: dict[str, Any] = {}

    if isinstance(mapping, dict):
        result.update({str(k): v for k, v in mapping.items()})
    elif isinstance(mapping, list):
        for entry in mapping:
            if isinstance(entry, dict):
                ef = Fields(entry)
                gid = ef.scalar(*GATEWAY_KEYS)
                num = ef.scalar(*ATTEMPT_KEYS)
                if gid is not None and num is not None:
                    result[str(gid)] = num
            elif isinstance(entry, (int, str)):
                result[str(entry)] = None  # gateway list without numbers

    gateways = f.get("gateways")
    if isinstance(gateways, dict):
        for k, v in gateways.items():
            result.setdefault(str(k), v)
    elif isinstance(gateways, list):
        for entry in gateways:
            if isinstance(entry, dict):
                ef = Fields(entry)
                gid = ef.scalar(*GATEWAY_KEYS)
                num = ef.scalar(*ATTEMPT_KEYS)
                if gid is not None and num is not None:
                    result.setdefault(str(gid), num)

    # Other common wrappers for per-gateway confirmations.
    for wrapper_name in ("confirmations", "acceptances", "items", "results", "selections"):
        entries = f.get(wrapper_name)
        if isinstance(entries, list):
            for entry in entries:
                if isinstance(entry, dict):
                    ef = Fields(entry)
                    gid = ef.scalar(*GATEWAY_KEYS)
                    num = ef.scalar(*ATTEMPT_KEYS)
                    if gid is not None and num is not None:
                        result.setdefault(str(gid), num)
        elif isinstance(entries, dict):
            for k, v in entries.items():
                if isinstance(v, dict):
                    num = Fields(v).get(*ATTEMPT_KEYS)
                    if num is not None:
                        result.setdefault(str(k), num)
                else:
                    result.setdefault(str(k), v)

    # Scalar attempt applied to every gateway.
    scalar = f.get("attempt", "attempt_number", "attemptNumber", "latest_attempt")
    if scalar is not None and not isinstance(scalar, (dict, list)):
        result.setdefault("*", scalar)

    # Bare mapping body: {"gw-1": 2, "gw-2": 1}
    if not result:
        reserved = {_key(k) for k in ("batch_id", "seal", "confirm", "dry_run", "note", "comment")}
        bare = {
            str(k): v
            for k, v in data.items()
            if _key(k) not in reserved and isinstance(v, (int, float, str)) and str(v).strip()
        }
        if bare and all(_looks_like_attempt(v) for v in bare.values()):
            result.update(bare)

    return result or None


def _looks_like_attempt(v: Any) -> bool:
    try:
        int(v)
        return True
    except (TypeError, ValueError):
        return False


def expand_wildcard(mapping: Optional[dict[str, Any]], gateway_ids: list[str]) -> Optional[dict[str, Any]]:
    if not mapping:
        return None
    wildcard = mapping.pop("*", None)
    if wildcard is not None:
        for gid in gateway_ids:
            mapping.setdefault(gid, wildcard)
    # Drop explicit null placeholders.
    return {k: v for k, v in mapping.items() if v is not None} or None


# ---------------------------------------------------------------------------
# Router
# ---------------------------------------------------------------------------

router = APIRouter(tags=["acceptance"])


def _store():
    return get_store()


def error_response(exc: AcceptanceError) -> JSONResponse:
    body: dict[str, Any] = {"detail": exc.message, "code": exc.code}
    body.update(exc.extra)
    return JSONResponse(status_code=exc.status_code, content=body)


# ---- batch registration / query ------------------------------------------


@router.post("/batches")
async def create_batch(request: Request):
    data = await parse_json(request)
    if data is None:
        data = {}
    f = as_fields(data)
    batch_id = _id_from_path_or_body(None, f, BATCH_KEYS)
    if batch_id is None:
        batch_id = request.query_params.get("batch_id") or request.query_params.get("id")
    items = extract_gateway_items(data)
    result = _store().create_batch(batch_id, items)
    result["created"] = True
    return result


@router.get("/batches")
async def list_batches():
    return _store().list_batches()


@router.get("/batches/{batch_id}")
async def get_batch(batch_id: str):
    return _store().batch_status(batch_id)


@router.post("/batches/{batch_id}/gateways")
async def add_gateways(batch_id: str, request: Request):
    data = await parse_json(request)
    items = extract_gateway_items(data if data is not None else {})
    return _store().add_gateways(batch_id, items)


@router.delete("/batches/{batch_id}")
async def delete_batch(batch_id: str):
    return _store().delete_batch(batch_id)


@router.get("/batches/{batch_id}/gateways/{gateway_id}")
async def get_gateway_under_batch(batch_id: str, gateway_id: str):
    return _store().gateway_status(gateway_id, batch_id)


@router.get("/batches/{batch_id}/gateways")
async def list_gateways_under_batch(batch_id: str):
    status = _store().batch_status(batch_id)
    return {
        "batch_id": batch_id,
        "gateways": status["gateways"],
        "total": status["gateway_count"],
        "count": status["gateway_count"],
    }


@router.put("/batches/{batch_id}")
async def put_batch(batch_id: str, request: Request):
    """Idempotent-ish registration: create the batch if missing and add any
    gateways contained in the body."""
    data = await parse_json(request)
    items = extract_gateway_items(data if data is not None else {})
    store = _store()
    try:
        store.batch_status(batch_id)
    except Exception:
        result = store.create_batch(batch_id, items)
        result["upserted"] = True
        return result
    if items:
        return store.add_gateways(batch_id, items)
    return store.batch_status(batch_id)


@router.get("/acceptance")
async def get_acceptance_by_query(batch_id: str):
    return _store().batch_status(batch_id)


@router.post("/batches/query")
async def query_batch_by_body(request: Request):
    data = await parse_json(request)
    f = as_fields(data)
    batch_id = _id_from_path_or_body(None, f, BATCH_KEYS)
    if not batch_id:
        raise ValidationError("缺少 batch_id")
    return _store().batch_status(batch_id)


# ---- attempts -------------------------------------------------------------


@router.post("/batches/{batch_id}/gateways/{gateway_id}/attempts")
async def issue_attempt_nested(batch_id: str, gateway_id: str):
    return _store().issue_attempt(gateway_id, batch_id)


@router.post("/gateways/{gateway_id}/attempts")
async def issue_attempt_flat(gateway_id: str, request: Request):
    data = await parse_json(request)
    f = as_fields(data)
    batch_id = _id_from_path_or_body(None, f, BATCH_KEYS)
    return _store().issue_attempt(gateway_id, batch_id)


@router.post("/attempts")
async def issue_attempt_body(request: Request):
    data = await parse_json(request)
    f = as_fields(data)
    gateway_id = _id_from_path_or_body(None, f, GATEWAY_KEYS)
    batch_id = _id_from_path_or_body(None, f, BATCH_KEYS)
    qp = request.query_params
    if gateway_id is None:
        gateway_id = qp.get("gateway_id") or qp.get("gatewayId") or qp.get("gateway")
    if batch_id is None:
        batch_id = qp.get("batch_id") or qp.get("batchId") or qp.get("batch")
    if gateway_id is None:
        raise ValidationError("缺少 gateway_id")
    return _store().issue_attempt(gateway_id, batch_id)


# ---- receipts -------------------------------------------------------------


@router.get("/batches/{batch_id}/gateways/{gateway_id}/attempts")
async def list_attempts_nested(batch_id: str, gateway_id: str):
    return _store().list_attempts(gateway_id, batch_id)


@router.get("/gateways/{gateway_id}/attempts")
async def list_attempts_flat(gateway_id: str, batch_id: Optional[str] = None):
    return _store().list_attempts(gateway_id, batch_id)


# ---- receipts -------------------------------------------------------------


async def _file_receipt(
    request: Request,
    *,
    gateway_id: Optional[str] = None,
    batch_id: Optional[str] = None,
    attempt_number: Any = None,
    kind: Optional[str] = None,
) -> JSONResponse | dict[str, Any]:
    data = await parse_json(request)
    f = as_fields(data)
    qp = request.query_params

    gateway_id = gateway_id or _id_from_path_or_body(None, f, GATEWAY_KEYS)
    if gateway_id is None and isinstance(f.get("gateway"), dict):
        gateway_id = _id_from_path_or_body(None, Fields(f.get("gateway")), GATEWAY_KEYS)
    if gateway_id is None:
        gateway_id = qp.get("gateway_id") or qp.get("gatewayId") or qp.get("gateway")
    if gateway_id is None:
        raise ValidationError("缺少 gateway_id / gateway（网关标识）")
    batch_id = batch_id or _id_from_path_or_body(None, f, BATCH_KEYS)
    if batch_id is None and isinstance(f.get("batch"), dict):
        batch_id = _id_from_path_or_body(None, Fields(f.get("batch")), BATCH_KEYS)
    if batch_id is None:
        batch_id = qp.get("batch_id") or qp.get("batchId") or qp.get("batch")

    if attempt_number is None:
        attempt_number = f.scalar(*ATTEMPT_KEYS) or qp.get("attempt_number") or qp.get("attempt")
    if kind is None:
        kind = f.scalar(*KIND_KEYS) or qp.get("type") or qp.get("kind")
    kind = canonical_kind(kind)

    fingerprint = f.scalar(*FP_KEYS)
    if fingerprint is None:
        fingerprint = qp.get("fingerprint") or qp.get("sha256")
    # Nested fingerprint object, e.g. {"fingerprint": {"sha256": "..."}}
    if fingerprint is None:
        fp_obj = f.get("fingerprint", "fp", "thumbprint")
        if isinstance(fp_obj, dict):
            of = Fields(fp_obj)
            fingerprint = of.scalar(*FP_KEYS)

    return _store().put_receipt(gateway_id, batch_id, attempt_number, kind, fingerprint)


@router.post("/receipts")
async def post_receipt_generic(request: Request):
    return await _file_receipt(request)


@router.post("/receipts/{kind}")
async def post_receipt_typed(kind: str, request: Request):
    return await _file_receipt(request, kind=kind)


@router.post("/gateways/{gateway_id}/receipts")
async def post_receipt_for_gateway(gateway_id: str, request: Request):
    return await _file_receipt(request, gateway_id=gateway_id)


@router.post("/gateways/{gateway_id}/receipts/{kind}")
async def post_receipt_for_gateway_typed(gateway_id: str, kind: str, request: Request):
    return await _file_receipt(request, gateway_id=gateway_id, kind=kind)


@router.post("/batches/{batch_id}/gateways/{gateway_id}/receipts")
async def post_receipt_nested(batch_id: str, gateway_id: str, request: Request):
    return await _file_receipt(request, gateway_id=gateway_id, batch_id=batch_id)


@router.post("/batches/{batch_id}/gateways/{gateway_id}/receipts/{kind}")
async def post_receipt_nested_typed(
    batch_id: str, gateway_id: str, kind: str, request: Request
):
    return await _file_receipt(
        request, gateway_id=gateway_id, batch_id=batch_id, kind=kind
    )


# Receipts nested under an explicit attempt number in the path.
@router.post("/gateways/{gateway_id}/attempts/{attempt_number}/receipts")
async def post_receipt_under_attempt_flat(
    gateway_id: str, attempt_number: int, request: Request
):
    return await _file_receipt(
        request, gateway_id=gateway_id, attempt_number=attempt_number
    )


@router.post("/gateways/{gateway_id}/attempts/{attempt_number}/receipts/{kind}")
async def post_receipt_under_attempt_flat_typed(
    gateway_id: str, attempt_number: int, kind: str, request: Request
):
    return await _file_receipt(
        request, gateway_id=gateway_id, attempt_number=attempt_number, kind=kind
    )


@router.post(
    "/batches/{batch_id}/gateways/{gateway_id}/attempts/{attempt_number}/receipts"
)
async def post_receipt_under_attempt_nested(
    batch_id: str, gateway_id: str, attempt_number: int, request: Request
):
    return await _file_receipt(
        request,
        gateway_id=gateway_id,
        batch_id=batch_id,
        attempt_number=attempt_number,
    )


@router.post(
    "/batches/{batch_id}/gateways/{gateway_id}/attempts/{attempt_number}/receipts/{kind}"
)
async def post_receipt_under_attempt_nested_typed(
    batch_id: str,
    gateway_id: str,
    attempt_number: int,
    kind: str,
    request: Request,
):
    return await _file_receipt(
        request,
        gateway_id=gateway_id,
        batch_id=batch_id,
        attempt_number=attempt_number,
        kind=kind,
    )


# Typed top-level report endpoints for the two actors.
@router.post("/receipts/installed")
async def post_installed_alias(request: Request):
    return await _file_receipt(request, kind="installed")


@router.post("/receipts/handshake")
async def post_handshake_alias(request: Request):
    return await _file_receipt(request, kind="handshake")


# ---- query aliases --------------------------------------------------------


@router.get("/batches/{batch_id}/status")
async def get_batch_status(batch_id: str):
    return _store().batch_status(batch_id)


@router.get("/batches/{batch_id}/acceptance")
async def get_batch_acceptance(batch_id: str):
    return _store().batch_status(batch_id)


@router.get("/acceptance/{batch_id}")
async def get_acceptance_flat(batch_id: str):
    return _store().batch_status(batch_id)


@router.get("/status/{batch_id}")
async def get_status_flat(batch_id: str):
    return _store().batch_status(batch_id)


@router.get("/gateways/{gateway_id}")
async def get_gateway_flat(gateway_id: str, batch_id: Optional[str] = None):
    return _store().gateway_status(gateway_id, batch_id)


# ---- sealing / confirmation ----------------------------------------------


async def _seal(batch_id: str, request: Request) -> dict[str, Any]:
    data = await parse_json(request)
    if data is None:
        data = {}
    # Path batch id wins; body may still supply it for flat endpoints.
    f = as_fields(data)
    body_batch = _id_from_path_or_body(None, f, BATCH_KEYS)
    effective_id = batch_id or body_batch
    if not effective_id:
        raise ValidationError("缺少 batch_id")

    summary_before = _store().batch_status(effective_id)
    mapping = extract_seen_attempts(data)
    mapping = expand_wildcard(
        mapping, [g["gateway_id"] for g in summary_before["gateways"]]
    )
    return _store().seal_batch(effective_id, mapping)


@router.post("/batches/{batch_id}/acceptance")
async def seal_acceptance(batch_id: str, request: Request):
    return await _seal(batch_id, request)


@router.post("/batches/{batch_id}/accept")
async def seal_accept(batch_id: str, request: Request):
    return await _seal(batch_id, request)


@router.post("/batches/{batch_id}/confirm")
async def seal_confirm(batch_id: str, request: Request):
    return await _seal(batch_id, request)


@router.post("/batches/{batch_id}/seal")
async def seal_path(batch_id: str, request: Request):
    return await _seal(batch_id, request)


@router.post("/batches/{batch_id}/finalize")
async def seal_finalize(batch_id: str, request: Request):
    return await _seal(batch_id, request)


@router.post("/acceptance")
async def seal_flat_acceptance(request: Request):
    return await _seal("", request)


@router.post("/accept")
async def seal_flat_accept(request: Request):
    return await _seal("", request)


@router.post("/seal")
async def seal_flat(request: Request):
    return await _seal("", request)


# ---------------------------------------------------------------------------
# Extra path aliases registered imperatively (singular nouns, actor reports)
# ---------------------------------------------------------------------------

_EXTRA_POST_ALIASES: dict[str, str] = {
    # singular batch/gateway/attempt nouns
    "/batch": "create_batch",
    "/batch/{batch_id}/gateway": "add_gateways",
    "/batch/{batch_id}/gateways": "add_gateways",
    "/batch/{batch_id}/gateway/{gateway_id}/attempt": "issue_attempt_nested",
    "/batch/{batch_id}/gateways/{gateway_id}/attempt": "issue_attempt_nested",
    "/batches/{batch_id}/gateways/{gateway_id}/attempt": "issue_attempt_nested",
    "/batches/{batch_id}/gateway/{gateway_id}/attempt": "issue_attempt_nested",
    "/batches/{batch_id}/gateway/{gateway_id}/attempts": "issue_attempt_nested",
    "/batches/{batch_id}/gateways/{gateway_id}/reload": "issue_attempt_nested",
    "/batches/{batch_id}/gateways/{gateway_id}/reloads": "issue_attempt_nested",
    "/batches/{batch_id}/gateways/{gateway_id}/receipt": "post_receipt_nested",
    "/gateway/{gateway_id}/attempt": "issue_attempt_flat",
    "/gateway/{gateway_id}/attempts": "issue_attempt_flat",
    "/attempt": "issue_attempt_body",
    # "reload" is the business action that triggers a new attempt number
    "/reloads": "issue_attempt_body",
    "/reload": "issue_attempt_body",
    "/gateways/{gateway_id}/reloads": "issue_attempt_flat",
    "/batches/{batch_id}/gateways/{gateway_id}/reloads": "issue_attempt_nested",
    # actor report endpoints
    "/installed-receipts": "post_installed_alias",
    "/disk-receipts": "post_installed_alias",
    "/install-receipts": "post_installed_alias",
    "/install-reports": "post_installed_alias",
    "/installations": "post_installed_alias",
    "/installed-certificates": "post_installed_alias",
    "/installed": "post_installed_alias",
    "/reports/installed": "post_installed_alias",
    "/reports/disk": "post_installed_alias",
    "/receipts/disk": "post_installed_alias",
    "/receipts/install": "post_installed_alias",
    "/receipts/on-disk": "post_installed_alias",
    "/handshake-receipts": "post_handshake_alias",
    "/tls-receipts": "post_handshake_alias",
    "/handshake-reports": "post_handshake_alias",
    "/tls-reports": "post_handshake_alias",
    "/inspections": "post_handshake_alias",
    "/probe-reports": "post_handshake_alias",
    "/handshake": "post_handshake_alias",
    "/reports/handshake": "post_handshake_alias",
    "/reports/tls": "post_handshake_alias",
    "/reports": "post_receipt_generic",
    "/receipts/tls": "post_handshake_alias",
    "/receipts/inspection": "post_handshake_alias",
    "/receipts/probe": "post_handshake_alias",
    # singular receipt resources
    "/receipt": "post_receipt_generic",
    # query by body
    "/query": "query_batch_by_body",
    # seal aliases
    "/batches/{batch_id}/archive": "seal_path",
    "/batches/{batch_id}/seal-batch": "seal_path",
}

_EXTRA_GET_ALIASES: dict[str, str] = {
    "/batch/{batch_id}": "get_batch",
    "/batch/{batch_id}/status": "get_batch_status",
    "/batch/{batch_id}/acceptance": "get_batch_acceptance",
    "/batches/{batch_id}/report": "get_batch_status",
    "/batches/{batch_id}/result": "get_batch_status",
    "/batches/{batch_id}/results": "get_batch_status",
    "/batches/{batch_id}/verification": "get_batch_acceptance",
    "/batches/{batch_id}/detail": "get_batch",
}


def register_aliases(target: APIRouter) -> None:
    endpoints = {route.name: route.endpoint for route in router.routes}
    for path, name in _EXTRA_POST_ALIASES.items():
        target.add_api_route(
            path,
            endpoints[name],
            methods=["POST"],
            tags=["acceptance"],
            include_in_schema=False,
        )
    for path, name in _EXTRA_GET_ALIASES.items():
        target.add_api_route(
            path,
            endpoints[name],
            methods=["GET"],
            tags=["acceptance"],
            include_in_schema=False,
        )
