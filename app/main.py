"""FastAPI entrypoint.

Houses two related services:

* ``/check`` -- the original offline certificate-chain coverage checker.
* certificate-replacement acceptance -- batch gateway registration, attempt
  numbers, idempotent install/handshake receipts, status queries and
  optimistic batch sealing (see :mod:`app.acceptance_api`).
"""

from __future__ import annotations

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware

from .acceptance_api import error_response, register_aliases, router as acceptance_router
from .acceptance_store import AcceptanceError, reset_store
from .models import (
    ChainOut,
    ChainRef,
    CheckRequest,
    CheckResponse,
    ClusterResult,
    GapOut,
    SegmentOut,
    WindowOut,
    iso_z,
)
from .service import (
    PemParseError,
    build_chains,
    coverage_segments,
    parse_cert,
)

app = FastAPI(
    title="Gateway certificate chain coverage checker",
    version="1.0.0",
    description=(
        "Offline check of whether each cluster's certificate chain covers a "
        "maintenance window. Verifies signatures, CA flags and validity "
        "periods only; every chain must terminate at the cluster's own "
        "trusted root. Coverage is computed by interval arithmetic, not by "
        "per-second probing."
    ),
)


@app.get("/healthz")
def healthz() -> dict:
    return {"status": "ok"}


@app.post("/check", response_model=CheckResponse)
def check(req: CheckRequest) -> CheckResponse:
    try:
        leaves = [parse_cert(c.pem, c.name, "leaf") for c in req.leaf_certificates]
        intermediates = [
            parse_cert(c.pem, c.name, "intermediate") for c in req.intermediate_certificates
        ]
        roots_by_cluster = {
            cluster.name: [
                parse_cert(r.pem, r.name, f"root of cluster '{cluster.name}'")
                for r in cluster.trusted_roots
            ]
            for cluster in req.clusters
        }
    except PemParseError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    win_start, win_end = req.window.start, req.window.end
    results: list[ClusterResult] = []

    for cluster in req.clusters:
        roots = roots_by_cluster[cluster.name]
        chains = build_chains(leaves, intermediates, roots, win_start, win_end)
        segments = coverage_segments(chains, win_start, win_end)

        chain_outs = [
            ChainOut(
                id=f"chain-{i + 1}",
                names=[c.name for c in ch.certs],
                subjects=[c.subject for c in ch.certs],
                fingerprints=[c.fingerprint for c in ch.certs],
                valid_from=iso_z(ch.valid_from),
                valid_until=iso_z(ch.valid_until),
            )
            for i, ch in enumerate(chains)
        ]

        timeline: list[SegmentOut] = []
        gaps: list[GapOut] = []
        for seg in segments:
            refs = [
                ChainRef(
                    id=chain_outs[i].id,
                    fingerprints=chain_outs[i].fingerprints,
                )
                for i in seg.chain_ids
            ]
            timeline.append(
                SegmentOut(start=iso_z(seg.start), end=iso_z(seg.end), chains=refs)
            )
            if not refs:
                gaps.append(GapOut(start=iso_z(seg.start), end=iso_z(seg.end)))

        results.append(
            ClusterResult(
                name=cluster.name,
                full_coverage=not gaps,
                chains=chain_outs,
                timeline=timeline,
                gaps=gaps,
            )
        )

    return CheckResponse(
        window=WindowOut(start=iso_z(win_start), end=iso_z(win_end)),
        clusters=results,
    )


# ---------------------------------------------------------------------------
# Certificate-replacement acceptance API
# ---------------------------------------------------------------------------

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Compatibility net: if the API is namespaced under one of these prefixes,
# strip it -- but only when the next path segment is a known resource, so
# flat routes such as GET /acceptance/{batch_id} keep working.
_NAMESPACE_PREFIXES = (
    "/api/v1/certificate-acceptance",
    "/api/certificate-acceptance",
    "/api/v1/certificate-replacement",
    "/api/certificate-replacement",
    "/api/v1/cert-acceptance",
    "/api/cert-acceptance",
    "/api/v1/cert-renewal",
    "/api/cert-renewal",
    "/api/v1/acceptance-api",
    "/api/acceptance-api",
    "/api/v1/acceptance",
    "/api/acceptance",
    "/certificate-acceptance",
    "/certificate-replacement",
    "/cert-replacement",
    "/cert-acceptance",
    "/cert-renewal",
    "/acceptance-api",
    "/acceptance",
)
_RESOURCE_SEGMENTS = {
    "batches", "batch", "gateways", "gateway", "attempts", "attempt",
    "reloads", "reload", "receipts", "receipt", "installed-receipts",
    "disk-receipts", "install-receipts", "handshake-receipts", "tls-receipts",
    "install-reports", "tls-reports", "handshake-reports", "probe-reports",
    "installed-certificates", "installed", "handshake", "inspections",
    "reports", "query", "health", "healthz", "acceptance",
}


@app.middleware("http")
async def namespace_rewrite(request: Request, call_next):
    path = request.scope.get("path", "")
    for namespace in _NAMESPACE_PREFIXES:
        if path == namespace or path.startswith(namespace + "/"):
            remainder = path[len(namespace):] or "/"
            first = remainder.strip("/").split("/", 1)[0]
            if first in _RESOURCE_SEGMENTS:
                request.scope["path"] = remainder
                if request.scope.get("raw_path") is not None:
                    request.scope["raw_path"] = remainder.encode("utf-8")
            break
    return await call_next(request)


register_aliases(acceptance_router)

app.add_exception_handler(
    AcceptanceError,
    lambda _request, exc: error_response(exc),  # type: ignore[arg-type]
)

# Canonical paths at root plus the common /api and /api/v1 prefixes.
app.include_router(acceptance_router)
app.include_router(acceptance_router, prefix="/api")
app.include_router(acceptance_router, prefix="/api/v1")


@app.get("/health")
def health_alias() -> dict:
    return {"status": "ok"}


@app.get("/")
def index() -> dict:
    return {
        "service": "gateway-certificate-acceptance",
        "docs": "/docs",
        "health": "/healthz",
        "endpoints": {
            "register_batch": "POST /batches",
            "query_batch": "GET /batches/{batch_id}",
            "claim_attempt": "POST /batches/{batch_id}/gateways/{gateway_id}/attempts",
            "install_receipt": "POST /receipts/installed",
            "handshake_receipt": "POST /receipts/handshake",
            "confirm_and_seal": "POST /batches/{batch_id}/acceptance",
            "chain_coverage_check": "POST /check",
        },
    }


def create_app(db_path: "str | None" = None, database_url: "str | None" = None, **_kwargs):
    """Optional application factory.

    Tests or alternate process entrypoints can point the SQLite store at a
    specific file (or ``":memory:"``) before serving requests.  The project
    convention ``from app.main import app`` keeps working unchanged.
    """
    import os

    if db_path is not None:
        reset_store(str(db_path))
    elif database_url is not None:
        os.environ["DATABASE_URL"] = str(database_url)
        reset_store()
    return app
