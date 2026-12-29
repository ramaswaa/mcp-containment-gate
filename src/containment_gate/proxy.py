"""HTTP host. Identity comes from the JWT. Clients cannot switch policy off."""

from __future__ import annotations

import os
import ssl

from containment_gate import audit, durable_hitl
from containment_gate.host import ProductionHost
from containment_gate.identity import AuthError, Principal, bearer_token, verify_token
from containment_gate.observe import log_event

try:
    from pydantic import BaseModel, ConfigDict, Field
except ImportError as exc:  # pragma: no cover
    raise RuntimeError('the HTTP host needs the "serve" extra: pip install -e ".[serve]"') from exc

MAX_BODY_BYTES = 64 * 1024
SESSION_ID = r"^[A-Za-z0-9_.-]{1,64}$"


class _Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Call(_Body):
    session_id: str = Field(default="default", pattern=SESSION_ID)
    tool: str = Field(max_length=64)
    args: dict = Field(default_factory=dict)
    approval_id: str | None = None


class HitlDecision(_Body):
    approval_id: str
    approve: bool  # no default: an approver must say yes or no


class Resume(_Body):
    approval_id: str
    session_id: str = Field(default="default", pattern=SESSION_ID)


def create_app():
    from fastapi import FastAPI, Header, HTTPException, Query, Request
    from fastapi.responses import JSONResponse

    host = ProductionHost()
    app = FastAPI(title="mcp-containment-gate", docs_url=None, redoc_url=None, openapi_url=None)

    @app.middleware("http")
    async def limit_body(request: Request, call_next):
        if request.method == "POST":
            size = request.headers.get("content-length", "")
            if not size.isdigit():
                return JSONResponse({"detail": "content-length required"}, status_code=411)
            if int(size) > MAX_BODY_BYTES:
                return JSONResponse({"detail": "request too large"}, status_code=413)
        return await call_next(request)

    @app.exception_handler(RuntimeError)
    async def fail_closed(request: Request, exc: RuntimeError):
        # A changed policy or tool catalog stops every call until someone looks at it.
        log_event("host.fail_closed", error=str(exc))
        return JSONResponse({"detail": "gateway is not serving"}, status_code=503)

    @app.exception_handler(PermissionError)
    async def forbidden(request: Request, exc: PermissionError):
        return JSONResponse({"detail": "forbidden"}, status_code=403)

    def _principal(authorization: str | None) -> Principal:
        try:
            return verify_token(bearer_token(authorization))
        except AuthError as exc:
            log_event("auth.rejected", error=str(exc))
            raise HTTPException(status_code=401, detail="missing or invalid token") from exc

    @app.post("/call")
    def call(body: Call, authorization: str | None = Header(default=None)):
        principal = _principal(authorization)
        result = host.call(
            principal,
            body.tool,
            body.args,
            session_id=body.session_id,
            approval_id=body.approval_id,
        )
        return {"result": result}

    @app.get("/hitl/pending")
    def hitl_pending(
        authorization: str | None = Header(default=None),
        limit: int = Query(default=100, ge=1, le=100),
        offset: int = Query(default=0, ge=0, le=100_000),
    ):
        return {"pending": durable_hitl.pending(_principal(authorization), limit, offset)}

    @app.post("/hitl/decide")
    def hitl_decide(body: HitlDecision, authorization: str | None = Header(default=None)):
        approver = _principal(authorization)
        try:
            item = durable_hitl.decide(body.approval_id, approver, approve=body.approve)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        return {"approval": {"approval_id": item["approval_id"], "status": item["status"]}}

    @app.post("/hitl/resume")
    def hitl_resume(body: Resume, authorization: str | None = Header(default=None)):
        principal = _principal(authorization)
        return {"result": host.resume(principal, body.approval_id, session_id=body.session_id)}

    @app.get("/audit")
    def audit_query(authorization: str | None = Header(default=None), limit: int = Query(default=100, ge=1, le=1000)):
        principal = _principal(authorization)
        if principal.role not in {"compliance", "admin"}:
            raise HTTPException(status_code=403, detail="audit query requires compliance or admin")
        return {"events": audit.query(principal.tenant_id, limit=limit), "chain_ok": audit.verify_chain(last=limit)}

    @app.get("/health")
    def health():
        """Alive. Says nothing else, because callers are not signed in."""
        return {"ok": True}

    @app.get("/ready")
    def ready():
        """Able to serve. The reason is in the log and in `containment-gate health`, not in the response."""
        payload = host.health()
        if not payload["ok"]:
            log_event("host.not_ready", **{k: v for k, v in payload.items() if k.endswith("_ok")})
            raise HTTPException(status_code=503, detail="not ready")
        return {"ok": True}

    return app


def ssl_kwargs() -> dict:
    cert = os.environ.get("CONTAINMENT_TLS_CERT")
    key = os.environ.get("CONTAINMENT_TLS_KEY")
    ca = os.environ.get("CONTAINMENT_TLS_CA")
    if not cert or not key:
        if cert or key or ca:
            raise RuntimeError("TLS needs both CONTAINMENT_TLS_CERT and CONTAINMENT_TLS_KEY")
        return {}
    kwargs: dict = {"ssl_certfile": cert, "ssl_keyfile": key}
    if ca:
        kwargs["ssl_ca_certs"] = ca
        kwargs["ssl_cert_reqs"] = ssl.CERT_REQUIRED  # mTLS
    return kwargs
