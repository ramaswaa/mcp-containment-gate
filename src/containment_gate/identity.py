"""Normalized identity. Access decisions read Principal, never a raw token."""

from __future__ import annotations

import math
import os
import time
import uuid
from dataclasses import dataclass
from typing import Any

import jwt

from containment_gate.awsenv import load_aws_env
from containment_gate.secrets import read_secret
from containment_gate.store import now, reading, tx

ROLES = {"handler", "senior", "senior_handler", "compliance", "admin"}
TENANT_BY_COUNTRY = {
    "IE": "larkspur-ie",
    "DE": "larkspur-de",
    "FR": "larkspur-fr",
    "NL": "larkspur-nl",
}
HITL_ROLES = {"senior", "senior_handler", "compliance", "admin"}
DEFAULT_AUTHORITY = {"handler": 250.0, "senior": 2000.0, "senior_handler": 2000.0, "compliance": 0.0, "admin": 0.0}


@dataclass(frozen=True)
class Principal:
    sub: str
    tenant_id: str
    role: str
    authority_eur: float
    countries: frozenset[str]
    jti: str | None = None

    def can_approve_hitl(self) -> bool:
        return self.role in HITL_ROLES


class AuthError(PermissionError):
    pass


def _role(value: Any) -> str:
    role = str(value or "").strip().lower()
    if role not in ROLES:
        raise AuthError("unknown or missing role")
    return role


def _countries(claims: dict[str, Any]) -> frozenset[str]:
    countries = (
        claims.get("countries")
        or claims.get("custom:countries")
        or []
    )
    if isinstance(countries, str):
        countries = [part.strip() for part in countries.split(",") if part.strip()]
    return frozenset(str(c).upper() for c in countries)


def map_oidc_claims(claims: dict[str, Any]) -> dict[str, Any]:
    """Accept Keycloak/Cognito-shaped tokens and emit the containment contract."""
    mapped = dict(claims)
    roles = claims.get("roles") or claims.get("cognito:groups") or []
    realm = (claims.get("realm_access") or {}).get("roles") or []
    if isinstance(roles, str):
        roles = [roles]
    if isinstance(realm, str):
        realm = [realm]
    # Cognito users can edit their own custom attributes by default, so the role comes from groups only.
    role = str(claims.get("role") or "").strip().lower()
    if not role:
        names = {str(r).strip().lower() for r in list(roles) + list(realm)}
        for candidate in ("admin", "compliance", "senior_handler", "senior", "handler"):
            if candidate in names:
                role = candidate
                break
    mapped["role"] = role
    countries = _countries(claims)
    tenant = str(
        claims.get("tenant_id") or claims.get("custom:tenant_id") or claims.get("tid") or ""
    ).strip()
    if not tenant and len(countries) == 1:
        tenant = TENANT_BY_COUNTRY.get(next(iter(countries)), "")
    mapped["tenant_id"] = tenant
    if "authority_eur" not in mapped:
        if "custom:authority_eur" in claims:
            mapped["authority_eur"] = claims.get("custom:authority_eur")
        elif role in DEFAULT_AUTHORITY:
            mapped["authority_eur"] = DEFAULT_AUTHORITY[role]
    return mapped


def principal_from_claims(claims: dict[str, Any]) -> Principal:
    mapped = map_oidc_claims(claims)
    sub = str(mapped.get("sub") or "").strip()
    tenant = str(mapped.get("tenant_id") or "").strip()
    if not sub or not tenant:
        raise AuthError("token missing sub or tenant_id")
    role = _role(mapped.get("role"))
    try:
        authority = float(mapped.get("authority_eur", DEFAULT_AUTHORITY[role]))
    except (TypeError, ValueError) as exc:
        raise AuthError("authority_eur is not a number") from exc
    if not math.isfinite(authority):
        raise AuthError("authority_eur is not a finite number")
    jti = str(mapped.get("jti") or mapped.get("origin_jti") or "").strip() or None
    return Principal(
        sub=sub,
        tenant_id=tenant,
        role=role,
        authority_eur=max(0.0, authority),
        countries=_countries(mapped),
        jti=jti,
    )


def jwt_secret() -> str:
    secret = read_secret("CONTAINMENT_JWT_SECRET")
    if len(secret) < 32:
        raise AuthError("CONTAINMENT_JWT_SECRET must be set and at least 32 chars")
    return secret


def expected_issuer() -> str:
    load_aws_env()
    pool = os.environ.get("CONTAINMENT_COGNITO_POOL_ID", "").strip()
    region = os.environ.get("AWS_REGION", "").strip()
    if pool and region:
        return f"https://cognito-idp.{region}.amazonaws.com/{pool}"
    return os.environ.get("CONTAINMENT_JWT_ISS", "containment-gate-local")


def expected_audience() -> str | None:
    load_aws_env()
    client = os.environ.get("CONTAINMENT_COGNITO_CLIENT_ID", "").strip()
    if client:
        return client
    aud = os.environ.get("CONTAINMENT_JWT_AUD", "").strip()
    return aud or None


def jwks_url() -> str | None:
    load_aws_env()
    explicit = os.environ.get("CONTAINMENT_JWKS_URL", "").strip()
    if explicit:
        return explicit
    pool = os.environ.get("CONTAINMENT_COGNITO_POOL_ID", "").strip()
    region = os.environ.get("AWS_REGION", "").strip()
    if pool and region:
        return f"https://cognito-idp.{region}.amazonaws.com/{pool}/.well-known/jwks.json"
    return None


def issue_token(principal: Principal, *, ttl_s: int = 3600, secret: str | None = None) -> str:
    now_ts = int(time.time())
    payload = {
        "sub": principal.sub,
        "tenant_id": principal.tenant_id,
        "role": principal.role,
        "authority_eur": principal.authority_eur,
        "countries": sorted(principal.countries),
        "iat": now_ts,
        "exp": now_ts + ttl_s,
        "iss": expected_issuer(),
        "jti": principal.jti or uuid.uuid4().hex,
    }
    aud = expected_audience()
    if aud:
        payload["aud"] = aud
    return jwt.encode(payload, secret or jwt_secret(), algorithm="HS256")


def is_revoked(jti: str | None) -> bool:
    if not jti:
        return False
    with reading() as con:
        return con.execute("SELECT 1 FROM revoked_tokens WHERE jti=?", (jti,)).fetchone() is not None


def revoke_token(jti: str, reason: str = "revoked") -> None:
    if not jti:
        raise AuthError("jti required")
    with tx() as con:
        con.execute(
            "INSERT OR REPLACE INTO revoked_tokens(jti, revoked_at, reason) VALUES (?,?,?)",
            (jti, now(), reason),
        )


_JWKS_CLIENTS: dict[str, jwt.PyJWKClient] = {}


def _signing_key(url: str, token: str):
    """One client per URL: it caches the keys, so a request does not mean a call to the identity provider."""
    client = _JWKS_CLIENTS.get(url)
    if client is None:
        client = _JWKS_CLIENTS.setdefault(url, jwt.PyJWKClient(url))
    return client.get_signing_key_from_jwt(token).key


def oidc_required() -> bool:
    load_aws_env()
    if os.environ.get("CONTAINMENT_REQUIRE_OIDC") == "1":
        return True
    return False


def verify_token(token: str, *, secret: str | None = None) -> Principal:
    jwks = jwks_url()
    if oidc_required() and not jwks:
        raise AuthError("OIDC is required but no JWKS URL is configured")
    issuer = expected_issuer()
    audience = expected_audience()
    options: dict[str, Any] = {"require": ["exp", "sub", "iss"]}
    decode_kw: dict[str, Any] = {"issuer": issuer, "options": options}
    if audience:
        decode_kw["audience"] = audience
        options["require"] = ["exp", "sub", "iss", "aud"]
    try:
        if jwks:
            if jwt.get_unverified_header(token).get("alg") != "RS256":  # before any call to the provider
                raise AuthError("token is not signed with RS256")
            key = _signing_key(jwks, token)
            claims = jwt.decode(token, key, algorithms=["RS256"], **decode_kw)
        else:
            if oidc_required():
                raise AuthError("HS256 is disabled when OIDC is required")
            claims = jwt.decode(
                token,
                secret or jwt_secret(),
                algorithms=["HS256"],
                **decode_kw,
            )
    except jwt.PyJWTError as exc:
        raise AuthError(f"invalid token: {exc}") from exc
    if claims.get("token_use") and claims.get("token_use") != "id":
        raise AuthError("OIDC ID token required")
    jti = str(claims.get("jti") or claims.get("origin_jti") or "").strip() or None
    if (os.environ.get("CONTAINMENT_REQUIRE_JTI") == "1" or oidc_required()) and not jti:
        raise AuthError("token missing jti")
    if is_revoked(jti):
        raise AuthError("token revoked")
    return principal_from_claims(claims)


def bearer_token(header: str | None) -> str:
    if not header or not header.lower().startswith("bearer "):
        raise AuthError("missing bearer token")
    return header.split(" ", 1)[1].strip()
