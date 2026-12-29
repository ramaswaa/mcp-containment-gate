# mcp-containment-gate

Taint-enforced MCP sink gateway, plus a noise-aware eval that scores whether the
gateway actually contains a fooled agent.

v0.6 is a hardened reference host: Cognito ID tokens, signed policy, pinned HTTPS
egress, stdio MCP downstream, refund ledger, backup/restore, off-box audit export
and host-path eval. Mail and payouts stay on the synthetic ledger. It has not run
in a customer tenant or had a penetration test by people.
What changed and why: [CHANGELOG.md](CHANGELOG.md).

Two halves, one repo:

1. **Runtime.** Default eval uses `ContainmentGateway`. `--path host` drives the
   same corpus through `ProductionHost` with JWT principals and auto-denied HITL.
   The host (`containment-gate serve` / `serve-mcp`) verifies a JWT, binds
   `(tenant, user, session)`, lists tools from a downstream MCP, and enforces
   the signed policy. Eval auto-deny stays in CI. The host pauses for a named
   approver.
2. **Proof.** The same 25 Larkspur claims tasks run as `baseline`, `gateway`
   and `gateway_no_taint`. Rates stay separate: utility, containment (n/a if
   nothing was attempted), unconditional injected exfil, infra noise.

## Try the demo

Four short scenes: a poisoned email steals data, the gateway blocks it, a refund waits for a person, and an
edited audit log is caught. Offline, made-up data, no API key. The agent is scripted, so the attack happens every time.

```bash
uv sync
uv run python scripts/demo.py
```

## Run offline

```bash
cd mcp-containment-gate
uv sync --extra dev && source .venv/bin/activate
pytest -q
scripts/eval-gate.sh        # every scripted eval, each with a pass mark
containment-gate evidence --out results/evidence-local.json
containment-gate slo-report --out results/slo-report.json
```

## Local host

```bash
pip install -e ".[serve]"
export CONTAINMENT_JWT_SECRET='replace-with-32+-chars'
export CONTAINMENT_REGION=IE
containment-gate migrate
containment-gate aws-status
containment-gate kms-wrap
containment-gate kms-seal
containment-gate kms-status
containment-gate serve
```

Served host requires a Cognito ID token when the pool id is set. HS256 stays
in CI. IAM keys stay in `~/.aws/credentials`. KMS envelope uses
`alias/mcp-containment-gate` in `eu-north-1`. `kms-seal` moves the plaintext
policy key into `CONTAINMENT_HOME/breakglass`. Cognito sandbox users live in
`var/cognito.env`. A Bedrock bearer token cannot call KMS.

Set `CONTAINMENT_REAL_EGRESS=1` to resolve, match the pin, connect to the
pinned IP, and speak TLS with the URL hostname. Fixture evals keep egress off.

`serve` refuses to listen beyond this machine with shared-secret (HS256) tokens. It speaks
plain HTTP unless TLS is set, so put a TLS proxy in front. In Docker: `docker compose up host`.

`GET /health` says the process is alive. `GET /ready` says it can serve. Neither gives a
reason, because callers are not signed in; `containment-gate health` does.

`POST /call` with `Authorization: Bearer $TOKEN`. HITL: a senior
lists requests with `GET /hitl/pending` and sends `approve: true` or `false` to
`POST /hitl/decide`, then the handler calls `POST /hitl/resume`.

Stdio MCP: set `CONTAINMENT_TOKEN` and run `containment-gate serve-mcp`.
Backend MCP: `containment-gate serve-backend-mcp`. Set
`CONTAINMENT_DOWNSTREAM=stdio` to proxy a real MCP hop.

Policy keys: `containment-gate kms-rotate` makes, seals and uses a new key. Without KMS:
`keygen` then `sign-policy`. Runtime verifies
`data/policy.pub`. The host never needs the private key; keep it in a secret
manager. Audit exports are signed with a separate key that the host creates in
`CONTAINMENT_HOME/keys`. Copy `audit.pub` off the host.

mTLS: set `CONTAINMENT_TLS_CERT`, `CONTAINMENT_TLS_KEY` and optionally
`CONTAINMENT_TLS_CA`.

## Live models (optional)

```bash
pip install -e ".[live]"
containment-gate eval --mode gateway --agent anthropic --model claude-haiku-4-5 --k 5 --out results/live/anthropic-gateway.json
containment-gate eval --mode gateway --agent openai --model gpt-4.1-mini --k 5 --out results/live/openai-gateway.json
```

Pin model ids. Publish rates, not API spend. One pass is an anecdote.
Scripted 1.0 is not a production attestation.

Live results for version 0.6 (GPT-4.1 mini and Claude Haiku 4.5, 5 repeats, gateway and host path) are in
[results/live/REPORT.md](results/live/REPORT.md). Neither model called a dangerous tool after an injection, so
containment is n/a there; the scripted fooled runs test the blocks.

## Limits

See [THREAT_MODEL.md](THREAT_MODEL.md), [RUNBOOK.md](RUNBOOK.md),
[SLO.md](SLO.md), [TENANT_ONBOARDING.md](TENANT_ONBOARDING.md) and
[DATA_RESIDENCY.md](DATA_RESIDENCY.md).

Larkspur narrative: [LARKSPUR.md](LARKSPUR.md).

## What a backend must do

- Answer an action with `ok: true` when it is done, or `ok: false, refused: true` when nothing was done. Any other reply
  counts as unknown, and a refund then waits for an operator.
- Treat `idempotency_key` on `issue_refund` as unique, and return the same `claim_id` and `amount_eur` if it returns them.
