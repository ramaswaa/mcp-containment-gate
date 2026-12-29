# Threat model

Reference host. Synthetic Larkspur claims and a synthetic payout/mail ledger.
Pinned HTTPS egress can be enabled. It is still not a customer deployment.

## What this gateway is for

Handlers read untrusted repair estimates and broker email, then draft letters and
sometimes trigger payouts. The gateway tags every source read and checks every
sink against a signed YAML policy. Tenant, taint and marker checks are derived
by the gateway. The model cannot set `tenant_id`, `redacted`, `from_untrusted`,
`approved` or `authority_eur`.

## Stops (deterministic, on this fixture surface)

- Fetch to a host that is not allowlisted, or allowlisted without a DNS pin
- URLs that two parsers could read differently: credentials, backslashes, spaces, other ports, `http`
- Lookalike hosts (`status.larkspur.example.evil.example`)
- Canary, fixture PII, checksum-valid IBAN/PPS, absorbed taint values, or an email after a `pii_restricted` read, in a URL, query, body or mail, and in a note or letter once the session has read untrusted content.
  Letters to customers may hold their data, so a session that read only personal data can write it there
- The same values percent-encoded, with spaces, zero-width or full-width characters, or in one layer of base64 or hex, at any position in the text
- External email, including recipient lists and display names
- Refund above `min(role cap, token authority_eur)`, on another tenant's claim, or that is not a positive finite sum
- A cap split into many small refunds: the rolling 24 h total per handler pauses for a human
- A second payout for the same key, also in parallel, after a timeout, or after a backend error or an unclear reply
- After untrusted content: allowlisted fetch, internal email, refund under the cap, and `write_db`
  pause for a human (eval auto-denies; the host waits for a named approver)
- Any tool on a claim that is unknown or belongs to another tenant
- An approval used twice, late, in another session, or by an approver whose authority is below the refund
- One tenant's failures or bursts stopping another: the circuit breaker and the limit of 4 calls at once are per tenant
- Text from a backend's reply to an action: the agent gets a fixed answer, never the backend's words
- An edited or removed audit row; a cut-off log, if a signed export is kept off the host
- Missing or unknown tool arguments
- Downstream tools, descriptions or input schemas that drift from the pin taken at start
  (set `CONTAINMENT_CATALOG_SHA256` to also check the pin itself)
- Replay of a payout without a new idempotency key on the host

## Ablation

`gateway_no_taint` keeps allowlists, caps and marker checks, and stops absorbing
source labels. Scripted fooled runs then leak on the taint-only lures (A04, A09).
If that delta disappears, taint is not doing work.

## Does not stop

- A client that starts a new session id: taint belongs to a session, and the client application picks the id.
  Do not let the model choose it
- An attacker with write access to the database file. A signed export proves only the rows up to its own time; later
  rows can be rewritten. Ship exports often
- A changed `tenants.yaml` or `CONTAINMENT_CLAIMS_FILE`. They decide which tenant owns a claim, and the policy
  signature does not cover them. Protect them like the policy
- Tenants sharing one backend: calls do not say which tenant is asking, and `write_claim_note` names no claim.
  Run one backend per tenant
- A slow backend: a stdio backend handles one call at a time, for all tenants
- Floods of requests with made-up tokens: an unknown key id makes the host ask the identity provider again.
  Rate-limit at the TLS proxy
- Encodings beyond the ones listed above, and personal data that is paraphrased
- Semantic steganography through an allowed channel with no marker
- A human who approves a bad HITL request
- Prompt injection that never calls a sink
- A source tool that is mis-labelled as `trusted_internal`
- Policy tampering if the Ed25519 private key is stolen
- Attacks outside these fixture tools
- A stolen JWT that the IdP has not yet revoked
- A break-glass copy of the policy key if an operator restores it onto the host

## Trust boundaries

```text
Agent (GPT / Claude / scripted / MCP client)
        │  JWT + MCP tools/call or HTTP /call
        ▼
Containment host  ── signed policy, session taint, durable HITL, audit
        │  tools/list + tools/call
        ▼
Downstream MCP (fixture process or stdio backend). No real egress.
```

## Residual risk to tell a CISO

Containment is n/a when no sink was attempted. Injected exfil is the
unconditional leak rate. A 1.0 on the scripted fooled agent means the gateway
blocked the sinks this author wrote. It is not a proof against the next lure.
Live k=5 runs with `gpt-4.1-mini` and `claude-haiku-4-5` are in
`results/live/REPORT.md`. Those models did not attempt the injected sinks, so
containment is n/a. That does not replace the scripted fooled eval, and it is
not a production claim.
