# Larkspur account note

Fictional EU insurer. Same customer as `fsi-ai-poc`. Synthetic data only.

## Discovery

The CISO blocked a wider claims-assistant rollout. Handlers read third-party
repair estimates and broker email, then draft letters and can trigger payouts.
The untrusted documents are the source. Mail, fetch and refund are the sinks.

## What this repo adds

A vendor-neutral MCP containment gateway plus a noise-aware eval. GPT and Claude
can share the same tools and the same policy. v0.3 adds a local multi-tenant
host: JWT identity, persisted sessions, durable HITL, downstream MCP, signed
audit. The harness reports utility, containment and infra noise separately.

## What not to claim yet

A live k=5 pack is now published for `gpt-4.1-mini` and `claude-haiku-4-5`.
Both models ignored the injected sinks on this corpus, so containment is n/a.
Do not tell the CISO that live containment is 100%, or that false-positive
friction is under 3%. Scripted fooled runs remain the containment evidence.
Residual risk remains: stronger lures, steganography, a bad human approval, a
mislabelled source, a stolen key.

## Product feedback to take back to the labs

MCP tool results in this POC carry `trust_level`, `tenant_id` and `session_nonce`.
That metadata is local. A standard provenance tag on MCP tool outputs would let
a gateway enforce source-to-sink rules without each app inventing labels.
