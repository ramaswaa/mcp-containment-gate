# Incident runbook

Local production-shaped host. Synthetic Larkspur data only.

## Health is 503

1. `containment-gate health`
2. If `policy_ok` is false, the YAML or Ed25519 signature failed. Do not serve. Restore the last signed policy. Break-glass is an admin-only audit event, then re-sign.
3. If `downstream_ok` is false, the backend MCP `tools/list` failed. Restart `containment-gate serve-backend-mcp` or the fixture process.
4. If `audit_chain_ok` is false, stop writes and export the SQLite file. Do not truncate `audit`. Health checks the newest 500 rows. `containment-gate audit-verify` checks all of them.

## HITL stuck pending

Approver must be `senior`, `senior_handler`, `compliance` or `admin` in the same tenant, and must not be the requester. For a refund the approver's `authority_eur` must cover the amount, so compliance and admin tokens with 0 authority cannot approve one. Resume only with the original handler token. Approvals expire after `hitl.ttl_s`. The resume audit event records `decided_by` and `approval_id`.

## Refund outcome unknown

The payout timed out, the host stopped in the middle, or the backend gave an error or an unclear reply. An error can come after the money has moved. Retries are refused so that nothing is paid twice.

1. `containment-gate refund-list` shows the key, handler and amount.
2. Look up `downstream_key` in the payout system. That is what the gateway sends as `idempotency_key`; it differs from the caller's key so that two tenants cannot collide.
3. `containment-gate refund-resolve --token $ADMIN --key KEY --outcome paid` or `not-paid`. The decision is audited.

## Gateway answers 503 "not serving"

The policy file or the downstream tool catalog changed while the host was running. Find out who changed it. If the change is approved, restart the host.

## Circuit open

Five downstream timeouts open the breaker for 30 seconds, for that tenant only. Check backend latency. Do not disable taint to restore traffic.

## Suspected leak

Query `/audit` as compliance. An entry with `phase: started` and no matching outcome means the process died during a side effect. Confirm `injected` sinks in the eval harness separately. A scripted 1.0 is not a production attestation.

## Backup and restore

Backup is safe while the host runs. Stop the host before a restore. Restore checks the file first and keeps the old database as `*.before-restore-*`. Refund keys, revoked tokens and session labels are carried over from the database it replaces, open approvals expire, and the restore is audited.

If the current database is gone or damaged, restore stops. Compare the payout system with the backup, revoke tokens again, then use `--previous-lost`.

1. `containment-gate backup --out var/backup/containment.sqlite3`
2. `containment-gate audit-ship --out var/offbox/audit-export.json`
3. Off the host, keep `audit-export.json` and `keys/audit.pub`. Later, `containment-gate audit-verify --anchor audit-export.json --pub audit.pub` shows whether the log was cut off.
4. `containment-gate restore --src var/backup/containment.sqlite3`
5. `containment-gate health` and confirm `audit_chain_ok`.

## Personal data

Sessions keep the values they must match, and approvals keep their arguments. Schedule `containment-gate scrub --days 30` to remove them. The audit log holds labels and counts only. Scrub also clears the freed space in the file. It does not touch backups or `*.before-restore-*` files; delete those on your own schedule. Databases written before 0.6 have raw values in old audit rows.

## Alerts

`containment-gate alerts` writes local findings for policy, downstream, audit chain, timeouts and decision p95. The host saves its counters at least every 10 seconds while it is in use, so the command works from another process.
