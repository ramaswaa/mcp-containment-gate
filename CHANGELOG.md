# Changelog

## 0.6.0

A review broke 0.5 in the ways below. Each one is now a test in `tests/test_hardening.py`.

**Money**
- NaN and negative refunds, and refunds on another tenant's claim, were paid.
- The per-refund cap could be split into any number of refunds. There is now a rolling 24 h total per handler.
- Parallel calls with one key paid each time, and a retry after a timeout paid again. Keys are now reserved before
  the payout, and an unknown outcome waits for an operator.

**Leaks**
- `attacker@evil.example, x@larkspur.example` counted as internal mail.
- `https://evil.example\@status.larkspur.example/` counted as allowlisted. `http` was allowed too.
- Percent-encoded personal data and IBANs with spaces got through.
- The public index accepted a request body after an untrusted read. Email ignored the policy's own approval rule.

**Taint**
- Two overlapping calls could erase a session's taint.
- Claim notes, fetched pages and backend error messages were trusted.

**Operations**
- The key described as "CI only" was the real policy key. It has been replaced and is no longer accepted.
  `containment-gate kms-rotate` makes a new key that is never written to disk unencrypted.
- Cognito users could edit their own tenant and refund authority. `containment-gate cognito-check` finds and fixes this.
- The Docker build could copy local databases and the break-glass key into the image. The image also ran as root.
- Timeouts waited for the call to finish. A dead stdio backend was never restarted.
- Backups missed rows in the write-ahead log. Restore replaced the database before checking the backup.
- The audit log stored raw personal data, did not protect timestamps, and exports stopped at 10,000 rows.
- Log lines on stdout broke the stdio MCP server.
- Every request fetched the identity provider's keys again.
- `--mode gateway_no_taint --path host` ran with taint on. It is now an error. CI evals had no pass mark.

**Found afterwards by a separate AI review of 0.6**
- A refund was paid again if the backend paid and then raised an error, or answered without `ok`.
- Two tenants that used the same refund key got one payout between them on a shared backend.
- A session could overwrite another tenant's letter, and `list_claims` passed on whatever else the backend sent.
- Base64 and hex got through in a URL path, or with a newline or an accented letter.
- One tenant could stop every tenant, with one bad character or with a normal burst of calls.
- Restore forgot payments, revoked tokens and session labels newer than the backup.
- Backend error text from actions reached the agent unlabelled, and a reply could switch labelling off with `infra: true`.
- "IBAN-Nummer" and our own mail addresses were blocked as personal data.
- Scrub left the values in free space in the database file. `.env.example` broke the Docker host.
- One handler could fill the approval queue. Refused approvals were not audited.

**Behaviour changes to know about**
- Letters must be named `letters/CLM-<number>.md`, with an optional suffix.
- Four calls at once per tenant (`quotas.per_tenant_at_once`), and 20 open approval requests per handler.
- `restore` needs the current database, or `--previous-lost`.
- Policy version 3: `read_claim_note` and `http_fetch` results are untrusted.
- `POST /hitl/decide` needs `approve`; `/health` no longer has details; `read_claim_note` needs `claim_id`.
- Refund approvers need enough `authority_eur`. `custom:role` is ignored.
- No env file from another project is loaded unless `CONTAINMENT_AWS_ENV_FILE` names it.
