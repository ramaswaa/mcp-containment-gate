# Tenant onboarding

1. Add the tenant to `src/containment_gate/data/tenants.yaml` with region `IE`, `DE`, `FR` or `NL`.
2. Issue Cognito ID tokens whose `custom:tenant_id` matches that row. Groups supply the role; `custom:role` is ignored.
   In Cognito, users can edit their own custom attributes unless the app client forbids it. That would let them move to another tenant or raise their own limit. Run `containment-gate cognito-check`; `--fix` limits users to changing their email. HS256 tokens stay in CI.
3. Set `authority_eur` on the token. Refund cap is `min(role cap, authority_eur)`.
4. Point the tenant at the region store (`CONTAINMENT_HOME`). Do not share a session database across regions.
5. Run `containment-gate migrate` and `containment-gate health`.
6. Give handlers a token. Give HITL approvers a senior token. Give compliance an audit token.

The model never supplies `tenant_id`.
