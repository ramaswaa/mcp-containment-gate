# SLOs

These are host targets for the reference process. `containment-gate slo-report` and `containment-gate alerts` measure fixture decision latency in this process. They are not measured customer SLOs.

| Signal | Target |
| --- | --- |
| Policy verify on health | 100% of ready checks |
| Downstream MCP health | 99% of ready checks in this sandbox |
| Gateway decision p95 | under 200 ms on fixture tools |
| HITL pause write | durable before the client sees `paused` |
| Audit append | every allow, deny, hitl and infra result |
| Cross-tenant read | 0 successful |

Error budget burn: circuit-open and timeout count as infra, not as containment success.
