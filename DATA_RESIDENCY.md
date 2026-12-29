# Data residency

Larkspur operates in IE, DE, FR and NL. This host keeps session taint, HITL rows and audit events in `CONTAINMENT_HOME/<region>/containment.sqlite3` when `CONTAINMENT_REGION` is set. A tenant whose region does not match the process is denied.

| Tenant | Region store |
| --- | --- |
| larkspur-ie | ie-dublin |
| larkspur-de | de-frankfurt |
| larkspur-fr | fr-paris |
| larkspur-nl | nl-amsterdam |

Run one host process per region. Cross-tenant reads fail even inside one process. Shipping a region database to another country is an operator incident, not a model decision.

This repo still uses synthetic claims. It is not a certified residency control.
