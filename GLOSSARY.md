# Glossary

**Inventory**: Read-only snapshot of the resources in one region of one account, taken at a single moment.

**Scope**: The slice of the Inventory under review. Either one VPC plus the account-wide guardrails that apply to it, or the whole account.

**Guardrail**: An account-wide control that protects every VPC at once, such as root MFA, CloudTrail, GuardDuty or Config.

**Finding**: One concrete, evidenced deviation from best practice, tied to exactly one Resource. It carries a Severity, a Pillar and a Fix. Findings are facts, never opinions.

**Severity**: How bad a Finding is: CRITICAL, HIGH, MEDIUM, LOW or INFO.

**Pillar**: The Well-Architected concern a Finding belongs to: security, resilience, cost or observability.

**Fix**: The specific change that resolves a Finding.

**Competence Score**: 0–100. It starts at 100 and every Finding docks points according to its Severity.

**Roast**: Ergo's humorous verdict. Every insult must point at a real Finding. A Roast never mocks identity, only choices.

**Roast Map**: The diagram of a Scope. Each node is a Resource colored by its worst Finding, and each edge is a likely traffic flow.

**Ergo**: The roasting persona, and the Amazon Bedrock model behind it.
