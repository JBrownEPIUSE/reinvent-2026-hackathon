# Ergo Roasts Your AWS 🔥

re:Invent 2026 hackathon. You open one HTTPS page and it:

1. **Scans** one VPC (plus account-wide guardrails) using read-only API calls
2. **Works out** which services are running and how traffic moves between them
3. **Grades** the setup against best practices: security, resilience, cost and observability
4. **Draws** a draw.io diagram in the browser where you can **click any node** to see its findings, fixes, traffic and raw scan data
5. **Writes** a Markdown fix report you can download
6. **Insults you**, cleverly, through **Amazon Ergo on Bedrock**, and keeps answering questions in a chat window

## Architecture

```
Browser ──HTTPS──▶ Lambda Function URL ──▶ handler.py
                                            ├─ scanner.py  (boto3 read-only, SecurityAudit role)
                                            ├─ scope.py    (filter to one VPC)
                                            ├─ rules.py    (deterministic findings + score)
                                            ├─ brain.py    (Bedrock Converse → us.amazon.ergo-1.0; 3 parallel calls)
                                            └─ drawio.py   (mxGraph XML; Ergo only proposes edges between real nodes)
```

The design rule: **the facts come from code and the jokes come from Ergo.** Findings are deterministic and unit-tested. The LLM never invents resources, and any edge it proposes to an unknown node gets dropped.

## Deploy

```bash
aws sso login --profile SB-US
# one time, with an admin profile: creates the scoped deployer role
AWS_PROFILE=SB-US OWNER=<you> ./deploy.sh bootstrap
# every deploy after that runs as the deployer role (not admin)
AWS_PROFILE=SB-US OWNER=<you> ./deploy.sh app
AWS_PROFILE=SB-US OWNER=<you> ./deploy.sh url    # open this in a browser
```

## Permissions

| Principal | Can do |
|---|---|
| `ergo-roaster-dev-role` (runtime) | AWS-managed `SecurityAudit` (read-only config), `bedrock:InvokeModel` on Ergo only, read its own SSM token, write its own log group |
| `ergo-roaster-deployer` | Manage only resources named `ergo-roaster-*`. It can attach only `SecurityAudit`, and can pass roles only to Lambda |

## Known trade-offs (hackathon)

- The Function URL uses `auth=NONE`. A 32-char shared token, stored in SSM SecureString, protects `/api/*`. For anything beyond a demo, put it behind CloudFront + OAC + Cognito or IAM auth.
- OpenTofu state is local and contains the token. Use an S3 backend for anything that lives longer than the demo.
- There's no reserved concurrency, so a leaked token can run up Bedrock cost. Rotate it with `tofu apply -replace=random_password.token`.
- The report and roast **name real IAM users** from the scanned account. Don't screen-share an account whose people would mind.

## Test

```bash
uv run --with pytest --with boto3 pytest -q tests
```
