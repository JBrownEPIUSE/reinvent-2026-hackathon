# Ergo Roasts Your AWS 🔥

Point it at a VPC. **Amazon Ergo (Bedrock)** maps the VPC, grades it against AWS best practices, writes a fix report, and roasts you for every bad choice.

## What it does
- **Scan:** read-only inventory of one VPC, plus account-wide guardrails (IAM, CloudTrail, GuardDuty, Config).
- **Grade:** deterministic rules produce findings and a 0–100 competence score.
- **Roast + report:** Ergo writes the insults and a Markdown fix plan you can download.
- **Interactive map:** click any resource or connection. Ergo investigates it live, and the verdict is cached until the resource changes.
- **Chat:** a Bedrock Guardrail keeps it on AWS topics only.

## How it works
```
Browser ─HTTPS─▶ Lambda URL ─▶ scanner → rules → Ergo (Bedrock) → map + report
                                  │                    │
                       SecurityAudit (read-only)   Guardrail · DynamoDB cache
```
The facts come from code and the jokes come from Ergo. Findings are unit-tested, and the model can't invent resources.

## Deploy
```bash
AWS_PROFILE=US-SB OWNER=<you> ./deploy.sh bootstrap   # once, as admin: scoped deployer role
AWS_PROFILE=US-SB OWNER=<you> ./deploy.sh app         # every deploy, as the deployer role
AWS_PROFILE=US-SB OWNER=<you> ./deploy.sh url         # login link (contains a secret token)
```

## Security
- **Runtime role:** read-only (`SecurityAudit`); can invoke only Ergo and its own guardrail; no inline policies.
- **Deployer role:** can manage only `ergo-roaster-*` resources.
- **Prompt fencing:** account data is marked as untrusted inside prompts.
- **Not yet done:** Cognito login, CloudFront + WAF, async scans. Until then, access is a shared token, so don't share the link.

## Test
`uv run --with pytest --with boto3 pytest -q tests`
