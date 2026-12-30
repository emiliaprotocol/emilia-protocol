# EP on AWS — Deployment Guide

> **Status: a design, not a working deployment.** `infrastructure/aws/template.yaml`
> cannot be deployed as it is:
>
> - Its Lambda functions have no code, which CloudFormation requires. The
>   `deploy-lambdas.sh` script of step 3 and the two handlers are not in this
>   repository.
> - The application reaches its database through PostgREST
>   (`NEXT_PUBLIC_SUPABASE_URL`). The template sets up Aurora only.
> - The template has no store for rate limits that the application can use; see
>   [Rate limiting](#rate-limiting).
>
> For a self-hosted install that CI builds and tests, use
> [`deploy/airgap`](../../deploy/airgap/README.md).

This guide describes how EP Core would run on AWS services as a second federation operator, for organizations that need AWS-native deployment (compliance, data residency, existing AWS footprint).

---

## Architecture Overview

```
                    ┌─────────────────────────────────┐
                    │         CloudFront CDN           │
                    │    (/.well-known/*, /embed.js)   │
                    └──────────────┬──────────────────┘
                                   │
                    ┌──────────────▼──────────────────┐
                    │       API Gateway (REST)         │
                    │    Rate limiting + WAF           │
                    └──────────────┬──────────────────┘
                                   │
              ┌────────────────────┼────────────────────┐
              │                    │                     │
    ┌─────────▼────────┐ ┌────────▼─────────┐ ┌────────▼────────┐
    │  Lambda: Core    │ │  Lambda: Cron    │ │  Lambda: Auth   │
    │  (Trust API)     │ │  (Anchor/Expire) │ │  (Key rotation) │
    └─────────┬────────┘ └────────┬─────────┘ └────────┬────────┘
              │                    │                     │
              └────────────────────┼────────────────────┘
                                   │
                    ┌──────────────▼──────────────────┐
                    │    Aurora Serverless v2          │
                    │    (PostgreSQL 16)               │
                    │    RLS policies + EP schema      │
                    └──────────────┬──────────────────┘
                                   │
                    ┌──────────────▼──────────────────┐
                    │    ElastiCache (Redis)           │
                    │    Not used by the application   │
                    └─────────────────────────────────┘
```

---

## Prerequisites

- AWS account with CloudFormation access
- AWS CLI v2 configured (`aws configure`)
- Node.js >= 20
- EP source code (`git clone https://github.com/emiliaprotocol/emilia-protocol`)

---

## Step 1: Deploy Infrastructure (CloudFormation)

```bash
# Deploy the EP stack
aws cloudformation deploy \
  --template-file infrastructure/aws/template.yaml \
  --stack-name ep-operator \
  --capabilities CAPABILITY_IAM \
  --parameter-overrides \
    OperatorId=ep_operator_your_org \
    DomainName=ep.your-org.com \
    DBMasterPassword=$(openssl rand -hex 32)
```

The template describes:
- Aurora Serverless v2 (PostgreSQL 16)
- Lambda functions for API and cron, without code
- API Gateway (HTTP API), without WAF rules or a CloudFront distribution
- ElastiCache Redis cluster, which the application does not use
- Secrets Manager for credentials
- EventBridge rules for cron tasks

---

## Step 2: Apply EP Schema

```bash
# Connect to Aurora and apply migrations
export DATABASE_URL=$(aws secretsmanager get-secret-value \
  --secret-id ep-operator/database-url \
  --query SecretString --output text)

# Apply all EP migrations
for f in supabase/migrations/*.sql; do
  psql --single-transaction --set=ON_ERROR_STOP=1 \
    "$DATABASE_URL" --file "$f"
done
```

Each migration is one fail-fast transaction. If any statement fails, including
late cleanup, `psql` rolls back that migration instead of leaving partial
schemas, grants, role memberships, functions, or policies behind. Supabase's
migration runner owns its migration batch when using `supabase db push`; do not
add `BEGIN` or `COMMIT` to the migration files themselves.

---

## Step 3: Deploy Lambda Functions

```bash
# Package and deploy
cd infrastructure/aws
./deploy-lambdas.sh
```

The deploy script:
1. Bundles EP Core (`lib/`) into Lambda deployment packages
2. Configures environment variables from Secrets Manager
3. Deploys via `aws lambda update-function-code`

---

## Step 4: Configure Discovery Endpoints

EP operators must publish two discovery documents:

### `/.well-known/ep-trust.json`

```json
{
  "version": "1.0",
  "protocol_version": "EP-CORE-v1.0",
  "operator_id": "ep_operator_your_org",
  "operator_name": "Your Organization",
  "api_base": "https://ep.your-org.com/api",
  "keys_url": "https://ep.your-org.com/.well-known/ep-keys.json",
  "extensions": ["handshake", "signoff", "commit", "eye"],
  "federation": {
    "accepts_cross_operator_receipts": true,
    "verification_endpoint": "/api/verify/{receipt_id}"
  }
}
```

### `/.well-known/ep-keys.json`

```json
{
  "version": "1.0",
  "operator_id": "ep_operator_your_org",
  "keys": {}
}
```

Keys are auto-populated as entities register.

---

## Step 5: Run Conformance Test

```bash
node conformance/ep-conformance-test.js https://ep.your-org.com

# Expected output:
# ✓ Discovery (/.well-known/ep-trust.json)
# ✓ Key publication (/.well-known/ep-keys.json)
# ✓ Entity registration
# ✓ Trust Receipt format (EP-RECEIPT-v1)
# ✓ Ed25519 receipt signature
# ✓ Trust Profile schema
# ✓ Trust Decision schema
# ✓ Handshake extension (PIP-002)
# CONFORMANT: EP Core v1.0
```

---

## Rate limiting

The application counts requests in Upstash Redis or in its own database
(`lib/rate-limit.ts`). It cannot use ElastiCache, because it reaches Redis only
through the Upstash REST API.

| Store | Settings | What it needs |
|---|---|---|
| Upstash Redis | `UPSTASH_REDIS_REST_URL`, `UPSTASH_REDIS_REST_TOKEN` | A route from the functions to the internet |
| Postgres | `EP_RATE_LIMIT_BACKEND=postgres` | PostgREST in front of the database, and the table and function that `deploy/airgap/sql/rate-limit.sql` creates |

The template provides neither. In production, without one of them, almost every
write route returns `429`. The anchor job needs Upstash Redis in either case, for
the lease that keeps two runs from overlapping.

---

## Cost Estimate

| Service | Monthly Cost (estimated) |
|---------|------------------------|
| Aurora Serverless v2 (2 ACU min) | ~$90 |
| Lambda (1M invocations) | ~$20 |
| API Gateway | ~$15 |
| CloudFront | ~$10 |
| ElastiCache (cache.t4g.micro) | ~$15 |
| Secrets Manager | ~$5 |
| **Total** | **~$155/month** |

---

## Security Considerations

- All secrets stored in AWS Secrets Manager (never in env files)
- Aurora encryption at rest (AES-256) and in transit (TLS 1.3)
- Lambda runs in VPC with private subnets
- WAF rules are not in the template yet
- API Gateway throttling as first-line rate limiting
- Application-level rate limits need a store first (see [Rate limiting](#rate-limiting))
- CloudWatch alarms for anomaly detection

---

## Federation Registration

Once conformant, register your operator:

1. **GitHub Registry (Phase 1):** Submit PR to `emiliaprotocol/federation-registry`
2. **On-chain Registry (Phase 2):** Register operator_id on Base L2
3. **DNS Discovery (Phase 3):** Add `_ep-operator` TXT record

See [FEDERATION-SPEC.md](../FEDERATION-SPEC.md) for details.
