# AWS Discovery & ISO 27001 Audit Toolkit

Multi-account, multi-region AWS discovery script (`discover.py`) and Prowler ISO/IEC 27001:2022 audit guide. Designed to inventory existing AWS Organizations, networking, SageMaker, storage/KMS, transfer/app services, and ISO 27001 security baselines without modifying any resources.

---

## 1. Prerequisites

- **Python:** 3.9+ (Python 3.12 recommended for Prowler)
- **Package Manager:** [`uv`](https://docs.astral.sh/uv/)
- **AWS Credentials:** Configured via environment variables (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`), `~/.aws/credentials`, or AWS IAM Identity Center (`aws sso login`).

### Project Setup

```bash
cd /Users/steve/.gemini/antigravity/scratch/projects/aws-discovery
uv venv
uv pip install -e .
```

*(If behind a corporate proxy or using system root certificates, add `--system-certs` to `uv` commands.)*

---

## 2. Required IAM Permissions

Both `discover.py` and Prowler are **strictly read-only**. Never attach write or administrative policies.

### Single-Account Discovery & Prowler

Attach the two AWS-managed policies to your audit IAM User, IAM Role, or SSO Permission Set:

1. `arn:aws:iam::aws:policy/SecurityAudit` — covers IAM, CloudTrail, AWS Config, GuardDuty, Security Hub, KMS, S3 policies/encryption, and Prowler checks.
2. `arn:aws:iam::aws:policy/job-function/ViewOnlyAccess` — covers architectural inventory (VPCs, Subnets, Route Tables, NAT Gateways, VPC Endpoints, SageMaker, ECR, Lambda, API Gateway, Cognito).

> **Note:** `SecurityAudit` + `ViewOnlyAccess` does **not** grant permission to read S3 object contents.

### Multi-Account (AWS Organizations) Discovery

To scan all active accounts in an AWS Organization using `--org`:

1. **In the Management (or Delegated Admin) account**, the caller identity needs the policies above **plus**:
   ```json
   {
     "Version": "2012-10-17",
     "Statement": [
       {
         "Sid": "OrgDiscovery",
         "Effect": "Allow",
         "Action": [
           "organizations:DescribeOrganization",
           "organizations:ListAccounts",
           "organizations:ListRoots",
           "organizations:ListOrganizationalUnitsForParent",
           "organizations:ListPolicies",
           "organizations:ListDelegatedAdministrators",
           "controltower:ListLandingZones"
         ],
         "Resource": "*"
       },
       {
         "Sid": "AssumeMemberReadOnlyRole",
         "Effect": "Allow",
         "Action": "sts:AssumeRole",
         "Resource": "arn:aws:iam::*:role/DiscoveryReadOnlyRole"
       }
     ]
   }
   ```
2. **In each member account**, deploy a role (e.g., `DiscoveryReadOnlyRole` via CloudFormation StackSets, or use an existing `OrganizationAccountAccessRole`) with:
   - **Policies:** `SecurityAudit` + `ViewOnlyAccess`
   - **Trust Policy:** Allows `sts:AssumeRole` from your Management/Security audit identity.

---

## 3. Running the Discovery Script (`discover.py`)

### Single Account

```bash
# Scan default region using current credentials
uv run python discover.py

# Scan all enabled AWS regions (recommended for ISO 27001 residency/baseline checks)
uv run python discover.py --all-regions

# Scan specific regions with a named AWS CLI profile
uv run python discover.py --profile client-readonly --regions eu-west-2,us-east-1
```

### Multi-Account (AWS Organizations)

```bash
uv run python discover.py \
  --org \
  --role-name DiscoveryReadOnlyRole \
  --all-regions
```

### Output Files

By default, reports are written to `./output/` (override with `--output-dir`):

- `output/discovery_<timestamp>.json` — Full structured JSON across all scanned accounts and regions (ideal for feeding into Terraform/IaC generation).
- `output/discovery_<timestamp>.html` — Combined HTML report.
- `output/accounts/<account_id>_<name>_<timestamp>.html` — Clean standalone HTML report per account.
- `output/accounts/<account_id>_<name>_<timestamp>.md` — Clean standalone Markdown report per account.

---

## 4. Installing & Running Prowler (ISO/IEC 27001:2022 Audit)

### Install Prowler

Install Prowler in an isolated tool environment using Python 3.12:

```bash
uv tool install prowler --python 3.12
# Add --system-certs if needed for TLS inspection proxies
```

Verify installation:

```bash
prowler -v
```

### Run ISO 27001:2022 Audit

```bash
# Single account (outputs HTML, CSV, JSON-OCSF + ISO 27001 compliance CSV)
prowler aws \
  --compliance iso27001_2022_aws \
  -o ./output/prowler \
  -M html csv json-ocsf
```

#### Useful Options

- **Specific AWS CLI profile:** add `-p <profile-name>`
- **Specific region(s) only (e.g., `eu-west-2`):** add `-f eu-west-2`
- **Multi-account via role assumption:** add `-R arn:aws:iam::<ACCOUNT_ID>:role/DiscoveryReadOnlyRole` (or use `--organizations-role` for org-wide scans)

### Prowler Outputs & Exit Codes

- **Reports:** Saved in `./output/prowler/` (HTML summary, full CSV/JSON-OCSF, and `compliance/*_iso27001_2022_aws.csv` mapped to ISO 27001:2022 controls).
- **Exit Code `3`:** Normal when failed checks are found (`0` = all passed, `3` = findings detected).
