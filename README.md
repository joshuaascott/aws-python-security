# AWS Python Security

A Python/Boto3 IAM security analyzer for AWS that audits user configurations
for MFA compliance, access key rotation, and account activity. Outputs
structured findings to CSV for review.

Follows the same collect-once, analyze-many architecture as the companion
OCI CIS IAM Auditor — inventory is pulled once and stored as a local JSON
snapshot. All analysis runs against the snapshot with no repeated API calls.

---

## Checks Performed

| Check ID | Description | Severity |
|----------|-------------|----------|
| IAM-001 | Console user without MFA enabled | HIGH |
| IAM-002 | Active access key older than 90 days | MEDIUM |
| IAM-003 | Inactive console user (90+ days or never logged in) | LOW / MEDIUM |
| IAM-004 | Root account MFA not enabled | CRITICAL |
| IAM-005 | Root account access keys present | CRITICAL |

---

## Prerequisites

- Docker installed on your host machine
- AWS account with an IAM user that has the following permissions:
  - `iam:ListUsers`
  - `iam:ListMFADevices`
  - `iam:ListAccessKeys`
  - `iam:GetLoginProfile`
  - `iam:GenerateCredentialReport`
  - `iam:GetCredentialReport`
  - `iam:GetAccountSummary`
- AWS credentials configured on your host machine (see Setup)

---

## Project Structure

```
aws-python-security/
├── share/
│   ├── .aws/                  # AWS credentials — never committed
│   ├── inventory/             # JSON snapshots — never committed
│   ├── reports/               # CSV findings — never committed
│   └── scripts/
│       ├── test_connection.py
│       ├── collect_inventory.py
│       └── iam_analyzer.py
├── .env                       # Local config — never committed
├── .env.example               # Config template — committed
├── .gitignore
├── Dockerfile
├── run_container.sh
└── README.md
```

---

## Setup

### Step 1 — Clone the repository

```bash
git clone https://github.com/joshuaascott/aws-python-security.git
cd aws-python-security
```

---

### Step 2 — Create the IAM policy in AWS Console

This tool requires a dedicated read-only IAM policy with least privilege
permissions. Log into your AWS Console as an admin user and follow these steps:

1. Navigate to **IAM → Policies → Create policy**
2. Select the **JSON** tab
3. Paste the following policy:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "iam:ListUsers",
        "iam:ListMFADevices",
        "iam:ListAccessKeys",
        "iam:GetLoginProfile",
        "iam:GenerateCredentialReport",
        "iam:GetCredentialReport",
        "iam:GetAccountSummary"
      ],
      "Resource": "*"
    }
  ]
}
```

4. Click **Next**
5. Name the policy `AWSSecurityAnalyzerReadOnly`
6. Click **Create policy**

---

### Step 3 — Create the IAM user in AWS Console

1. Navigate to **IAM → Users → Create user**
2. Enter `aws-security-analyzer` as the username
3. Leave **Provide user access to the AWS Management Console** unchecked —
   this is an API-only user and does not need console access
4. Click **Next**
5. Select **Attach policies directly**
6. Search for `AWSSecurityAnalyzerReadOnly` and check the box next to it
7. Click **Next**
8. Click **Create user**

---

### Step 4 — Generate an access key for the IAM user

1. Navigate to **IAM → Users → aws-security-analyzer**
2. Click the **Security credentials** tab
3. Scroll to **Access keys** and click **Create access key**
4. Select **Command Line Interface (CLI)** as the use case
5. Click **Next** then **Create access key**
6. **Copy or download the Access Key ID and Secret Access Key now —
   the secret is only shown once and cannot be retrieved later**

---

### Step 5 — Configure AWS credentials on your host machine

Create the AWS credentials directory if it does not exist:

```bash
mkdir -p ~/.aws
```

Create the credentials file:

```bash
cat > ~/.aws/credentials << EOF
[aws-security-analyzer]
aws_access_key_id = YOUR_ACCESS_KEY_ID
aws_secret_access_key = YOUR_SECRET_ACCESS_KEY
EOF
```

Create the config file:

```bash
cat > ~/.aws/config << EOF
[profile aws-security-analyzer]
region = us-east-1
output = json
EOF
```

Replace `YOUR_ACCESS_KEY_ID` and `YOUR_SECRET_ACCESS_KEY` with the
values from Step 4.

Set secure permissions on your credentials file:

```bash
chmod 600 ~/.aws/credentials
```

Verify the files were created correctly:

```bash
cat ~/.aws/credentials
cat ~/.aws/config
```

---

### Step 6 — Copy credentials into the share directory

```bash
cp -r ~/.aws/ share/.aws/
```

---

### Step 7 — Create your `.env` file

```bash
cp .env.example .env
```

Edit `.env` and update for your local machine:

```dotenv
SHARE_PATH=/path/to/your/projects/aws-python-security/share
AWS_PROFILE=aws-security-analyzer
AWS_REGION=us-east-1
```

---

### Step 8 — Make the run script executable

```bash
chmod +x run_container.sh
```

---

## Usage

**Start the container**

```bash
sudo ./run_container.sh
```

This builds the Docker image and drops you into a bash shell inside
the container with your share directory mounted.

**Step 1 — Test connectivity**

```bash
python scripts/test_connection.py
```

Expected output:

```
Testing AWS connectivity...
  Profile : aws-security-analyzer
  Region  : us-east-1

Connection successful.
  Account ID : 123456789012
  User ARN   : arn:aws:iam::123456789012:user/aws-security-analyzer
  User ID    : AIDAXXXXXXXXXXXXXXXXX
```

**Step 2 — Collect inventory**

```bash
python scripts/collect_inventory.py
```

Expected output:

```
AWS IAM Inventory Collection
========================================
  Collecting IAM users...
  Collecting credential report...
  Collecting root account summary...

Collection complete.
  Users collected : 12
  Snapshot saved  : /share/inventory/aws-security-analyzer-20260531.json
```

**Step 3 — Run the analyzer**

```bash
python scripts/iam_analyzer.py
```

Expected output:

```
AWS IAM Analyzer
========================================
  Profile : aws-security-analyzer

  Snapshot collected : 2026-05-31T...
  Users in snapshot  : 12

Running checks...

Findings Summary
----------------------------------------
  CRITICAL   2
  HIGH       3
  MEDIUM     1
  LOW        1
----------------------------------------
  TOTAL      7

  Report saved : /share/reports/aws-security-analyzer-iam-findings-20260531.csv
```

---

## Output

Findings are written to `/share/reports/` as a CSV file with the following
columns:

| Column | Description |
|--------|-------------|
| CheckId | Unique identifier for the check |
| CheckName | Short name of the check |
| Severity | CRITICAL / HIGH / MEDIUM / LOW |
| ResourceType | Type of AWS resource flagged |
| ResourceName | Name of the specific resource |
| Detail | Description of the finding |
| Recommendation | Suggested remediation action |

Reports are named `PROFILE-iam-findings-YYYYMMDD.csv` and persist on your
host machine after the container is stopped.

---

## Security Notes

- AWS credentials are mounted at runtime and never copied into the Docker image
- Inventory snapshots and CSV reports are excluded from version control via `.gitignore`
- The `.env` file is excluded from version control — only `.env.example` is committed
- This tool performs read-only API calls — no changes are made to your AWS account
- The `aws-security-analyzer` IAM user has least privilege permissions — only the
  actions required to run this tool are granted

---

## Related Project

This project is the AWS companion to the OCI CIS IAM Auditor. Both tools
follow the same collect-once architecture and apply consistent security
framework checks across cloud platforms.

---

## IAM Permissions Reference

Minimum IAM policy required to run this tool:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "iam:ListUsers",
        "iam:ListMFADevices",
        "iam:ListAccessKeys",
        "iam:GetLoginProfile",
        "iam:GenerateCredentialReport",
        "iam:GetCredentialReport",
        "iam:GetAccountSummary"
      ],
      "Resource": "*"
    }
  ]
}
```