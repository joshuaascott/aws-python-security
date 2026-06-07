# AWS Python Security

A Python/Boto3 security analyzer for AWS that audits IAM and S3 configurations
for compliance, access control, and security posture. Outputs structured findings
to CSV for review.

Follows the same collect-once, analyze-many architecture as the companion
OCI CIS IAM Auditor — inventory is pulled once and stored as a local JSON
snapshot. All analysis runs against the snapshot with no repeated API calls.

---

## Checks Performed

### IAM

| Check ID | Description | Severity |
|----------|-------------|----------|
| IAM-001 | Console user without MFA enabled | HIGH |
| IAM-002 | Active access key older than 90 days | MEDIUM |
| IAM-003 | Inactive console user (90+ days or never logged in) | LOW / MEDIUM |
| IAM-004 | Root account MFA not enabled | CRITICAL |
| IAM-005 | Root account access keys present | CRITICAL |

### S3

| Check ID | Description | Severity |
|----------|-------------|----------|
| S3-001 | Public access block not fully enabled | HIGH |
| S3-002 | Default encryption not enabled | MEDIUM |
| S3-003 | Versioning not enabled | LOW |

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
  - `s3:ListAllMyBuckets`
  - `s3:GetBucketLocation`
  - `s3:GetBucketPublicAccessBlock`
  - `s3:GetBucketVersioning`
  - `s3:GetEncryptionConfiguration`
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
│       ├── analyze_posture.py
│       └── iam_analyzer.py    # Deprecated — superseded by analyze_posture.py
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
        "iam:GetAccountSummary",
        "s3:ListAllMyBuckets",
        "s3:GetBucketLocation",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetBucketVersioning",
        "s3:GetEncryptionConfiguration"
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
AWS Inventory Collection
========================================
  Profile : aws-security-analyzer

Collecting IAM...
  Collecting IAM users...
  Collecting credential report...
  Collecting root account summary...

Collecting S3...
  Collecting S3 buckets...
  Found 4 bucket(s). Collecting details...
    my-bucket-one
    my-bucket-two
    my-bucket-three
    my-bucket-four

Collection complete.
  IAM users collected  : 12
  S3 buckets collected : 4
  Snapshot saved       : /share/inventory/aws-security-analyzer-20260606-1430.json
```

**Step 3 — Run the analyzer**

```bash
python scripts/analyze_posture.py
```

If only one snapshot exists it is selected automatically:

```
AWS Security Posture Analysis
========================================
  Profile : aws-security-analyzer

  Loading snapshot : /share/inventory/aws-security-analyzer-20260606-1430.json
  Snapshot collected : 2026-06-06T14:30:00+00:00
  IAM users          : 12
  S3 buckets         : 4

Running checks...
  IAM checks...
  S3 checks...

Findings Summary
----------------------------------------
  CRITICAL   2
  HIGH       4
  MEDIUM     2
  LOW        2
----------------------------------------
  TOTAL      10

  Report saved : /share/reports/aws-security-analyzer-posture-20260606-1430.csv
```

If multiple snapshots exist you are prompted to select one. Snapshots that
have already been analyzed are marked `[Analyzed]`:

```
AWS Security Posture Analysis
========================================
  Profile : aws-security-analyzer

Available snapshots:
  1. aws-security-analyzer-20260606-1430.json
  2. aws-security-analyzer-20260606-0900.json  [Analyzed]
  3. aws-security-analyzer-20260605-1615.json  [Analyzed]

Select a snapshot to analyze [1-3] (default: 1):
```

If you select a snapshot that has already been analyzed the tool notifies
you and exits without overwriting the existing report:

```
  Analysis already exists for this snapshot.
  Report : /share/reports/aws-security-analyzer-posture-20260606-0900.csv

  To re-run analysis, delete the existing report and run again.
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

Reports are named `PROFILE-posture-YYYYMMDD-HHMM.csv` and match the
timestamp of the snapshot they were produced from. Reports persist on
your host machine after the container is stopped.

---

## Snapshot Structure

The inventory snapshot is a single JSON file capturing the full account
state at one point in time. It is namespaced by service so additional
checks can be added without restructuring the file:

```json
{
  "CollectedAt": "2026-06-06T14:30:00+00:00",
  "Profile": "aws-security-analyzer",
  "IAM": {
    "Users": [],
    "CredentialReport": [],
    "RootAccount": {}
  },
  "S3": {
    "Buckets": []
  }
}
```

Snapshots are named `PROFILE-YYYYMMDD-HHMM.json`. Multiple collections
per day produce distinct files. Each snapshot has exactly one corresponding
report named `PROFILE-posture-YYYYMMDD-HHMM.csv`.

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
        "iam:GetAccountSummary",
        "s3:ListAllMyBuckets",
        "s3:GetBucketLocation",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetBucketVersioning",
        "s3:GetEncryptionConfiguration"
      ],
      "Resource": "*"
    }
  ]
}
```