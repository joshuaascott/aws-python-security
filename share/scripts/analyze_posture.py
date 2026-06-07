#!/usr/bin/env python3
"""
analyze_posture.py — Run security checks against a local JSON snapshot.
Reads the snapshot produced by collect_inventory.py and outputs findings
to a structured CSV report in /share/reports/.
Follows the collect-once, analyze-many architecture from OCI Python Security.

Checks performed:
  IAM-001  Console users without MFA enabled
  IAM-002  Active access keys older than 90 days
  IAM-003  Console users inactive for 90+ days
  IAM-004  Root account MFA not enabled
  IAM-005  Root account access keys present
  S3-001   Public access block not fully enabled
  S3-002   Default encryption not enabled
  S3-003   Versioning not enabled
"""

import csv
import json
import os
import sys
from datetime import datetime, timezone


# Number of days before access keys and inactive accounts are flagged
KEY_ROTATION_DAYS = 90
INACTIVE_DAYS = 90


# ---------------------------------------------------------------------------
# Snapshot loader
# ---------------------------------------------------------------------------

def derive_report_filename(snapshot_filename, profile):
    """
    Derive the expected report filename from a snapshot filename.
    Snapshot : aws-security-analyzer-20260606-1430.json
    Report   : aws-security-analyzer-posture-20260606-1430.csv
    """
    date_str = snapshot_filename.replace(f"{profile}-", "").replace(".json", "")
    return f"{profile}-posture-{date_str}.csv"


def report_exists(snapshot_filename, profile):
    """Return True if a report already exists for the given snapshot."""
    reports_dir = "/share/reports"
    report_filename = derive_report_filename(snapshot_filename, profile)
    return os.path.exists(os.path.join(reports_dir, report_filename))


def select_snapshot(profile):
    """
    Find all snapshots for the profile and prompt the user to select one.
    Annotates each snapshot with [Analyzed] if a report already exists.
    Returns the selected snapshot filename.
    """
    inventory_dir = "/share/inventory"

    if not os.path.exists(inventory_dir):
        print(f"Error: Inventory directory not found — {inventory_dir}")
        sys.exit(1)

    snapshots = sorted(
        [f for f in os.listdir(inventory_dir)
         if f.startswith(profile) and f.endswith(".json")],
        reverse=True
    )

    if not snapshots:
        print(f"Error: No snapshot found for profile '{profile}'.")
        print("Run collect_inventory.py first.")
        sys.exit(1)

    # Single snapshot — auto-select, no menu needed
    if len(snapshots) == 1:
        return snapshots[0]

    # Multiple snapshots — display annotated list and prompt for selection
    print("Available snapshots:")
    for i, filename in enumerate(snapshots, start=1):
        annotation = "  [Analyzed]" if report_exists(filename, profile) else ""
        print(f"  {i}. {filename}{annotation}")

    print()
    while True:
        raw = input(f"Select a snapshot to analyze [1-{len(snapshots)}] (default: 1): ").strip()

        if raw == "":
            return snapshots[0]

        if raw.isdigit():
            choice = int(raw)
            if 1 <= choice <= len(snapshots):
                return snapshots[choice - 1]

        print(f"  Please enter a number between 1 and {len(snapshots)}.")


def load_snapshot(profile):
    """Select and load a snapshot for the given profile.
    Returns a tuple of (inventory dict, snapshot filename).
    """
    inventory_dir = "/share/inventory"
    reports_dir = "/share/reports"

    selected = select_snapshot(profile)

    # Check if a report already exists for the selected snapshot
    if report_exists(selected, profile):
        report_filename = derive_report_filename(selected, profile)
        report_filepath = os.path.join(reports_dir, report_filename)
        print()
        print(f"  Analysis already exists for this snapshot.")
        print(f"  Report : {report_filepath}")
        print()
        print("  To re-run analysis, delete the existing report and run again.")
        sys.exit(0)

    filepath = os.path.join(inventory_dir, selected)
    print(f"  Loading snapshot : {filepath}")

    with open(filepath, "r") as f:
        return json.load(f), selected


# ---------------------------------------------------------------------------
# IAM checks
# ---------------------------------------------------------------------------

def check_mfa_not_enabled(users):
    """
    IAM-001 — Console users without MFA enabled.
    Only flags users with console access — API-only users do not need MFA.
    """
    findings = []
    for user in users:
        if user["HasConsoleAccess"] and not user["MFAEnabled"]:
            findings.append({
                "CheckId": "IAM-001",
                "CheckName": "MFA not enabled",
                "Severity": "HIGH",
                "ResourceType": "IAM User",
                "ResourceName": user["UserName"],
                "Detail": "Console user does not have MFA enabled",
                "Recommendation": "Enable MFA for all IAM users with console access"
            })
    return findings


def check_access_key_rotation(users):
    """
    IAM-002 — Active access keys older than 90 days.
    Flags keys that exceed the rotation window regardless of last use.
    """
    findings = []
    now = datetime.now(timezone.utc)

    for user in users:
        for key in user["AccessKeys"]:
            if key["Status"] != "Active":
                continue

            create_date = datetime.fromisoformat(key["CreateDate"])
            age_days = (now - create_date).days

            if age_days > KEY_ROTATION_DAYS:
                findings.append({
                    "CheckId": "IAM-002",
                    "CheckName": "Access key rotation",
                    "Severity": "MEDIUM",
                    "ResourceType": "IAM Access Key",
                    "ResourceName": f"{user['UserName']} / {key['AccessKeyId']}",
                    "Detail": f"Active access key is {age_days} days old (threshold: {KEY_ROTATION_DAYS} days)",
                    "Recommendation": "Rotate access keys every 90 days"
                })
    return findings


def check_inactive_users(users):
    """
    IAM-003 — Console users with no login activity in 90+ days.
    Only flags users with console access who have previously logged in.
    Users who have never logged in are flagged separately.
    """
    findings = []
    now = datetime.now(timezone.utc)

    for user in users:
        if not user["HasConsoleAccess"]:
            continue

        last_used = user.get("PasswordLastUsed", "Never")

        if last_used == "Never":
            findings.append({
                "CheckId": "IAM-003",
                "CheckName": "Inactive user",
                "Severity": "LOW",
                "ResourceType": "IAM User",
                "ResourceName": user["UserName"],
                "Detail": "Console user has never logged in",
                "Recommendation": "Remove console access if the user no longer requires it"
            })
        else:
            last_used_date = datetime.fromisoformat(last_used)
            inactive_days = (now - last_used_date).days

            if inactive_days > INACTIVE_DAYS:
                findings.append({
                    "CheckId": "IAM-003",
                    "CheckName": "Inactive user",
                    "Severity": "MEDIUM",
                    "ResourceType": "IAM User",
                    "ResourceName": user["UserName"],
                    "Detail": f"Console user has not logged in for {inactive_days} days (threshold: {INACTIVE_DAYS} days)",
                    "Recommendation": "Disable or remove console access for inactive users"
                })
    return findings


def check_root_account(root_account):
    """
    IAM-004 / IAM-005 — Root account security posture.
    Flags missing root MFA and presence of root access keys.
    """
    findings = []

    if root_account.get("AccountMFAEnabled", 0) == 0:
        findings.append({
            "CheckId": "IAM-004",
            "CheckName": "Root account MFA",
            "Severity": "CRITICAL",
            "ResourceType": "AWS Root Account",
            "ResourceName": "root",
            "Detail": "Root account does not have MFA enabled",
            "Recommendation": "Enable MFA on the root account immediately"
        })

    if root_account.get("AccountAccessKeysPresent", 0) > 0:
        findings.append({
            "CheckId": "IAM-005",
            "CheckName": "Root account access keys",
            "Severity": "CRITICAL",
            "ResourceType": "AWS Root Account",
            "ResourceName": "root",
            "Detail": "Root account has active access keys",
            "Recommendation": "Delete all root account access keys immediately"
        })

    return findings


# ---------------------------------------------------------------------------
# S3 checks
# ---------------------------------------------------------------------------

def check_public_access_block(buckets):
    """
    S3-001 — Buckets without full public access block enabled.
    All four block settings must be True to pass.
    """
    findings = []
    for bucket in buckets:
        block = bucket.get("PublicAccessBlock", {})
        all_blocked = all([
            block.get("BlockPublicAcls", False),
            block.get("IgnorePublicAcls", False),
            block.get("BlockPublicPolicy", False),
            block.get("RestrictPublicBuckets", False)
        ])
        if not all_blocked:
            findings.append({
                "CheckId": "S3-001",
                "CheckName": "Public access block incomplete",
                "Severity": "HIGH",
                "ResourceType": "S3 Bucket",
                "ResourceName": bucket["BucketName"],
                "Detail": "Bucket does not have all four public access block settings enabled",
                "Recommendation": "Enable BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, and RestrictPublicBuckets"
            })
    return findings


def check_bucket_encryption(buckets):
    """
    S3-002 — Buckets without default encryption enabled.
    Flags any bucket where server-side encryption is not configured.
    """
    findings = []
    for bucket in buckets:
        encryption = bucket.get("DefaultEncryption", {})
        if not encryption.get("Enabled", False):
            findings.append({
                "CheckId": "S3-002",
                "CheckName": "Default encryption not enabled",
                "Severity": "MEDIUM",
                "ResourceType": "S3 Bucket",
                "ResourceName": bucket["BucketName"],
                "Detail": "Bucket does not have default server-side encryption configured",
                "Recommendation": "Enable default encryption using AES-256 or AWS KMS"
            })
    return findings


def check_bucket_versioning(buckets):
    """
    S3-003 — Buckets without versioning enabled.
    Versioning protects against accidental deletion and overwrites.
    """
    findings = []
    for bucket in buckets:
        versioning = bucket.get("Versioning", "Disabled")
        if versioning != "Enabled":
            findings.append({
                "CheckId": "S3-003",
                "CheckName": "Versioning not enabled",
                "Severity": "LOW",
                "ResourceType": "S3 Bucket",
                "ResourceName": bucket["BucketName"],
                "Detail": f"Bucket versioning status is '{versioning}'",
                "Recommendation": "Enable versioning to protect against accidental deletion and overwrites"
            })
    return findings


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def save_report(findings, profile, snapshot_filename):
    """Save findings to a CSV report in /share/reports/.
    Report filename is derived from the snapshot filename to ensure
    the pair are always named consistently.
    """
    reports_dir = "/share/reports"
    os.makedirs(reports_dir, exist_ok=True)

    filename = derive_report_filename(snapshot_filename, profile)
    filepath = os.path.join(reports_dir, filename)

    fieldnames = [
        "CheckId",
        "CheckName",
        "Severity",
        "ResourceType",
        "ResourceName",
        "Detail",
        "Recommendation"
    ]

    with open(filepath, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(findings)

    return filepath


def print_summary(findings):
    """Print a findings summary to the terminal."""
    severity_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    counts = {s: 0 for s in severity_order}

    for finding in findings:
        severity = finding["Severity"]
        if severity in counts:
            counts[severity] += 1

    print()
    print("Findings Summary")
    print("-" * 40)
    for severity in severity_order:
        count = counts[severity]
        if count > 0:
            print(f"  {severity:<10} {count}")

    print("-" * 40)
    print(f"  {'TOTAL':<10} {len(findings)}")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    print("AWS Security Posture Analysis")
    print("=" * 40)

    profile = os.environ.get("AWS_PROFILE", "default")
    print(f"  Profile : {profile}")
    print()

    # Select and load snapshot — prompts user if multiple snapshots exist
    inventory, snapshot_filename = load_snapshot(profile)
    collected_at = inventory.get("CollectedAt", "Unknown")

    iam_data = inventory.get("IAM", {})
    s3_data = inventory.get("S3", {})

    users = iam_data.get("Users", [])
    root_account = iam_data.get("RootAccount", {})
    buckets = s3_data.get("Buckets", [])

    print(f"  Snapshot collected : {collected_at}")
    print(f"  IAM users          : {len(users)}")
    print(f"  S3 buckets         : {len(buckets)}")
    print()
    print("Running checks...")

    # Run all checks
    findings = []

    print("  IAM checks...")
    findings.extend(check_mfa_not_enabled(users))
    findings.extend(check_access_key_rotation(users))
    findings.extend(check_inactive_users(users))
    findings.extend(check_root_account(root_account))

    print("  S3 checks...")
    findings.extend(check_public_access_block(buckets))
    findings.extend(check_bucket_encryption(buckets))
    findings.extend(check_bucket_versioning(buckets))

    # Output
    print_summary(findings)

    if findings:
        filepath = save_report(findings, profile, snapshot_filename)
        print()
        print(f"  Report saved : {filepath}")
    else:
        print()
        print("  No findings. Account security posture is clean.")


if __name__ == "__main__":
    main()