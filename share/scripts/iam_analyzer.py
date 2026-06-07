#!/usr/bin/env python3
"""
iam_analyzer.py — Run IAM security checks against a local JSON snapshot.
Reads the snapshot produced by collect_inventory.py and outputs findings
to a structured CSV report in /share/reports/.
Follows the collect-once, analyze-many architecture from OCI Python Security.

DEPRECATED: Superseded by analyze_posture.py which provides unified IAM
and S3 analysis against a single snapshot. Retained for historical reference.
"""

import csv
import json
import os
import sys
from datetime import datetime, timezone


# Number of days before access keys and inactive accounts are flagged
KEY_ROTATION_DAYS = 90
INACTIVE_DAYS = 90


def load_snapshot(profile):
    """Load the most recent snapshot for the given profile."""
    inventory_dir = "/share/inventory"

    if not os.path.exists(inventory_dir):
        print(f"Error: Inventory directory not found — {inventory_dir}")
        sys.exit(1)

    # Find all snapshots for this profile
    snapshots = [
        f for f in os.listdir(inventory_dir)
        if f.startswith(profile) and f.endswith(".json")
    ]

    if not snapshots:
        print(f"Error: No snapshot found for profile '{profile}'.")
        print("Run collect_inventory.py first.")
        sys.exit(1)

    # Use the most recent snapshot
    snapshots.sort(reverse=True)
    filepath = os.path.join(inventory_dir, snapshots[0])
    print(f"  Loading snapshot : {filepath}")

    with open(filepath, "r") as f:
        return json.load(f)


def check_mfa_not_enabled(users):
    """
    Check 1 — Console users without MFA enabled.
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
    Check 2 — Active access keys older than 90 days.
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
    Check 3 — Console users with no login activity in 90+ days.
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
    Check 4 — Root account activity and security posture.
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


def save_report(findings, profile):
    """Save findings to a dated CSV report in /share/reports/."""
    reports_dir = "/share/reports"
    os.makedirs(reports_dir, exist_ok=True)

    date_str = datetime.now(timezone.utc).strftime("%Y%m%d")
    filename = f"{profile}-iam-findings-{date_str}.csv"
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


def main():
    print("AWS IAM Analyzer")
    print("=" * 40)

    profile = os.environ.get("AWS_PROFILE", "default")
    print(f"  Profile : {profile}")
    print()

    # Load snapshot
    inventory = load_snapshot(profile)
    users = inventory.get("Users", [])
    root_account = inventory.get("RootAccount", {})
    collected_at = inventory.get("CollectedAt", "Unknown")

    print(f"  Snapshot collected : {collected_at}")
    print(f"  Users in snapshot  : {len(users)}")
    print()
    print("Running checks...")

    # Run all checks
    findings = []
    findings.extend(check_mfa_not_enabled(users))
    findings.extend(check_access_key_rotation(users))
    findings.extend(check_inactive_users(users))
    findings.extend(check_root_account(root_account))

    # Output
    print_summary(findings)

    if findings:
        filepath = save_report(findings, profile)
        print()
        print(f"  Report saved : {filepath}")
    else:
        print()
        print("  No findings. Account IAM posture is clean.")


if __name__ == "__main__":
    main()