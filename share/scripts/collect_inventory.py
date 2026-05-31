#!/usr/bin/env python3
"""
collect_inventory.py — Pull AWS IAM inventory to a local JSON snapshot.
Follows the collect-once, analyze-many architecture from OCI Python Security.
All analysis runs against the local snapshot — no repeated API calls.
"""

import boto3
import json
import os
import sys
from datetime import datetime, timezone
from botocore.exceptions import NoCredentialsError, ProfileNotFound, ClientError


def get_session():
    profile = os.environ.get("AWS_PROFILE", "default")
    region = os.environ.get("AWS_DEFAULT_REGION", "us-east-1")
    try:
        session = boto3.Session(profile_name=profile, region_name=region)
        return session
    except ProfileNotFound:
        print(f"Error: AWS profile '{profile}' not found.")
        sys.exit(1)


def collect_users(iam):
    """Collect all IAM users with MFA status, access keys, and login profile."""
    print("  Collecting IAM users...")
    users = []

    paginator = iam.get_paginator("list_users")
    for page in paginator.paginate():
        for user in page["Users"]:
            username = user["UserName"]

            # MFA devices
            mfa_response = iam.list_mfa_devices(UserName=username)
            mfa_devices = mfa_response.get("MFADevices", [])

            # Access keys
            keys_response = iam.list_access_keys(UserName=username)
            access_keys = []
            for key in keys_response.get("AccessKeyMetadata", []):
                access_keys.append({
                    "AccessKeyId": key["AccessKeyId"],
                    "Status": key["Status"],
                    "CreateDate": key["CreateDate"].isoformat()
                })

            # Login profile — determines if console access is enabled
            has_console_access = False
            try:
                iam.get_login_profile(UserName=username)
                has_console_access = True
            except ClientError as e:
                if e.response["Error"]["Code"] == "NoSuchEntity":
                    has_console_access = False
                else:
                    raise

            # Last activity — from credential report
            users.append({
                "UserName": username,
                "UserId": user["UserId"],
                "Arn": user["Arn"],
                "CreateDate": user["CreateDate"].isoformat(),
                "PasswordLastUsed": user.get("PasswordLastUsed", "Never").isoformat()
                    if hasattr(user.get("PasswordLastUsed", "Never"), "isoformat")
                    else "Never",
                "HasConsoleAccess": has_console_access,
                "MFAEnabled": len(mfa_devices) > 0,
                "MFADevices": [
                    {
                        "SerialNumber": d["SerialNumber"],
                        "EnableDate": d["EnableDate"].isoformat()
                    }
                    for d in mfa_devices
                ],
                "AccessKeys": access_keys
            })

    return users


def collect_credential_report(iam):
    """Generate and retrieve the IAM credential report."""
    print("  Collecting credential report...")
    import csv
    import io

    try:
        # Request generation — may take a moment
        while True:
            response = iam.generate_credential_report()
            if response["State"] == "COMPLETE":
                break

        report_response = iam.get_credential_report()
        content = report_response["Content"].decode("utf-8")
        reader = csv.DictReader(io.StringIO(content))
        return list(reader)

    except ClientError as e:
        print(f"  Warning: Could not collect credential report — {e}")
        return []


def collect_root_account(iam):
    """Collect root account summary information."""
    print("  Collecting root account summary...")
    try:
        summary = iam.get_account_summary()
        return {
            "AccountMFAEnabled": summary["SummaryMap"].get("AccountMFAEnabled", 0),
            "AccountAccessKeysPresent": summary["SummaryMap"].get("AccountAccessKeysPresent", 0)
        }
    except ClientError as e:
        print(f"  Warning: Could not collect account summary — {e}")
        return {}


def save_snapshot(inventory, profile):
    """Save inventory to a dated JSON snapshot in /share/inventory/."""
    inventory_dir = "/share/inventory"
    os.makedirs(inventory_dir, exist_ok=True)

    date_str = datetime.now(timezone.utc).strftime("%Y%m%d")
    filename = f"{profile}-{date_str}.json"
    filepath = os.path.join(inventory_dir, filename)

    with open(filepath, "w") as f:
        json.dump(inventory, f, indent=2, default=str)

    return filepath


def main():
    print("AWS IAM Inventory Collection")
    print("=" * 40)

    session = get_session()
    profile = os.environ.get("AWS_PROFILE", "default")
    iam = session.client("iam")

    try:
        inventory = {
            "CollectedAt": datetime.now(timezone.utc).isoformat(),
            "Profile": profile,
            "Users": collect_users(iam),
            "CredentialReport": collect_credential_report(iam),
            "RootAccount": collect_root_account(iam)
        }

        filepath = save_snapshot(inventory, profile)

        print()
        print("Collection complete.")
        print(f"  Users collected : {len(inventory['Users'])}")
        print(f"  Snapshot saved  : {filepath}")

    except NoCredentialsError:
        print("Error: No AWS credentials found.")
        sys.exit(1)

    except ClientError as e:
        print(f"Error: AWS API call failed — {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()