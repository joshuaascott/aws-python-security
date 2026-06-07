#!/usr/bin/env python3
"""
collect_inventory.py — Pull AWS inventory to a local JSON snapshot.
Follows the collect-once, analyze-many architecture from OCI Python Security.
All analysis runs against the local snapshot — no repeated API calls.

Collects:
  - IAM users, access keys, MFA status, console access
  - IAM credential report
  - IAM root account security summary
  - S3 buckets with public access block, versioning, encryption, and region
"""

import boto3
import csv
import io
import json
import os
import sys
from datetime import datetime, timezone
from botocore.exceptions import NoCredentialsError, ProfileNotFound, ClientError


def get_session():
    """Create a Boto3 session from environment variables."""
    profile = os.environ.get("AWS_PROFILE", "default")
    region = os.environ.get("AWS_DEFAULT_REGION", "us-east-1")
    try:
        session = boto3.Session(profile_name=profile, region_name=region)
        return session
    except ProfileNotFound:
        print(f"Error: AWS profile '{profile}' not found.")
        sys.exit(1)


# ---------------------------------------------------------------------------
# IAM collection
# ---------------------------------------------------------------------------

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

    try:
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
    """Collect root account security summary."""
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


# ---------------------------------------------------------------------------
# S3 collection
# ---------------------------------------------------------------------------

def get_bucket_region(s3, bucket_name):
    """
    Return the region a bucket resides in.
    AWS returns None for us-east-1 — normalise that to the string 'us-east-1'.
    """
    try:
        response = s3.get_bucket_location(Bucket=bucket_name)
        region = response.get("LocationConstraint")
        return region if region is not None else "us-east-1"
    except ClientError as e:
        print(f"  Warning: Could not get region for {bucket_name} — {e}")
        return "Unknown"


def get_public_access_block(s3, bucket_name):
    """
    Return the public access block configuration for a bucket.
    If no configuration exists the bucket has no block — return all False.
    """
    try:
        response = s3.get_public_access_block(Bucket=bucket_name)
        config = response["PublicAccessBlockConfiguration"]
        return {
            "BlockPublicAcls": config.get("BlockPublicAcls", False),
            "IgnorePublicAcls": config.get("IgnorePublicAcls", False),
            "BlockPublicPolicy": config.get("BlockPublicPolicy", False),
            "RestrictPublicBuckets": config.get("RestrictPublicBuckets", False)
        }
    except ClientError as e:
        if e.response["Error"]["Code"] == "NoSuchPublicAccessBlockConfiguration":
            return {
                "BlockPublicAcls": False,
                "IgnorePublicAcls": False,
                "BlockPublicPolicy": False,
                "RestrictPublicBuckets": False
            }
        print(f"  Warning: Could not get public access block for {bucket_name} — {e}")
        return {}


def get_versioning(s3, bucket_name):
    """
    Return the versioning status for a bucket.
    AWS returns an empty response if versioning has never been enabled.
    """
    try:
        response = s3.get_bucket_versioning(Bucket=bucket_name)
        return response.get("Status", "Disabled")
    except ClientError as e:
        print(f"  Warning: Could not get versioning for {bucket_name} — {e}")
        return "Unknown"


def get_default_encryption(s3, bucket_name):
    """
    Return the default encryption configuration for a bucket.
    If no configuration exists the bucket has no default encryption.
    """
    try:
        response = s3.get_bucket_encryption(Bucket=bucket_name)
        rules = response["ServerSideEncryptionConfiguration"].get("Rules", [])
        if rules:
            sse = rules[0].get("ApplyServerSideEncryptionByDefault", {})
            return {
                "Enabled": True,
                "Algorithm": sse.get("SSEAlgorithm", "Unknown"),
                "KMSKeyId": sse.get("KMSMasterKeyID", None)
            }
        return {"Enabled": False, "Algorithm": None, "KMSKeyId": None}
    except ClientError as e:
        if e.response["Error"]["Code"] == "ServerSideEncryptionConfigurationNotFoundError":
            return {"Enabled": False, "Algorithm": None, "KMSKeyId": None}
        print(f"  Warning: Could not get encryption for {bucket_name} — {e}")
        return {}


def collect_buckets(s3):
    """
    Collect all S3 buckets with security posture details.
    Makes one list call then per-bucket calls for each property.
    """
    print("  Collecting S3 buckets...")

    try:
        response = s3.list_buckets()
        buckets_raw = response.get("Buckets", [])
    except ClientError as e:
        print(f"  Warning: Could not list S3 buckets — {e}")
        return []

    print(f"  Found {len(buckets_raw)} bucket(s). Collecting details...")

    buckets = []
    for bucket in buckets_raw:
        bucket_name = bucket["Name"]
        print(f"    {bucket_name}")

        buckets.append({
            "BucketName": bucket_name,
            "CreationDate": bucket["CreationDate"].isoformat(),
            "Region": get_bucket_region(s3, bucket_name),
            "PublicAccessBlock": get_public_access_block(s3, bucket_name),
            "Versioning": get_versioning(s3, bucket_name),
            "DefaultEncryption": get_default_encryption(s3, bucket_name)
        })

    return buckets


# ---------------------------------------------------------------------------
# Snapshot
# ---------------------------------------------------------------------------

def save_snapshot(inventory, profile):
    """Save inventory to a dated JSON snapshot in /share/inventory/."""
    inventory_dir = "/share/inventory"
    os.makedirs(inventory_dir, exist_ok=True)

    date_str = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M")
    filename = f"{profile}-{date_str}.json"
    filepath = os.path.join(inventory_dir, filename)

    with open(filepath, "w") as f:
        json.dump(inventory, f, indent=2, default=str)

    return filepath


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    print("AWS Inventory Collection")
    print("=" * 40)

    session = get_session()
    profile = os.environ.get("AWS_PROFILE", "default")
    print(f"  Profile : {profile}")
    print()

    iam = session.client("iam")
    s3 = session.client("s3")

    try:
        print("Collecting IAM...")
        iam_data = {
            "Users": collect_users(iam),
            "CredentialReport": collect_credential_report(iam),
            "RootAccount": collect_root_account(iam)
        }

        print()
        print("Collecting S3...")
        s3_data = {
            "Buckets": collect_buckets(s3)
        }

        inventory = {
            "CollectedAt": datetime.now(timezone.utc).isoformat(),
            "Profile": profile,
            "IAM": iam_data,
            "S3": s3_data
        }

        filepath = save_snapshot(inventory, profile)

        print()
        print("Collection complete.")
        print(f"  IAM users collected  : {len(iam_data['Users'])}")
        print(f"  S3 buckets collected : {len(s3_data['Buckets'])}")
        print(f"  Snapshot saved       : {filepath}")

    except NoCredentialsError:
        print("Error: No AWS credentials found.")
        sys.exit(1)

    except ClientError as e:
        print(f"Error: AWS API call failed — {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()