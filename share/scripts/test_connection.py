#!/usr/bin/env python3
"""
test_connection.py — Verify AWS account connectivity using Boto3.
Confirms the named profile is configured correctly and the account
is reachable before running collect_inventory.py.
"""

import boto3
import os
import sys
from botocore.exceptions import NoCredentialsError, ProfileNotFound, ClientError


def test_connection():
    profile = os.environ.get("AWS_PROFILE", "default")
    region = os.environ.get("AWS_DEFAULT_REGION", "us-east-1")

    print(f"Testing AWS connectivity...")
    print(f"  Profile : {profile}")
    print(f"  Region  : {region}")
    print()

    try:
        session = boto3.Session(profile_name=profile, region_name=region)
        sts = session.client("sts")
        identity = sts.get_caller_identity()

        print("Connection successful.")
        print(f"  Account ID : {identity['Account']}")
        print(f"  User ARN   : {identity['Arn']}")
        print(f"  User ID    : {identity['UserId']}")

    except ProfileNotFound:
        print(f"Error: AWS profile '{profile}' not found.")
        print("Check your ~/.aws/credentials and ~/.aws/config files.")
        sys.exit(1)

    except NoCredentialsError:
        print("Error: No AWS credentials found.")
        print("Ensure ~/.aws/credentials is mounted correctly.")
        sys.exit(1)

    except ClientError as e:
        print(f"Error: AWS API call failed — {e}")
        sys.exit(1)


if __name__ == "__main__":
    test_connection()