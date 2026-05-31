#!/bin/bash
# AWS Python Security — Run Development Container
# Builds the image and starts the container with local share mounted.
# Paths are configured via .env file. Copy .env.example to .env to get started.

# Load local environment variables
if [ -f .env ]; then
  source .env
else
  echo "Error: .env file not found."
  echo "Copy .env.example to .env and update the paths for your local machine."
  exit 1
fi

# Validate required variables
if [ -z "$SHARE_PATH" ]; then
  echo "Error: SHARE_PATH is not set in .env"
  exit 1
fi

if [ -z "$AWS_PROFILE" ]; then
  echo "Error: AWS_PROFILE is not set in .env"
  exit 1
fi

# Create local directories if they do not exist
mkdir -p "$SHARE_PATH"
mkdir -p "$SHARE_PATH/.aws"
mkdir -p "$SHARE_PATH/scripts"
mkdir -p "$SHARE_PATH/inventory"
mkdir -p "$SHARE_PATH/reports"

# Build the image
docker build -t aws-python-security .

# Run the container
# SHARE_PATH on local machine maps to /share inside the container
# SHARE_PATH/.aws maps to /root/.aws inside the container
docker run -it --rm \
  --name aws_dev \
  -e AWS_PROFILE="$AWS_PROFILE" \
  -e AWS_DEFAULT_REGION="$AWS_REGION" \
  -v "$SHARE_PATH":/share \
  -v "$SHARE_PATH/.aws":/root/.aws \
  aws-python-security