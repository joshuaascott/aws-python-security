# AWS Python Security — Development Environment
FROM python:3.11-slim

# Install system dependencies
RUN apt-get update && apt-get install -y \
    curl \
    bash \
    unzip \
    groff \
    less \
    && rm -rf /var/lib/apt/lists/*

# Install latest pip and Boto3
RUN pip install --upgrade pip \
    && pip install --upgrade boto3

# Install AWS CLI v2
RUN curl "https://awscli.amazonaws.com/awscli-exe-linux-x86_64.zip" -o "awscliv2.zip" \
    && unzip awscliv2.zip \
    && ./aws/install \
    && rm -rf awscliv2.zip aws/

# Create share directory structure
RUN mkdir -p /share/.aws
RUN mkdir -p /share/scripts
RUN mkdir -p /share/inventory
RUN mkdir -p /share/reports

# Set working directory
WORKDIR /share

# Default to bash
CMD ["/bin/bash"]