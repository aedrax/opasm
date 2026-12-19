FROM mcr.microsoft.com/devcontainers/rust:1

# Needed to build Unicorn, Capstone and Keystone
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential cmake python3 libclang-dev pkg-config \
    && rm -rf /var/lib/apt/lists/*
