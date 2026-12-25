#!/bin/sh
# Builds the image tool-configs/speakeasy.toml points at.
set -eu
SPEAKEASY_VERSION="${SPEAKEASY_VERSION:-2.2.0}"
podman build --build-arg "SPEAKEASY_VERSION=${SPEAKEASY_VERSION}" \
  -t "localhost/malbox-tool-speakeasy:${SPEAKEASY_VERSION}" "$(dirname "$0")"
