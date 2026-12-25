#!/bin/sh
# Builds the image tool-configs/refinery.toml points at.
set -eu
REFINERY_VERSION="${REFINERY_VERSION:-0.11.3}"
podman build --build-arg "REFINERY_VERSION=${REFINERY_VERSION}" \
  -t "localhost/malbox-tool-refinery:${REFINERY_VERSION}" "$(dirname "$0")"
