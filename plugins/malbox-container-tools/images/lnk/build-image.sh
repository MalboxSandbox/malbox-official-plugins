#!/bin/sh
# Builds the image tool-configs/lnk.toml points at.
set -eu
LNKPARSE3_VERSION="${LNKPARSE3_VERSION:-1.7.0}"
podman build --build-arg "LNKPARSE3_VERSION=${LNKPARSE3_VERSION}" \
  -t "localhost/malbox-tool-lnk:${LNKPARSE3_VERSION}" "$(dirname "$0")"
