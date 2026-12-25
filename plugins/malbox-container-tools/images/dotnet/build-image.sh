#!/bin/sh
# Builds the image tool-configs/dotnet.toml and de4dot.toml point at. The tag
# is <ilspycmd version>-<de4dotEx version>; dnfile is pinned in the Containerfile.
set -eu
ILSPYCMD_VERSION="${ILSPYCMD_VERSION:-11.3.0.10298}"
DE4DOT_VERSION="${DE4DOT_VERSION:-3.12.0}"
# Pass DE4DOT_SHA256 along with a different DE4DOT_VERSION.
podman build --build-arg "ILSPYCMD_VERSION=${ILSPYCMD_VERSION}" --build-arg "DE4DOT_VERSION=${DE4DOT_VERSION}" \
  ${DE4DOT_SHA256:+--build-arg "DE4DOT_SHA256=${DE4DOT_SHA256}"} \
  -t "localhost/malbox-tool-dotnet:${ILSPYCMD_VERSION}-${DE4DOT_VERSION}" "$(dirname "$0")"
