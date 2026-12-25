#!/bin/sh
# Builds the image tool-configs/clamav.toml points at. The tag is the ClamAV
# engine version; rebuild to refresh the baked-in signature databases.
set -eu
podman build --pull=newer -t "localhost/malbox-tool-clamav:1.5.5" "$(dirname "$0")"
