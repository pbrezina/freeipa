#!/usr/bin/env bash
# Copyright (C) 2026 FreeIPA Contributors see COPYING for license
# DO NOT MERGE: host launcher for the container-only Python verification tool.
set -euo pipefail

container=${CONTAINER:-ipa}
source_dir=${CONTAINER_SOURCE:-/shared/workspace/freeipa}

podman=(podman)
if (( EUID != 0 )); then
    podman=(sudo podman)
fi

# Keep stdin available for kinit, but do not require a terminal for piped runs.
exec_options=(--interactive)
if [[ -t 0 && -t 1 ]]; then
    exec_options+=(--tty)
fi

# All Python imports, file paths, credentials, and IPA operations stay inside
# the container. Pass arguments directly, without evaluating shell input.
exec "${podman[@]}" exec "${exec_options[@]}" --user root \
    --workdir "$source_dir" "$container" \
    python3 manual-workload-identity.py "$@"
