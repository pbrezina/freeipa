#!/usr/bin/env bash
# Run on the host, not inside the container.
set -Eeuo pipefail

usage() {
    cat <<'EOF'
Usage: ./build-in-ipa.sh

Install dependencies, build FreeIPA RPMs, upgrade the existing IPA server,
and restart/check its services. Tests and linting are skipped.
CFLAGS combine RPM build flags with CFLAGS from the build user's ~/.bashrc.
Compiler warnings are treated as errors; local -Wno-error flags are ignored.
Translation files and init/tmpfilesd/ipa-dnssec.conf are restored after the build.

Environment overrides:
  CONTAINER         Container name (default: ipa)
  CONTAINER_SOURCE  Mounted checkout (default: /shared/workspace/freeipa)
  BUILD_USER        Container user for building (default: ci)
  RPMBUILD_DIR      RPM build tree inside the container (default: /var/tmp/freeipa-rpmbuild)

Dependencies and IPA packages are installed automatically with dnf -y.
This can upgrade other dependencies (including SSSD/NSS) and IPA server data.
The container must already have a configured IPA server.
EOF
}

if [[ ${1:-} == --help || ${1:-} == -h ]]; then
    usage
    exit 0
fi
if (( $# != 0 )); then
    usage >&2
    exit 2
fi

container=${CONTAINER:-ipa}
source_dir=${CONTAINER_SOURCE:-/shared/workspace/freeipa}
build_user=${BUILD_USER:-ci}
rpmbuild_dir=${RPMBUILD_DIR:-/var/tmp/freeipa-rpmbuild}

podman=(podman)
if (( EUID != 0 )); then
    podman=(sudo podman)
fi

trap 'printf "\nFailed at line %s; installation/build may be incomplete.\n" "$LINENO" >&2' ERR

as_root() {
    "${podman[@]}" exec --user root --workdir "$source_dir" "$container" "$@"
}

as_builder() {
    "${podman[@]}" exec --user "$build_user" --workdir "$source_dir" "$container" "$@"
}

printf 'Target: %s:%s (build user: %s)\n' "$container" "$source_dir" "$build_user"
printf 'RPM build tree: %s\n' "$rpmbuild_dir"
printf 'This will upgrade packages/server data and restart IPA. Tests are skipped.\n'

as_root bash -euc '
    if [[ ! -f /etc/ipa/default.conf ]]; then
        echo "The container must already have a configured IPA server." >&2
        exit 1
    fi
    command -v dnf >/dev/null
    command -v rpmbuild >/dev/null
'

as_builder bash -euc '
    test -w .
    test -x ./makerpms.sh
    git rev-parse --show-toplevel >/dev/null
'

printf '\n== Installing build dependencies ==\n'
as_root dnf --assumeyes --setopt=install_weak_deps=False \
    builddep --without ipatests --spec freeipa.spec.in

printf '\n== Building RPMs as %s ==\n' "$build_user"
# Only install RPMs copied out by this run, not leftovers from older builds.
built_after=$(date +%s.%N)
as_builder env RPMBUILD="$rpmbuild_dir" bash -c '
    # Load interactive customizations before enabling strict shell options.
    source ~/.bashrc || exit
    shopt -s expand_aliases
    set -euo pipefail
    read -r -a local_cflags <<< "${CFLAGS:-}"
    for i in "${!local_cflags[@]}"; do
        case ${local_cflags[i]} in
            -Werror|-Wno-error|-Wno-error=*) unset "local_cflags[i]" ;;
        esac
    done
    # Keep compiler hardening in sync with the RPM linker flags (notably PIE).
    # RPM optimization and fortification must override local debug settings.
    rpm_cflags=$(rpm --eval "%{build_cflags}")
    CFLAGS="${local_cflags[*]} $rpm_cflags -Werror"
    export CFLAGS
    printf "CFLAGS=%s\n" "$CFLAGS"

    # makerpms.sh checks out po/*.po after the build. Snapshot all translation
    # files and the local DNSSEC tmpfiles config so the worktree is restored,
    # even if the RPM build fails.
    backup_dir=$(mktemp -d /var/tmp/freeipa-worktree.XXXXXX)
    path_list="$backup_dir/paths"
    : > "$path_list"
    git ls-files -z -- po >> "$path_list"
    find po \( -type f -o -type l \) -print0 >> "$path_list"
    printf "%s\\0" init/tmpfilesd/ipa-dnssec.conf >> "$path_list"
    declare -A originally_present=()
    snapshot_ready=0
    restore_worktree() {
        status=$?
        trap - EXIT
        restore_failed=0
        if (( snapshot_ready )); then
            while IFS= read -r -d "" file; do
                if [[ ${originally_present["$file"]+yes} ]]; then
                    mkdir -p -- "$(dirname -- "$file")" || restore_failed=1
                    rm -f -- "$file" || restore_failed=1
                    cp -a -- "$backup_dir/saved/$file" "$file" || restore_failed=1
                else
                    rm -f -- "$file" || restore_failed=1
                fi
            done < "$path_list"
        fi
        rm -rf -- "$backup_dir" || restore_failed=1
        if (( restore_failed )); then
            echo "Failed to fully restore translation/DNSSEC worktree files." >&2
            exit 1
        fi
        exit "$status"
    }
    trap restore_worktree EXIT
    while IFS= read -r -d "" file; do
        if [[ -e "$file" || -L "$file" ]]; then
            originally_present["$file"]=yes
            mkdir -p -- "$backup_dir/saved/$(dirname -- "$file")"
            cp -a -- "$file" "$backup_dir/saved/$file"
        fi
    done < "$path_list"
    snapshot_ready=1

    # Autotools reads the Web UI submodule before makerpms.sh can initialize it.
    git submodule update --init --recursive
    # Refresh configure before invoking it, including changes to server.m4.
    autoreconf -fi

    # make exports its configured CFLAGS instead of the environment value.
    # Refresh an existing configuration so stale flags cannot reach rpmbuild.
    if [[ -f Makefile ]]; then
        eval "configure_args=($(./config.status --config))"
        args=()
        for arg in "${configure_args[@]}"; do
            [[ $arg == CFLAGS=* ]] || args+=("$arg")
        done
        ./configure "${args[@]}" CFLAGS="$CFLAGS" \
            --without-ipatests --disable-pylint --without-jslint --disable-rpmlint
    fi

    export RPMBUILD_OPTS="--without ipatests --nocheck"
    ./makerpms.sh --without-ipatests \
        --disable-pylint --without-jslint --disable-rpmlint
'

printf '\n== Upgrading IPA and restarting services ==\n'
as_root bash -euo pipefail -c '
    mapfile -d "" -t built_rpms < <(
        find dist/rpms -maxdepth 1 -type f -name "*.rpm" \
            -newermt "@$1" -print0
    )
    rpms=()
    for file in "${built_rpms[@]}"; do
        name=$(rpm -qp --queryformat "%{NAME}" "$file")
        # Upgrade the installed components only, not debuginfo or HSM add-ons.
        if rpm -q --quiet "$name"; then
            rpms+=("$file")
        fi
    done
    if (( ${#rpms[@]} == 0 )); then
        echo "No freshly built RPMs matching installed IPA packages were found." >&2
        exit 1
    fi

    dnf --assumeyes upgrade "${rpms[@]}"
    # Do not report success if dnf skipped a build older than the installed IPA.
    for file in "${rpms[@]}"; do
        name=$(rpm -qp --queryformat "%{NAME}" "$file")
        expected=$(rpm -qp --queryformat "%{NEVRA}" "$file")
        installed=$(rpm -q --queryformat "%{NEVRA}" "$name")
        if [[ $installed != "$expected" ]]; then
            echo "Local RPM was not installed: $expected (installed: $installed). Downgrades are not automatic." >&2
            exit 1
        fi
    done
    ipactl restart
    ipactl status
    rpm -q freeipa-server
    printf "\nIPA is running: https://%s\n" "$(hostname -f)"
' bash "$built_after"
