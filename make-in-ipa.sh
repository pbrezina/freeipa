#!/usr/bin/env bash
# Run on the host, not inside the container.
set -Eeuo pipefail

usage() {
    cat <<'EOF'
Usage: ./make-in-ipa.sh [--install-deps] [--reconfigure] [--clean]

Compile FreeIPA with parallel make, without building/installing RPMs or
restarting IPA. Tests, linting, and translations are skipped.
Subsequent runs reuse the build directory for incremental builds.
Autotools/configure run only when their inputs change, not on every commit.
CFLAGS combine RPM build flags with CFLAGS from the build user's ~/.bashrc.

The checkout (including uncommitted and non-ignored untracked files) is synced
to BUILD_DIR/src; configure and make run in BUILD_DIR/build. This also works
when the original checkout is already configured for an in-tree RPM build.

Options:
  --install-deps    Install build dependencies with dnf -y (first run, if needed)
  --reconfigure    Force autoreconf and configure to run again
  --clean          Run make clean before rebuilding (keep configuration)
  -h, --help       Show this help

Environment overrides:
  CONTAINER         Container name (default: ipa)
  CONTAINER_SOURCE  Mounted checkout (default: /shared/workspace/freeipa)
  BUILD_USER        Container user for building (default: ci)
  BUILD_DIR         Dedicated container directory (default: /var/tmp/freeipa-make-build)
  JOBS              Parallel make jobs (default: nproc inside the container)

Build dependencies must already be installed unless --install-deps is used.
No configured IPA server is required. BUILD_DIR must be outside the checkout.
EOF
}

install_deps=0
reconfigure=0
clean=0
for arg in "$@"; do
    case "$arg" in
        --install-deps) install_deps=1 ;;
        --reconfigure) reconfigure=1 ;;
        --clean) clean=1 ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
done

container=${CONTAINER:-ipa}
source_dir=${CONTAINER_SOURCE:-/shared/workspace/freeipa}
build_user=${BUILD_USER:-ci}
build_dir=${BUILD_DIR:-/var/tmp/freeipa-make-build}
jobs=${JOBS:-}
if [[ -n $jobs && ! $jobs =~ ^[1-9][0-9]*$ ]]; then
    echo 'JOBS must be a positive integer.' >&2
    exit 2
fi

podman=(podman)
if (( EUID != 0 )); then
    podman=(sudo podman)
fi

trap 'printf "\nFailed at line %s; build files are retained for inspection.\n" "$LINENO" >&2' ERR

printf 'Target: %s:%s (build user: %s)\n' "$container" "$source_dir" "$build_user"
printf 'Build tree: %s\n' "$build_dir"

if (( install_deps )); then
    "${podman[@]}" exec --user root --workdir "$source_dir" "$container" \
        dnf --assumeyes --setopt=install_weak_deps=False \
        builddep --without ipatests --spec freeipa.spec.in
    "${podman[@]}" exec --user root "$container" dnf --assumeyes install rsync
fi

"${podman[@]}" exec --interactive --user "$build_user" \
    --workdir "$source_dir" "$container" bash -s -- \
    "$build_dir" "$reconfigure" "$jobs" "$clean" <<'BUILD'
# Load interactive customizations before enabling strict shell options.
source ~/.bashrc || exit
shopt -s expand_aliases
set -Eeuo pipefail
trap 'printf "\nContainer build failed at line %s.\n" "$LINENO" >&2' ERR

root=$(realpath -m -- "$1")
reconfigure=$2
jobs=${3:-$(nproc)}
clean=$4
checkout=$(pwd -P)
if [[ $root == "$checkout" || $root == "$checkout/"* ||
      $checkout == "$root/"* || $root == / || $root =~ [[:space:]] ]]; then
    echo 'BUILD_DIR must be outside the checkout and contain no whitespace.' >&2
    exit 1
fi
for tool in git rsync python3 autoreconf make rpm; do
    command -v "$tool" >/dev/null
done
test -f configure.ac
git rev-parse --show-toplevel >/dev/null

mkdir -p -- "$root"
if [[ ! -f $root/.make-in-ipa && -n $(ls -A -- "$root") ]]; then
    echo "Refusing to use a nonempty directory not created by this script: $root" >&2
    exit 1
fi
touch "$root/.make-in-ipa"
snapshot=$root/src
build=$root/build
mkdir -p -- "$snapshot" "$build"

printf '\n== Syncing sources ==\n'
# Copy working-tree contents, not git archive/HEAD. Keep generated files out
# and remove sources deleted since the previous run. Compare contents rather
# than mtimes, and do not retouch identical files after a checkout or rebase.
# The manifest lets us remove only formerly synced files, not build outputs.
bootstrap_key=$(python3 - "$root" <<'PY'
import hashlib
import os
from pathlib import Path
import subprocess
import sys

root = Path(sys.argv[1])
snapshot = root / "src"
manifest = root / "sources"
tracked = subprocess.check_output(["git", "ls-files", "--recurse-submodules", "-z"])
untracked = subprocess.check_output(
    ["git", "ls-files", "--others", "--exclude-standard", "-z"]
)
files = sorted({name for name in (tracked + untracked).split(b"\0")
                if name and (os.path.isfile(name) or os.path.islink(name))})
previous = set(manifest.read_bytes().split(b"\0")) if manifest.exists() else set()
for name in previous - set(files) - {b""}:
    (snapshot / os.fsdecode(name)).unlink(missing_ok=True)
listing = b"\0".join(files) + b"\0"
subprocess.run(
    ["rsync", "-a", "--checksum", "--no-times", "--omit-dir-times", "--from0",
     "--files-from=-", "./", str(snapshot) + "/"],
    input=listing, check=True,
)
manifest.write_bytes(listing)

# A different commit alone does not require regenerating the build system.
digest = hashlib.sha256()
for name in files:
    if name.endswith((b".am", b".ac", b".m4")):
        digest.update(name + b"\0" + Path(os.fsdecode(name)).read_bytes())
print(digest.hexdigest())
PY
)
# VERSION.m4 needs Git metadata to determine the snapshot version.
ln -sfn -- "$(git rev-parse --absolute-git-dir)" "$snapshot/.git"

rpm_cflags=$(rpm --eval '%{build_cflags}')
# Keep RPM optimization and fortification together, even with local debug flags.
export CFLAGS="$CFLAGS $rpm_cflags"
export LDFLAGS
LDFLAGS=$(rpm --eval '%{build_ldflags}')
printf 'CFLAGS=%s\n' "$CFLAGS"

if (( reconfigure )) || [[ ! -x $snapshot/configure ||
    $(cat "$root/bootstrap-key" 2>/dev/null || true) != "$bootstrap_key" ]]; then
    printf '\n== Regenerating autotools ==\n'
    (cd "$snapshot" && autoreconf -fi)
    printf '%s\n' "$bootstrap_key" > "$root/bootstrap-key"
    reconfigure=1
fi

configure_args=(--without-ipatests --disable-pylint --without-jslint
    --disable-rpmlint --disable-i18ntests --disable-nls)
config_key=$(printf '%s\0' "$bootstrap_key" "$CFLAGS" "$LDFLAGS" \
    "${configure_args[@]}" | sha256sum)
cd "$build"
if (( reconfigure )) || [[ ! -f Makefile ||
    $(cat "$root/config-key" 2>/dev/null || true) != "$config_key" ]]; then
    printf '\n== Configuring out-of-tree build ==\n'
    "$snapshot/configure" "${configure_args[@]}"
    printf '%s\n' "$config_key" > "$root/config-key"
fi

# Compatibility for rules that assume an in-tree build. These links and
# directories exist only in our private snapshot/build, never in the checkout.
ln -sfn -- "$build/ipasetup.py" "$snapshot/ipasetup.py"
ln -sfn -- "$snapshot/install/ui/less" "$build/install/ui/less"
mkdir -p install/oddjob/etc/oddjobd.conf.d
for dir in selinux selinux/nfast selinux/luna; do
    for file in "$snapshot/$dir/"*.te "$snapshot/$dir/"*.if "$snapshot/$dir/"*.fc; do
        [[ -f $file ]] || continue
        ln -sfn -- "$file" "$build/$dir/$(basename -- "$file")"
    done
done

if (( clean )); then
    printf '\n== Cleaning build ==\n'
    # This helper does not build documentation or install Sphinx.
    make clean SPHINXBUILD=true
fi

printf '\n== Building with %s jobs ==\n' "$jobs"
make -j"$jobs"
printf '\nCompile build succeeded: %s\nNo RPMs were built or installed; IPA was not restarted.\n' "$build"
BUILD
