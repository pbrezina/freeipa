#!/usr/bin/env python3
# Copyright (C) 2026 FreeIPA Contributors see COPYING for license
r"""DO NOT MERGE: manually verify workload identity issuance and SSH S4U2Self.

Run from the host without installing Python or IPA dependencies there:

    ./manual-workload-identity.sh --user admin
    ./manual-workload-identity.sh --user admin --trace
    ./manual-workload-identity.sh --cleanup

The host needs only Bash, Podman, and sudo when not running as root.
The launcher runs this script as root inside the container. Override
CONTAINER (default: ipa) and CONTAINER_SOURCE (default:
/shared/workspace/freeipa) to select the container and mounted checkout.
All paths, including --state-dir and --ssh-public-key, are container paths.

Alternatively, run as root INSIDE the IPA container, from this checkout:

    python3 manual-workload-identity.py --user admin

Prerequisites INSIDE the container: the running KDC must already have this
branch's KDB plugin; the IPA API server must support service attestation
keys. Python needs gssapi, cryptography, and this checkout's FreeIPA modules.
This script does not install code or restart services. It prompts for an
IPA administrator's password using kinit; it never changes the caller's
credential cache.

Setup is retained in a private state directory for subsequent runs. Each
directory owns one randomly named MCP test service and its keytab. Existing
keys are never rotated. --cleanup deletes that service and removes only an
SSH public-key registration added by this script, not pre-existing keys.

This tests TWO S4U2Self exchanges, not an actual SSH connection or S4U2Proxy.
The second exchange simulates SSH attesting the workload identity returned
by the first. It does not prove that SSH authenticated an incoming workload
identity ticket.
"""

import argparse
from contextlib import contextmanager, ExitStack
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory

import gssapi
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from ipalib import api, errors
from ipalib.workload_identity import acquire_kerberos_workload_identity
from ipalib.x509_attestation import (
    build_attestation_cert,
    get_principal_keytab_key,
)
from ipalib.x509_attestation.gss import GSS_KRB5_NT_X509_CERT
from ipaplatform.tasks import tasks
from ipapython.kerberos import Principal, parse_principal


def parse_args():
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--user", help="Existing local IPA user to impersonate")
    parser.add_argument("--admin", default="admin",
                        help="IPA administrator for setup (default: admin)")
    parser.add_argument(
        "--state-dir", type=Path,
        default=Path("/tmp/opencode/manual-workload-identity"),
        help="Private reusable setup (default: %(default)s)",
    )
    parser.add_argument(
        "--ssh-public-key", type=Path,
        default=Path("/etc/ssh/ssh_host_ecdsa_key.pub"),
        help="Existing SSH host public key (default: %(default)s)",
    )
    parser.add_argument("--cleanup", action="store_true",
                        help="Remove script-owned setup instead of testing")
    parser.add_argument("--trace", action="store_true",
                        help="Print MIT Kerberos tracing to stderr")
    args = parser.parse_args()
    if not args.cleanup and not args.user:
        parser.error("--user is required unless --cleanup is specified")
    return args


def run(*command):
    """Show commands without involving a shell or putting passwords in argv."""
    print("+", shlex.join(str(arg) for arg in command), flush=True)
    subprocess.run([str(arg) for arg in command], check=True)


@contextmanager
def use_ccache(name):
    previous = os.environ.get("KRB5CCNAME")
    os.environ["KRB5CCNAME"] = name
    try:
        yield
    finally:
        if previous is None:
            os.environ.pop("KRB5CCNAME", None)
        else:
            os.environ["KRB5CCNAME"] = previous


def save_state(directory, state):
    """Publish the small setup journal atomically, including after setup."""
    pending = directory / "state.json.new"
    pending.write_text(json.dumps(state, indent=2) + "\n")
    pending.replace(directory / "state.json")


def load_state(directory, cleanup):
    path = directory / "state.json"
    if path.exists():
        state = json.loads(path.read_text())
        expected = (
            rf"mcp-manual-[0-9a-f]{{8}}/{re.escape(api.env.host)}"
            rf"@{re.escape(api.env.realm)}"
        )
        if (not isinstance(state, dict)
                or state.get("host") != api.env.host
                or state.get("realm") != api.env.realm
                or not isinstance(state.get("service"), str)
                or not re.fullmatch(expected, state.get("service", ""))
                or not isinstance(state.get("ssh_key_added"), str)):
            raise RuntimeError("State does not describe this IPA environment")
        return state
    if cleanup:
        return None
    if any((directory / name).exists()
           for name in ("service.pub", "service.keytab")):
        raise RuntimeError("Key files exist without state.json; inspect them "
                           "before reusing this directory")
    state = {
        "host": api.env.host,
        "realm": api.env.realm,
        "service": (
            f"mcp-manual-{secrets.token_hex(4)}/"
            f"{api.env.host}@{api.env.realm}"
        ),
        "ssh_key_added": "",
    }
    save_state(directory, state)
    return state


def service_public_key(directory):
    path = directory / "service.pub"
    if not path.exists():
        # This is a binding identifier, not the attestation signing key.
        # Attestation signing keys are derived from the service keytab.
        public_key = ec.generate_private_key(ec.SECP256R1()).public_key()
        path.write_bytes(public_key.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ))
    public_key = serialization.load_pem_public_key(path.read_bytes())
    return public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def check_service_key(entry, directory):
    """A different registered key means this is not our reusable setup."""
    registered = entry.get("ipakrbserviceattestationkey", [])
    if not registered:
        return
    public_key = serialization.load_pem_public_key(
        (directory / "service.pub").read_bytes(),
    )
    public_der = public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    if list(registered) != [public_der]:
        raise RuntimeError("The test service has unexpected attestation keys; "
                           "refusing to modify or delete it")


def prepare_service(state, directory, temporary):
    principal = state["service"]
    public_der = service_public_key(directory)
    try:
        entry = api.Command.service_show(principal, all=True)["result"]
        check_service_key(entry, directory)
        print(f"Reusing service: {principal}")
    except errors.NotFound:
        print(f"Creating service: {principal}")
        entry = api.Command.service_add(principal, all=True)["result"]

    if not entry.get("ipakrbserviceattestationkey"):
        api.Command.service_add_attestation_key(
            principal, pubkeyfile=[str(directory / "service.pub")],
            service_type="workload_identity",
        )
        print("Registered workload_identity public key")
    elif "workload_identity" not in entry.get(
            "ipakrbserviceattestationtype", []):
        api.Command.service_mod(
            principal, addattr=[
                "ipaKrbServiceAttestationType=workload_identity",
            ],
        )
    print(f"Service public key: {directory / 'service.pub'} "
          f"({len(public_der)} bytes SPKI)")

    keytab = directory / "service.keytab"
    if keytab.exists():
        print(f"Reusing keytab: {keytab} (no key rotation)")
    else:
        if entry.get("has_keytab"):
            raise RuntimeError(
                "IPA has service keys but the local keytab is missing. "
                "Refusing to rotate keys; use --cleanup, then rerun."
            )
        pending = temporary / "new-service.keytab"
        run("ipa-getkeytab", "-s", api.env.server, "-p", principal,
            "-k", pending)
        pending.replace(keytab)


def prepare_ssh_key(state, directory, public_key_path):
    public_key = serialization.load_ssh_public_key(
        public_key_path.read_bytes(),
    )
    # Normalize away comments; compare key material, not the comment.
    key = public_key.public_bytes(
        serialization.Encoding.OpenSSH,
        serialization.PublicFormat.OpenSSH,
    ).decode()
    host = api.Command.host_show(state["host"], all=True)["result"]
    registered = {" ".join(value.split()[:2])
                  for value in host.get("ipasshpubkey", [])}
    if state["ssh_key_added"] and state["ssh_key_added"] != key:
        raise RuntimeError("SSH key changed since setup; use --cleanup first")
    if key not in registered:
        api.Command.host_mod(
            state["host"], addattr=[f"ipaSshPubKey={key}"],
        )
        state["ssh_key_added"] = key
        save_state(directory, state)
        print("Added SSH host public-key registration")
    else:
        print("Reusing registered SSH host public key")
    return public_key


def cleanup_setup(state, directory):
    try:
        entry = api.Command.service_show(
            state["service"], all=True,
        )["result"]
    except errors.NotFound:
        print("Test service is already absent")
    else:
        check_service_key(entry, directory)
        api.Command.service_del(state["service"])
        print(f"Deleted test service: {state['service']}")

    if state["ssh_key_added"]:
        host = api.Command.host_show(state["host"], all=True)["result"]
        # Delete the exact registered value, preserving every other key.
        key = state["ssh_key_added"]
        for value in host.get("ipasshpubkey", []):
            if " ".join(value.split()[:2]) == key:
                api.Command.host_mod(
                    state["host"], delattr=[f"ipaSshPubKey={value}"],
                )
        state["ssh_key_added"] = ""
        save_state(directory, state)
        print("Removed the SSH public-key registration added by this script")

    for name in ("service.keytab", "service.pub", "state.json"):
        (directory / name).unlink(missing_ok=True)
    print("Cleanup complete; the empty state directory/lock may be reused")


def print_credentials(creds, cache):
    print(f"Credential principal: {creds.name}")
    print(f"Credential lifetime:  {creds.lifetime} seconds")
    print(f"Credential usage:     {creds.usage}")
    print(f"Credential cache:     {cache}", flush=True)
    print("A cached issuer-service TGT is not a workload identity TGT.",
          flush=True)
    run("klist", "-e", "-f", "-c", cache)


def workload_exchange(state, directory, temporary, user, uid):
    print("\n=== 2. MCP: user -> workload identity via S4U2Self ===",
          flush=True)
    service_cache = f"FILE:{temporary / 'mcp.ccache'}"
    keytab = str(directory / "service.keytab")
    run("kinit", "-c", service_cache, "-k", "-t", keytab, state["service"])
    print(f"Issuing service: {state['service']}")
    print(f"Requested user:  {user}", flush=True)

    with use_ccache(service_cache):
        with acquire_kerberos_workload_identity(
            user, directory / "service.pub", keytab_path=keytab,
            oauth2_token="synthetic-manual-test-token",
            service_request_id="manual-workload-identity",
            metadata={"agent": "manual-workload-identity"},
        ) as identity:
            wi_princ = identity.principal
            with ExitStack() as resources:
                creds = gssapi.Credentials(
                    usage="initiate", mechs=[gssapi.MechType.kerberos],
                )
                resources.callback(gssapi.raw.release_cred, creds)
                print_credentials(creds, os.environ["KRB5CCNAME"])
                # Verify compatibility with the current name encoding.
                expected = (
                    rf"BOT-{uid}-[0-9A-Za-z]{{16}}"
                    rf"@{re.escape(state['realm'])}"
                )
                if (not re.fullmatch(expected, wi_princ)
                        or str(creds.name) != wi_princ):
                    raise RuntimeError(
                        f"Expected a workload identity for UID {uid}, "
                        f"got {wi_princ!r}. "
                        "Is the updated workload KDB handler installed?"
                    )
        if os.environ["KRB5CCNAME"] != service_cache:
            raise RuntimeError("The workload API did not restore the cache")
        print("Workload context exited; issuing service cache restored")
        run("klist", "-e", "-f", "-c", service_cache)
    return wi_princ


def ssh_exchange(state, temporary, wi_princ, host_public_key):
    print("\n=== 3. SSH: reacquire the same workload identity via S4U2Self ===",
          flush=True)
    principal = f"host/{state['host']}@{state['realm']}"
    service_cache = f"FILE:{temporary / 'ssh-service.ccache'}"
    wi_cache = f"FILE:{temporary / 'ssh-workload.ccache'}"
    keytab = "/etc/krb5.keytab"
    run("kinit", "-c", service_cache, "-k", "-t", keytab, principal)
    print(f"Issuing service: {principal}")
    print(f"Requested workload identity: {wi_princ}")
    print("Simulated SSH authentication method: gssapi", flush=True)

    entry = get_principal_keytab_key(
        principal, keytab_path=keytab,
        fips_mode=tasks.is_fips_enabled(),
    )
    cert_der = build_attestation_cert(
        user=wi_princ, auth_method="gssapi", session_id=os.urandom(32),
        host_pubkey=host_public_key, keytab_entry=entry,
    )
    cert = x509.load_der_x509_certificate(cert_der)
    print(f"Attestation issuer:  {cert.issuer.rfc4514_string()}")
    print(f"Attestation subject: {cert.subject.rfc4514_string()}")
    print(f"Attestation expires: {cert.not_valid_after_utc}")
    print(f"Signing key: kvno={entry.kvno}, enctype={entry.enctype}")

    # Deliberately use GSSAPI directly, without either acquisition helper.
    with use_ccache(service_cache), ExitStack() as resources:
        host_name = gssapi.Name(
            principal, name_type=gssapi.NameType.kerberos_principal,
        )
        host_creds = gssapi.Credentials(
            name=host_name, usage="both", mechs=[gssapi.MechType.kerberos],
            store={"ccache": service_cache, "keytab": keytab,
                   "client_keytab": keytab},
        )
        resources.callback(gssapi.raw.release_cred, host_creds)
        cert_name = gssapi.Name(cert_der, name_type=GSS_KRB5_NT_X509_CERT)
        acquired = gssapi.raw.acquire_cred_impersonate_name(
            host_creds, cert_name, lifetime=None,
            mechs=[gssapi.MechType.kerberos], usage="initiate",
        )
        wi_creds = gssapi.Credentials(base=acquired.creds)
        resources.callback(gssapi.raw.release_cred, wi_creds)
        wi_creds.store(
            {"ccache": wi_cache}, usage="initiate",
            mech=gssapi.MechType.kerberos, overwrite=True, set_default=False,
        )
        print_credentials(wi_creds, wi_cache)
        if str(wi_creds.name) != wi_princ:
            raise RuntimeError(
                "SSH changed the workload identity: "
                f"{wi_princ!r} -> {wi_creds.name!s}"
            )
        verify_ssh_ticket(wi_creds, host_creds, host_name, wi_princ)


def verify_ssh_ticket(wi_creds, host_creds, host_name, wi_princ):
    """Authenticate the returned ticket locally, without S4U2Proxy."""
    client = gssapi.SecurityContext(
        name=host_name, creds=wi_creds, usage="initiate",
        mech=gssapi.MechType.kerberos,
        flags=[gssapi.RequirementFlag.mutual_authentication],
    )
    server = gssapi.SecurityContext(creds=host_creds, usage="accept")
    token = client.step()
    # The first step emits AP-REQ, the server returns AP-REP.
    reply = server.step(token)
    if reply:
        client.step(reply)
    if not client.complete or not server.complete:
        raise RuntimeError("Loopback GSSAPI authentication did not complete")
    print(f"Authenticated ticket client: {server.initiator_name}")
    print(f"Authenticated ticket server: {server.target_name}")
    if str(server.initiator_name) != wi_princ:
        raise RuntimeError(
            "The actual SSH service ticket lost the workload identity name"
        )


def main():
    args = parse_args()
    if os.geteuid() != 0:
        raise RuntimeError("Run as root inside the IPA container")
    os.umask(0o077)
    if args.trace:
        os.environ["KRB5_TRACE"] = "/dev/stderr"

    api.bootstrap(context="cli", confdir="/etc/ipa", in_server=False)
    api.finalize()
    directory = args.state_dir.absolute()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = directory.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) & 0o077):
        raise RuntimeError(f"{directory} must be a private, root-owned "
                           "directory, not a symlink")

    # Prevent two runs from changing the same reusable setup concurrently.
    with (directory / ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        state = load_state(directory, args.cleanup)
        if state is None:
            print("Nothing to clean up")
            return
        with TemporaryDirectory(prefix="run-", dir=directory) as name:
            temporary = Path(name)
            admin_cache = f"FILE:{temporary / 'admin.ccache'}"
            print("=== 1. IPA environment setup ===")
            print(f"IPA host: {state['host']}; realm: {state['realm']}")
            print(f"Reusable setup: {directory}")
            print("Authenticate an IPA administrator for setup/cleanup:",
                  flush=True)
            admin = str(Principal(args.admin, realm=state["realm"]))
            run("kinit", "-c", admin_cache, admin)
            with use_ccache(admin_cache):
                api.Backend.rpcclient.connect()
                try:
                    if args.cleanup:
                        cleanup_setup(state, directory)
                        return
                    user = parse_principal(args.user)
                    if not user.is_user or user.realm not in (
                            None, state["realm"]):
                        raise RuntimeError("--user must be a local IPA user")
                    account = api.Command.user_show(user.username)["result"]
                    user = str(Principal(user.components, state["realm"]))
                    uid = int(account["uidnumber"][0])
                    prepare_service(state, directory, temporary)
                    host_public_key = prepare_ssh_key(
                        state, directory, args.ssh_public_key,
                    )
                finally:
                    api.Backend.rpcclient.disconnect()

            wi_princ = workload_exchange(
                state, directory, temporary, user, uid,
            )
            ssh_exchange(state, temporary, wi_princ, host_public_key)
            print(f"\nPASS: user -> {wi_princ} -> identical workload identity")
            print("Temporary credential caches will now be removed.")
            print("Reusable service/keytab retained; use --cleanup to remove.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("\nInterrupted; reusable setup retained for the next run.")
    except (RuntimeError, ValueError, OSError, errors.PublicError,
            subprocess.CalledProcessError, gssapi.exceptions.GSSError) as exc:
        sys.exit(f"\nFAIL: {exc}\nSetup is retained for inspection/retry; "
                 "use --trace for Kerberos diagnostics.")
