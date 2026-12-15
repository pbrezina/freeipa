# Copyright (C) 2026 FreeIPA Contributors see COPYING for license
"""
Integration tests for ipalib.x509_attestation with AD trust (OIDC schema).

Tests the S4U2Self X.509 attestation flow with service_type="oidc" against
both IPA users and AD trust users.  Verifies that the IPA KDB plugin
(ipa_kdb_s4u_x509) accepts the attestation certificate and issues a Kerberos
service ticket via S4U2Self / PA-FOR-X509-USER.

Topology
--------
  master  — IPA server with AD trust, ipa-kdb-s4u-x509 KDB plugin loaded
  ad      — Active Directory domain controller
  client  — not used (topology='line' still needs 1 client in BaseTestTrust)

Required packages on master
---------------------------
  python3-cryptography, python3-gssapi (both available on IPA servers)
"""

from __future__ import absolute_import

import textwrap
from contextlib import ExitStack

import pytest

from ipatests.test_integration.test_trust import BaseTestTrust
from ipatests.pytest_ipa.integration import tasks
from ipapython.ipautil import ipa_generate_password

# ---------------------------------------------------------------------------
# Helper Python scripts deployed to the IPA master
# ---------------------------------------------------------------------------

# Generates an EC P-256 attestation key pair, writes the private key to
# argv[1], and prints the base64-encoded DER public-key SPKI to stdout.
_KEYGEN_SCRIPT = textwrap.dedent("""\
    #!/usr/bin/python3
    # argv[1]: private key path (PKCS#8 PEM)
    # argv[2]: public key path (SubjectPublicKeyInfo PEM)
    import sys
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import serialization

    key_path, pub_path = sys.argv[1], sys.argv[2]
    key = ec.generate_private_key(ec.SECP256R1())
    with open(key_path, 'wb') as f:
        f.write(key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ))
    with open(pub_path, 'wb') as f:
        f.write(key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ))
""")

# Loopback GSSAPI exchange helper: accepts the S4U token with the service
# keytab and retrieves "auth-indicators" via gss_get_name_attribute().
# Returns (sorted_indicators, context_lifetime_secs) so callers can assert
# both indicator presence and KDC-enforced ticket-policy limits.
# Included verbatim into each test script (OIDC via concatenation,
# SSH/generic via f-string interpolation).
_INDICATORS_HELPER = textwrap.dedent("""\

    def _get_indicators(creds, service_principal, keytab_path):
        # Loopback GSSAPI exchange: init with S4U creds, accept with keytab.
        # Returns (sorted_auth_indicators, context_lifetime_secs).
        # context_lifetime reflects the KDC-enforced ticket lifetime so
        # callers can assert per-indicator krbtpolicy limits.
        import gssapi
        import gssapi.raw as gss_raw
        AUTH_IND_ATTR = b"auth-indicators"
        target = gssapi.Name(
            service_principal,
            name_type=gssapi.NameType.kerberos_principal,
        )
        acc_creds = gssapi.Credentials(
            name=target,
            usage='accept',
            mechs=[gssapi.MechType.kerberos],
            store={'keytab': keytab_path},
        )
        init_ctx = gssapi.SecurityContext(
            name=target,
            creds=creds,
            usage='initiate',
            mech=gssapi.MechType.kerberos,
        )
        token = init_ctx.step()
        acc_ctx = gssapi.SecurityContext(usage='accept', creds=acc_creds)
        acc_ctx.step(token)
        src = acc_ctx.initiator_name
        lifetime = acc_ctx.lifetime   # remaining seconds; reflects KDC policy
        try:
            res = gss_raw.get_name_attribute(src, AUTH_IND_ATTR)
            return sorted(v.decode('utf-8') for v in res.values), lifetime
        except Exception:
            return [], lifetime
""")

# Builds an OIDC attestation certificate for a given user, performs
# S4U2Self via gssapi, and prints the impersonated principal name followed
# by sorted "indicators:" and "lifetime:" lines for per-test assertion.
#
# argv: username realm hostname service_principal keytab_path attest_key_path
_S4U_OIDC_SCRIPT = textwrap.dedent("""\
    #!/usr/bin/python3
    import hashlib
    import sys
    from cryptography.hazmat.primitives import serialization
    from ipalib.x509_attestation import (
        get_principal_keytab_key,
        build_oidc_attestation_cert,
        acquire_s4u_creds,
    )

    username, realm, hostname, service_principal = sys.argv[1:5]
    keytab_path, attest_key_path = sys.argv[5:7]

    with open(attest_key_path, 'rb') as f:
        attest_key = serialization.load_pem_private_key(
            f.read(), password=None)
    host_pubkey = attest_key.public_key()

    # The supplied service principal is in the IPA realm, even when the
    # user belongs to a trusted AD realm.
    keytab_entry = get_principal_keytab_key(
        service_principal, keytab_path=keytab_path)

    # Simulate an OIDC token exchange: the real caller would use the actual
    # access token issued by the IdP.  For testing purposes a fixed dummy
    # token is used so that the certificate content is deterministic.
    dummy_token = f'{username}@{realm}:test_oidc_token'.encode()
    cert_der = build_oidc_attestation_cert(
        user=username,
        realm=realm,
        issuer=f'https://{hostname}',
        access_token_hash=hashlib.sha256(dummy_token).digest(),
        host_pubkey=host_pubkey,
        keytab_entry=keytab_entry,
        amr=['pwd', 'otp'],
    )

    service_principal = keytab_entry.principal
    creds = acquire_s4u_creds(
        cert_der=cert_der,
        host_principal=service_principal,
        keytab_path=keytab_path,
    )
""") + _INDICATORS_HELPER + textwrap.dedent("""\
    inds, lt = _get_indicators(creds, service_principal, keytab_path)
    print(str(creds.name))
    print('indicators:' + ','.join(inds))
    print('lifetime:' + str(lt))
""")


class TestTrustS4UX509Oidc(BaseTestTrust):
    """
    S4U2Self X.509 attestation with OIDC schema against AD trust.

    Simulates an OIDC provider running on the IPA master that:
      1. Holds the host Kerberos keytab (/etc/krb5.keytab or a service copy).
      2. Has a registered EC attestation public key
         (ipaKrbServiceAttestationKey on the host service LDAP entry).
      3. Calls ipalib.x509_attestation.build_service_attestation_cert() to
         build an OIDC attestation X.509 certificate after a user login.
      4. Calls ipalib.x509_attestation.acquire_s4u_creds() to exchange the
         certificate for a Kerberos service ticket via S4U2Self.

    The IPA KDB plugin (ipa_kdb_s4u_x509) validates the certificate by:
      - Verifying the id-ce-kerberosServiceIssuerBinding signature against
        the registered ipaKrbServiceAttestationKey.
      - Confirming the enctype and kvno match the current host keytab entry.
      - Resolving the PKINIT SAN to the target Kerberos principal (IPA user
        or AD trust user via referral).
    """

    topology = 'line'
    num_ad_treedomains = 0
    num_ad_domains = 1
    num_ad_subdomains = 0
    num_clients = 0

    ipa_test_user = 'oidcattestu'
    ipa_test_password = None

    # Paths used on the IPA master
    attest_key_path = '/etc/ipa/s4u_x509_attest.key'    # private key
    attest_pubkey_path = '/etc/ipa/s4u_x509_attest.pub'  # public key PEM SPKI
    keygen_script_path = '/etc/ipa/s4u_x509_keygen.py'
    attest_script_path = '/etc/ipa/s4u_x509_run.py'
    keytab_path = '/etc/ipa/s4u_x509_host.keytab'

    @classmethod
    def install(cls, mh):
        """Set up AD trust, attestation key, host keytab, and IPA test user."""
        super().install(mh)
        tasks.install_adtrust(cls.master)
        tasks.configure_dns_for_trust(cls.master, cls.ad)
        tasks.sync_time(cls.master, cls.ad)
        tasks.establish_trust_with_ad(
            cls.master, cls.ad_domain,
            extra_args=['--range-type', 'ipa-ad-trust'])

        hostname = cls.master.hostname

        # Create IPA user that will be impersonated via OIDC attestation.
        cls.ipa_test_password = ipa_generate_password()
        tasks.create_active_user(
            cls.master, cls.ipa_test_user,
            password=cls.ipa_test_password,
            first='Oidc', last='Attest',
        )

        # Deploy helper scripts to the master.
        cls.master.put_file_contents(cls.keygen_script_path, _KEYGEN_SCRIPT)
        cls.master.put_file_contents(cls.attest_script_path, _S4U_OIDC_SCRIPT)
        cls.master.run_command(
            ['chmod', '700', cls.keygen_script_path, cls.attest_script_path]
        )

        # Generate EC P-256 key pair: private key to attest_key_path,
        # public key (PEM SPKI) to attest_pubkey_path.
        cls.master.run_command([
            'python3', cls.keygen_script_path,
            cls.attest_key_path, cls.attest_pubkey_path,
        ])

        # Register the attestation public key on the host service LDAP entry.
        # The IPA KDB s4u_x509 plugin reads ipaKrbServiceAttestationKey to
        # validate the host_pubkey embedded in the attestation certificate.
        # Also register 'pam' as an allowed attestation type so the generic
        # handler tests can use it without a dedicated handler entry.
        tasks.kinit_admin(cls.master)
        service_name = f'service/{hostname}'
        cls.master.run_command([
            'ipa', 'service-add', service_name
        ])
        cls.master.run_command([
            'ipa', 'service-add-attestation-key', service_name,
            '--pubkey', cls.attest_pubkey_path,
            '--type', 'pam',
        ])

        # Retrieve the host keytab; restrict permissions so the scripts can
        # read it without a full root context.
        cls.master.run_command([
            'ipa-getkeytab',
            '-s', cls.master.hostname,
            '-k', cls.keytab_path,
            '-p', service_name,
        ])
        cls.master.run_command(['chmod', '600', cls.keytab_path])

        tasks.clear_sssd_cache(cls.master)
        tasks.wait_for_sssd_domain_status_online(cls.master)

    @staticmethod
    def _parse_indicators(stdout_text):
        """Parse the 'indicators:' line from script stdout."""
        for line in stdout_text.splitlines():
            if line.startswith('indicators:'):
                val = line[len('indicators:'):].strip()
                return sorted(val.split(',')) if val else []
        return []

    @staticmethod
    def _parse_lifetime(stdout_text):
        """Parse the 'lifetime:N' line; return remaining seconds or None."""
        for line in stdout_text.splitlines():
            if line.startswith('lifetime:'):
                return int(line[len('lifetime:'):].strip())
        return None

    def _acquire_s4u_oidc(self, username, realm):
        """
        Run the S4U2Self attestation script on the master.

        Invokes _S4U_OIDC_SCRIPT with the supplied username and realm.
        Returns the run_command result; raises RemoteCommandError on failure.
        """
        return self.master.run_command([
            'python3', self.attest_script_path,
            username,
            realm,
            self.master.hostname,
            f'service/{self.master.hostname}@{self.master.domain.realm}',
            self.keytab_path,
            self.attest_key_path,
        ])

    def test_oidc_attestation_ipa_user(self):
        """
        S4U2Self OIDC attestation succeeds for an IPA user.

        Simulates an OIDC provider attesting a completed login by an IPA
        user and acquiring a Kerberos service ticket via S4U2Self.  Verifies
        that the IPA KDB plugin accepts the attestation certificate and
        issues a ticket in the impersonated user's name, and that auth
        indicators oidc-authn:pwd and oidc-authn:otp are present.
        """
        realm = self.master.domain.realm
        result = self._acquire_s4u_oidc(self.ipa_test_user, realm)
        assert self.ipa_test_user in result.stdout_text, (
            f"Expected {self.ipa_test_user!r} in S4U2Self credential "
            f"name; got: {result.stdout_text!r}"
        )
        indicators = self._parse_indicators(result.stdout_text)
        assert 'oidc-authn:otp' in indicators, (
            f"Expected 'oidc-authn:otp' in indicators; got {indicators!r}"
        )
        assert 'oidc-authn:pwd' in indicators, (
            f"Expected 'oidc-authn:pwd' in indicators; got {indicators!r}"
        )

    def test_oidc_attestation_ad_user(self):
        """
        IPA KDB issues a thin referral for an OIDC-attested AD trust user.

        The attestation certificate carries the AD user's Kerberos principal
        in the PKINIT SAN.  The IPA KDB plugin cannot resolve the user locally
        so it returns a thin @AD-REALM referral entry during MIT Kerberos'
        AS-REQ realm-discovery phase (KRB5_KDB_FLAG_REFERRAL_OK set).

        MIT Kerberos follows the cross-realm referral to the AD DC to complete
        the S4U2Self (PA-FOR-X509-USER, supported by AD DC).  The AD DC will
        reject the request with 'Client not found in Kerberos database' because
        it cannot map the FreeIPA-custom attestation certificate format (which
        carries a PKINIT OtherName SAN, not a Microsoft UPN OtherName) to an
        AD user account.  This is the expected outcome: the AD DC rejection
        proves the IPA KDB thin referral worked and MIT Kerberos reached the
        AD DC, rather than failing inside IPA.
        """
        # aduser is "nonposixuser@<ad_domain>" — split to get components.
        ad_username = self.aduser.split('@', maxsplit=1)[0]   # "nonposixuser"
        ad_realm = self.ad_domain.upper()          # "AD.DOMAIN"

        result = self.master.run_command([
            'python3', self.attest_script_path,
            ad_username, ad_realm,
            self.master.hostname,
            self.keytab_path, self.attest_key_path,
        ], raiseonerr=False)

        if result.returncode == 0:
            # Unexpected success: AD DC accepted the cert mapping.
            assert ad_username in result.stdout_text, (
                f"Expected {ad_username!r} in S4U2Self credential "
                f"name; got: {result.stdout_text!r}"
            )
            indicators = self._parse_indicators(result.stdout_text)
            assert indicators == [], (
                f"Expected no auth indicators for AD user OIDC; "
                f"got {indicators!r}"
            )
        else:
            # Expected: AD DC rejected because the FreeIPA attestation cert
            # format is not recognized for cert-to-user mapping in AD.
            # 'Client not found in Kerberos database' from the AD DC confirms
            # the IPA KDB thin referral was followed successfully.
            combined = result.stdout_text + result.stderr_text
            assert 'Client not found in Kerberos database' in combined, (
                f"Expected AD DC rejection ('Client not found in Kerberos "
                f"database'); got unexpected error:\n{combined[:600]}"
            )

    def _acquire_s4u_ssh(self, username, user_realm, *, raiseonerr=True):
        """
        Perform SSH password-auth S4U2Self attestation on the master.

        Uses /etc/ssh/ssh_host_ecdsa_key.pub as host_pubkey (registered in the
        host's ipasshpubkey LDAP attribute) and /etc/krb5.keytab for the host
        service principal.  The Kerberos host realm is always the IPA realm;
        user_realm may differ (e.g. a trusted AD realm).
        """
        hostname = self.master.hostname
        ipa_realm = self.master.domain.realm

        _svc = f'host/{hostname}@{ipa_realm}'
        ssh_script = textwrap.dedent(f"""\
            import os
            from cryptography.hazmat.primitives.serialization import (
                load_ssh_public_key,
            )
            from ipalib.x509_attestation import (
                get_principal_keytab_key,
                build_attestation_cert,
                acquire_s4u_creds,
            )

            with open('/etc/ssh/ssh_host_ecdsa_key.pub', 'rb') as f:
                host_pubkey = load_ssh_public_key(f.read())

            keytab_entry = get_principal_keytab_key({_svc!r})
            cert_der = build_attestation_cert(
                user={username!r},
                realm={user_realm!r},
                auth_method='password',
                session_id=os.urandom(32),
                host_pubkey=host_pubkey,
                keytab_entry=keytab_entry,
            )
            creds = acquire_s4u_creds(
                cert_der=cert_der,
                host_principal={_svc!r},
                keytab_path='/etc/krb5.keytab',
            )
        """) + _INDICATORS_HELPER + textwrap.dedent(f"""\
            inds, lt = _get_indicators(creds, {_svc!r}, '/etc/krb5.keytab')
            print(str(creds.name))
            print('indicators:' + ','.join(inds))
            print('lifetime:' + str(lt))
        """)
        return self.master.run_command(
            ['python3', '-c', ssh_script], raiseonerr=raiseonerr)

    def _acquire_s4u_generic(self, username, user_realm, *, raiseonerr=True):
        """
        Perform generic (PAM) S4U2Self attestation on the master.

        Uses the registered EC attestation key (attest_key_path) as
        host_pubkey and the service keytab (keytab_path).  The service
        principal is in the IPA realm.  service_type='pam' must be
        registered in ipaKrbServiceAttestationType on the service LDAP entry
        (done in install() via --type pam).
        """
        hostname = self.master.hostname
        service_principal = f'service/{hostname}@{self.master.domain.realm}'
        keytab_path = self.keytab_path
        attest_key_path = self.attest_key_path

        script = textwrap.dedent(f"""\
            from cryptography.hazmat.primitives import serialization
            from ipalib.x509_attestation import (
                get_principal_keytab_key,
                build_service_attestation_cert,
                acquire_s4u_creds,
            )

            with open({attest_key_path!r}, 'rb') as f:
                attest_key = serialization.load_pem_private_key(
                    f.read(), password=None)
            host_pubkey = attest_key.public_key()

            keytab_entry = get_principal_keytab_key(
                {service_principal!r},
                keytab_path={keytab_path!r},
            )
            cert_der = build_service_attestation_cert(
                user={username!r},
                realm={user_realm!r},
                service_type='pam',
                host_pubkey=host_pubkey,
                keytab_entry=keytab_entry,
            )
            creds = acquire_s4u_creds(
                cert_der=cert_der,
                host_principal=keytab_entry.principal,
                keytab_path={keytab_path!r},
            )
            _svc_princ = keytab_entry.principal
            _ktpath = {keytab_path!r}
        """) + _INDICATORS_HELPER + textwrap.dedent("""\
            inds, lt = _get_indicators(creds, _svc_princ, _ktpath)
            print(str(creds.name))
            print('indicators:' + ','.join(inds))
            print('lifetime:' + str(lt))
        """)
        return self.master.run_command(
            ['python3', '-c', script], raiseonerr=raiseonerr)

    def test_ordinary_bot_prefix(self):
        """A BOT- prefix alone must not intercept ordinary AS or SSH lookup."""
        user = 'bot-wiordinary'
        password = ipa_generate_password()

        tasks.kinit_admin(self.master)
        tasks.create_active_user(
            self.master, user, password=password,
            first='Ordinary', last='Prefix',
        )

        try:
            script = textwrap.dedent(f"""\
                import subprocess
                import sys
                from tempfile import TemporaryDirectory
                with TemporaryDirectory(prefix='ipa-wi-ordinary-') as path:
                    cache = 'FILE:' + path + '/user'
                    subprocess.run([
                        'kinit', '-C', '-c', cache,
                        {user.upper()!r} + '@' + {self.master.domain.realm!r},
                    ], input=sys.stdin.read(), text=True, check=True)
                    subprocess.run(['klist', '-c', cache], check=True)
            """)

            self.master.run_command(
                ['python3', '-c', script], stdin_text=password + '\n',
            )

            result = self._acquire_s4u_ssh(
                user.upper(), self.master.domain.realm,
            )

            assert user in result.stdout_text.lower()
        finally:
            tasks.kinit_admin(self.master)
            self.master.run_command(['ipa', 'user-del', user])

    def test_ssh_attestation_ipa_user(self):
        """
        S4U2Self SSH attestation with auth_method='password' succeeds.

        Simulates an SSH server attesting a password-authenticated login.
        All host SSH keys are registered automatically in the host's LDAP
        entry (ipasshpubkey).  ECDSA P-256 is selected because it is accepted
        in both FIPS and non-FIPS mode; Ed25519 would be rejected by the KDB
        plugin in FIPS mode.  An ephemeral subject key is used (password auth
        does not carry the user's public key).  Verifies that the IPA KDB
        plugin accepts the certificate, resolves the user, and issues a ticket.
        """
        realm = self.master.domain.realm
        result = self._acquire_s4u_ssh(self.ipa_test_user, realm)
        assert self.ipa_test_user in result.stdout_text, (
            f"Expected {self.ipa_test_user!r} in S4U2Self credential name "
            f"via SSH attestation; got: {result.stdout_text!r}"
        )
        indicators = self._parse_indicators(result.stdout_text)
        assert 'ssh-authn:password' in indicators, (
            f"Expected 'ssh-authn:password' in indicators; got {indicators!r}"
        )

    @pytest.mark.parametrize('restricted', [False, True])
    def test_workload_identity_ssh_reuse(self, restricted):
        """Delegate a workload identity to SSH, then reacquire it unchanged."""
        hostname = self.master.hostname
        realm = self.master.domain.realm
        service = f'mcp-workload-test/{hostname}'
        keytab = '/etc/ipa/s4u_x509_workload_identity.keytab'
        rule = 's4u-workload-test'
        target = 's4u-workload-test-target'
        denied_user = 'wiunlisted'
        group_dn = (
            f'cn={rule}-users,cn=s4u2proxy,cn=etc,'
            f'{self.master.domain.basedn}'
        )

        def remove(*args):
            tasks.kinit_admin(self.master)
            self.master.run_command(['ipa', *args], raiseonerr=False)

        def remove_group():
            tasks.kinit_admin(self.master)
            self.master.run_command([
                'ldapdelete', '-Y', 'GSSAPI', '-H', f'ldap://{hostname}',
                group_dn,
            ], raiseonerr=False)

        tasks.kinit_admin(self.master)

        with ExitStack() as cleanup:
            if restricted:
                tasks.create_active_user(
                    self.master, denied_user, password=ipa_generate_password(),
                    first='Unlisted', last='Workload',
                )
                cleanup.callback(remove, 'user-del', denied_user)
                # create_active_user() destroys all credential caches.
                tasks.kinit_admin(self.master)
                self.master.run_command([
                    'ldapadd', '-Y', 'GSSAPI', '-H', f'ldap://{hostname}',
                ], stdin_text=textwrap.dedent(f"""\
                    dn: {group_dn}
                    objectClass: top
                    objectClass: nsContainer
                    objectClass: groupOfPrincipals
                    cn: {rule}-users
                    memberPrincipal: {self.ipa_test_user}@{realm}
                """))
                cleanup.callback(remove_group)

            self.master.run_command(['ipa', 'service-add', service])
            cleanup.callback(remove, 'service-del', service)

            self.master.run_command([
                'ipa', 'service-mod', service,
                '--ok-to-auth-as-delegate=true',
            ])
            self.master.run_command([
                'ipa', 'service-add-attestation-key', service,
                '--pubkey', self.attest_pubkey_path,
                '--type', 'workload_identity',
            ])

            cleanup.callback(
                self.master.run_command, ['rm', '-f', keytab],
                raiseonerr=False,
            )
            self.master.run_command([
                'ipa-getkeytab', '-s', hostname, '-k', keytab, '-p', service,
            ])

            self.master.run_command([
                'ipa', 'servicedelegationtarget-add', target,
            ])
            cleanup.callback(remove, 'servicedelegationtarget-del', target)

            rule_args = ['ipa', 'servicedelegationrule-add', rule]
            if restricted:
                rule_args.append(f'--setattr=ipaAllowToImpersonate={group_dn}')
            self.master.run_command(rule_args)
            cleanup.callback(remove, 'servicedelegationrule-del', rule)

            self.master.run_command([
                'ipa', 'servicedelegationrule-add-member', rule,
                f'--principals={service}',
            ])
            self.master.run_command([
                'ipa', 'servicedelegationtarget-add-member', target,
                f'--principals=host/{hostname}',
            ])
            self.master.run_command([
                'ipa', 'servicedelegationrule-add-target', rule,
                f'--servicedelegationtargets={target}',
            ])

            script = textwrap.dedent(f"""\
                import os
                import re
                import subprocess
                import sys
                from pathlib import Path
                from tempfile import TemporaryDirectory
                import gssapi
                from cryptography.hazmat.primitives.serialization import (
                    load_ssh_public_key,
                )
                from ipalib.workload_identity import (
                    acquire_kerberos_workload_identity,
                )
                from ipalib.x509_attestation import (
                    acquire_s4u_creds, build_attestation_cert,
                    get_principal_keytab_key,
                )

                host = 'host/' + {hostname!r} + '@' + {realm!r}
                host_name = gssapi.Name(
                    host, name_type=gssapi.NameType.kerberos_principal,
                )
                acceptor = gssapi.Credentials(
                    name=host_name, usage='accept',
                    store={{'keytab': '/etc/krb5.keytab'}},
                )

                def accept(token):
                    context = gssapi.SecurityContext(
                        creds=acceptor, usage='accept',
                    )
                    context.step(token)
                    return str(context.initiator_name)

                with TemporaryDirectory(prefix='ipa-workload-') as directory:
                    service_cache = 'FILE:' + directory + '/service'
                    os.environ['KRB5CCNAME'] = service_cache
                    subprocess.run([
                        'kinit', '-f', '-k', '-t', {keytab!r},
                        {service!r} + '@' + {realm!r},
                    ], check=True)
                    if {restricted!r}:
                        # The same restricted rule permits ordinary Alice.
                        subprocess.run([
                            'kvno', '-U', {self.ipa_test_user!r}, '-P', host,
                        ], check=True)
                    with acquire_kerberos_workload_identity(
                        {self.ipa_test_user!r} + '@' + {realm!r},
                        {self.attest_pubkey_path!r}, keytab_path={keytab!r},
                        oauth2_token='synthetic-integration-token',
                        service_request_id='workload-integration-test',
                        metadata={{'agent': 'workload-integration-test'}},
                    ) as identity:
                        wi_princ = identity.principal
                        name, wi_realm = wi_princ.rsplit('@', 1)
                        # Verify compatibility with the current name encoding.
                        assert re.fullmatch(
                            r'BOT-[1-9][0-9]*-[0-9a-zA-Z]{{16}}', name,
                        )
                        assert len(name) <= 32 and wi_realm == {realm!r}
                        creds = gssapi.Credentials(usage='initiate')
                        proxy = gssapi.SecurityContext(
                            name=host_name, creds=creds, usage='initiate',
                            mech=gssapi.MechType.kerberos,
                        )
                        incoming = accept(proxy.step())
                        assert incoming == wi_princ
                    assert os.environ['KRB5CCNAME'] == service_cache

                    if {restricted!r}:
                        # Fresh service and workload caches force a new TGS.
                        os.environ['KRB5CCNAME'] = (
                            'FILE:' + directory + '/unlisted-service'
                        )
                        subprocess.run([
                            'kinit', '-f', '-k', '-t', {keytab!r},
                            {service!r} + '@' + {realm!r},
                        ], check=True)
                        with acquire_kerberos_workload_identity(
                            {denied_user!r} + '@' + {realm!r},
                            {self.attest_pubkey_path!r},
                            keytab_path={keytab!r},
                            oauth2_token='synthetic-integration-token',
                            service_request_id='workload-denied-user',
                        ):
                            denied_context = gssapi.SecurityContext(
                                name=host_name, usage='initiate',
                                mech=gssapi.MechType.kerberos,
                            )
                            try:
                                denied_context.step()
                            except gssapi.exceptions.GSSError as error:
                                # MIT BADOPTION, signed or unsigned.
                                assert error.min_code in (
                                    -1765328371, (-1765328371 & 0xffffffff),
                                ), str(error)
                            else:
                                raise AssertionError('Unlisted user delegated')

                    # SSH attests the workload identity using its own TGT.
                    os.environ['KRB5CCNAME'] = 'FILE:' + directory + '/ssh'
                    subprocess.run([
                        'kinit', '-k', '-t', '/etc/krb5.keytab', host,
                    ], check=True)
                    public_key = load_ssh_public_key(Path(
                        '/etc/ssh/ssh_host_ecdsa_key.pub',
                    ).read_bytes())
                    entry = get_principal_keytab_key(host)
                    cert = build_attestation_cert(
                        user=incoming, auth_method='gssapi',
                        session_id=os.urandom(32), host_pubkey=public_key,
                        keytab_entry=entry,
                    )
                    ssh_creds = acquire_s4u_creds(
                        cert, host, keytab_path='/etc/krb5.keytab',
                    )
                    assert str(ssh_creds.name) == wi_princ
                    context = gssapi.SecurityContext(
                        name=host_name, creds=ssh_creds, usage='initiate',
                    )
                    assert accept(context.step()) == wi_princ

                    # A workload identity must not become a password AS alias.
                    denied = subprocess.run(
                        ['kinit', '-c', 'FILE:' + directory + '/denied',
                         wi_princ],
                        input=sys.stdin.read(),
                        text=True, capture_output=True,
                    )
                    assert denied.returncode != 0
                    print('Workload identity preserved through SSH S4U2Self')
            """)

            self.master.run_command(
                ['python3', '-c', script],
                stdin_text=self.ipa_test_password + '\n',
            )

    def test_ssh_attestation_ad_user_no_override(self):
        """
        IPA KDB issues a thin referral for an SSH-attested AD user (no DTV).

        When there is no Default Trust View ID override for the AD user the
        IPA KDB plugin cannot resolve the user locally in TGS context.  MIT
        Kerberos falls back to an internal AS-REQ for realm discovery, which
        calls ipadb_get_s4u_x509_principal() with KRB5_KDB_FLAG_REFERRAL_OK
        set.  The plugin detects the foreign realm and returns a thin referral
        entry so MIT Kerberos can steer S4U2Self to the user's home AD domain.

        The AD DC will reject the request with 'Client not found in Kerberos
        database' because it cannot map the FreeIPA-custom attestation
        certificate format (PKINIT OtherName SAN, not Microsoft UPN OtherName)
        to an AD user account.  This is the expected outcome: the AD DC
        rejection proves the IPA KDB thin referral worked and MIT Kerberos
        reached the AD DC, rather than failing inside IPA.
        """
        ad_username = self.aduser.split('@', maxsplit=1)[0]
        ad_realm = self.ad_domain.upper()

        result = self._acquire_s4u_ssh(ad_username, ad_realm, raiseonerr=False)

        if result.returncode == 0:
            # Unexpected success: AD DC accepted the cert mapping.
            assert ad_username in result.stdout_text, (
                f"Expected {ad_username!r} in S4U2Self credential name via "
                f"SSH attestation (no DTV); got: {result.stdout_text!r}"
            )
            indicators = self._parse_indicators(result.stdout_text)
            assert indicators == [], (
                f"Expected no auth indicators for AD user (no DTV); "
                f"got {indicators!r}"
            )
        else:
            # Expected: AD DC rejected because the FreeIPA attestation cert
            # format is not recognized for cert-to-user mapping in AD.
            # 'Client not found in Kerberos database' from the AD DC confirms
            # the IPA KDB thin referral was followed successfully.
            combined = result.stdout_text + result.stderr_text
            assert 'Client not found in Kerberos database' in combined, (
                f"Expected AD DC rejection ('Client not found in Kerberos "
                f"database'); got unexpected error:\n{combined[:600]}"
            )

    def test_ssh_attestation_ad_user_with_ssh_override(self):
        """
        IPA KDB thin referral works for SSH-attested AD user with DTV SSH key.

        Creates a Default Trust View ID override entry for the AD user that
        carries an SSH public key (ipasshpubkey).  The IPA KDB plugin finds
        the DTV entry in Pass 2 but returns a thin referral entry during
        AS-REQ realm discovery (KRB5_KDB_FLAG_REFERRAL_OK) so MIT Kerberos
        steers the S4U2Self request to the AD DC.

        The AD DC will reject the request with 'Client not found in Kerberos
        database' because it cannot map the FreeIPA-custom attestation
        certificate format (PKINIT OtherName SAN, not Microsoft UPN OtherName)
        to an AD user account.  This is the expected outcome and verifies that
        the DTV entry does not break the thin referral path.
        """
        ad_username = self.aduser.split('@', maxsplit=1)[0]
        ad_user_fq = self.aduser          # "nonposixuser@ad.domain" (lowercase)
        ad_realm = self.ad_domain.upper()

        # Generate a throw-away ECDSA key to populate ipasshpubkey in the DTV.
        self.master.run_command([
            'ssh-keygen', '-t', 'ecdsa', '-b', '256',
            '-f', '/tmp/s4u_dtv_ssh_key', '-N', '',
        ])
        pubkey_result = self.master.run_command(
            ['cat', '/tmp/s4u_dtv_ssh_key.pub'])
        ssh_pubkey = pubkey_result.stdout_text.strip()

        tasks.kinit_admin(self.master)
        try:
            self.master.run_command([
                'ipa', 'idoverrideuser-add', 'Default Trust View', ad_user_fq,
                '--sshpubkey', ssh_pubkey,
            ])

            result = self._acquire_s4u_ssh(
                ad_username, ad_realm, raiseonerr=False)

            if result.returncode == 0:
                # Unexpected success: AD DC accepted the cert mapping.
                assert ad_username in result.stdout_text, (
                    f"Expected {ad_username!r} in S4U2Self credential name "
                    f"via SSH attestation (DTV with SSH key); "
                    f"got: {result.stdout_text!r}"
                )
                indicators = self._parse_indicators(result.stdout_text)
                assert indicators == [], (
                    f"Expected no auth indicators for AD user (DTV SSH key); "
                    f"got {indicators!r}"
                )
            else:
                # Expected: AD DC rejected because the FreeIPA attestation cert
                # format is not recognized for cert-to-user mapping in AD.
                combined = result.stdout_text + result.stderr_text
                assert 'Client not found in Kerberos database' in combined, (
                    f"Expected AD DC rejection ('Client not found in Kerberos "
                    f"database'); got unexpected error:\n{combined[:600]}"
                )
        finally:
            tasks.kinit_admin(self.master)
            self.master.run_command([
                'ipa', 'idoverrideuser-del',
                'Default Trust View', ad_user_fq,
            ], raiseonerr=False)
            self.master.run_command(
                ['rm', '-f',
                 '/tmp/s4u_dtv_ssh_key', '/tmp/s4u_dtv_ssh_key.pub'],
                raiseonerr=False,
            )

    def test_generic_attestation_ipa_user(self):
        """
        Generic (PAM) S4U2Self attestation with per-method ticket policy.

        Uses build_service_attestation_cert() with service_type='pam' and the
        registered EC attestation key as host_pubkey.  Sets a short per-method
        krbAuthIndMaxTicketLife;pam-authn--unknown on the service LDAP entry,
        acquires the S4U2Self ticket, then verifies:
          - auth indicator 'pam-authn:unknown' is present in the ticket
          - the accepted GSSAPI context lifetime is capped at the short policy
        Since PAM_POLICY_LIFE < JITTER_WINDOW_SECONDS (3600 s), the KDC
        applies the limit without jitter, giving an exact upper bound.
        The policy attribute is removed in the finally block via --delattr.
        """
        # Policy well below the 3600 s jitter threshold → exact enforcement.
        PAM_POLICY_LIFE = 300   # seconds
        hostname = self.master.hostname
        service_name = f'service/{hostname}'
        policy_attr = 'krbAuthIndMaxTicketLife;pam-authn--unknown'

        tasks.kinit_admin(self.master)
        try:
            # Set the per-method lifetime limit on the service entry.
            # All IPA service entries carry krbticketpolicyaux by default, so
            # no objectClass modification is needed before setting this attr.
            # The KDB plugin's ipa_kdb_principals.c scans for any attribute
            # matching krbAuthIndMaxTicketLife;*--* and stores it in
            # ipadb_e_data.s4u_ind_limits[]; ipa_kdcpolicy_check_tgs() then
            # prefers exact-match over prefix-level limits.
            self.master.run_command([
                'ipa', 'service-mod', service_name,
                '--setattr', f'{policy_attr}={PAM_POLICY_LIFE}',
            ])

            realm = self.master.domain.realm
            result = self._acquire_s4u_generic(self.ipa_test_user, realm)
            assert self.ipa_test_user in result.stdout_text, (
                f"Expected {self.ipa_test_user!r} in S4U2Self credential name "
                f"via generic attestation; got: {result.stdout_text!r}"
            )
            indicators = self._parse_indicators(result.stdout_text)
            assert 'pam-authn:unknown' in indicators, (
                f"Expected 'pam-authn:unknown' in indicators; "
                f"got {indicators!r}"
            )
            lifetime = self._parse_lifetime(result.stdout_text)
            assert lifetime is not None, (
                "Expected 'lifetime:N' line in script output"
            )
            assert lifetime <= PAM_POLICY_LIFE, (
                f"Expected lifetime <= {PAM_POLICY_LIFE} s (policy cap); "
                f"got {lifetime} s"
            )
            # Allow up to 60 s for Python startup + S4U2Self + GSSAPI exchange
            assert lifetime >= PAM_POLICY_LIFE - 60, (
                f"Expected lifetime >= {PAM_POLICY_LIFE - 60} s; "
                f"got {lifetime} s (policy={PAM_POLICY_LIFE} s)"
            )
        finally:
            tasks.kinit_admin(self.master)
            self.master.run_command([
                'ipa', 'service-mod', service_name,
                '--delattr', f'{policy_attr}={PAM_POLICY_LIFE}',
            ], raiseonerr=False)

    def test_generic_attestation_ad_user_with_cert_override(self):
        """
        IPA KDB thin referral works for generic-attested AD user with DTV cert.

        Creates a Default Trust View ID override for the AD user carrying a
        self-signed X.509 certificate (userCertificate;binary).  The IPA KDB
        plugin finds the DTV entry in Pass 2 but returns a thin referral entry
        during AS-REQ realm discovery (KRB5_KDB_FLAG_REFERRAL_OK) so MIT
        Kerberos steers the S4U2Self request to the AD DC.

        The AD DC will reject the request with 'Client not found in Kerberos
        database' because it cannot map the FreeIPA-custom attestation
        certificate format (PKINIT OtherName SAN, not Microsoft UPN OtherName)
        to an AD user account.  This is the expected outcome and verifies that
        the DTV certificate entry does not break the thin referral path.
        """
        ad_username = self.aduser.split('@', maxsplit=1)[0]
        ad_user_fq = self.aduser
        ad_realm = self.ad_domain.upper()

        # Generate a self-signed certificate to populate userCertificate;binary
        # in the DTV override entry.
        gen_cert_script = textwrap.dedent("""\
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.hazmat.primitives import serialization, hashes
            from cryptography import x509
            from datetime import datetime, timezone, timedelta
            import base64

            key = ec.generate_private_key(ec.SECP256R1())
            now = datetime.now(tz=timezone.utc)
            cert = (
                x509.CertificateBuilder()
                .subject_name(x509.Name([
                    x509.NameAttribute(
                        x509.oid.NameOID.COMMON_NAME, 'dtv-test'),
                ]))
                .issuer_name(x509.Name([
                    x509.NameAttribute(
                        x509.oid.NameOID.COMMON_NAME, 'dtv-test'),
                ]))
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now)
                .not_valid_after(now + timedelta(days=1))
                .sign(key, hashes.SHA256())
            )
            print(base64.b64encode(
                cert.public_bytes(serialization.Encoding.DER)).decode())
        """)
        cert_result = self.master.run_command(
            ['python3', '-c', gen_cert_script])
        cert_b64 = cert_result.stdout_text.strip()

        tasks.kinit_admin(self.master)
        try:
            self.master.run_command([
                'ipa', 'idoverrideuser-add', 'Default Trust View', ad_user_fq,
                '--certificate', cert_b64,
            ])

            result = self._acquire_s4u_generic(
                ad_username, ad_realm, raiseonerr=False)

            if result.returncode == 0:
                # Unexpected success: AD DC accepted the cert mapping.
                assert ad_username in result.stdout_text, (
                    f"Expected {ad_username!r} in S4U2Self credential name "
                    f"via generic attestation (DTV with cert); "
                    f"got: {result.stdout_text!r}"
                )
                indicators = self._parse_indicators(result.stdout_text)
                assert indicators == [], (
                    f"Expected no auth indicators for AD user (DTV cert); "
                    f"got {indicators!r}"
                )
            else:
                # Expected: AD DC rejected because the FreeIPA attestation cert
                # format is not recognized for cert-to-user mapping in AD.
                combined = result.stdout_text + result.stderr_text
                assert 'Client not found in Kerberos database' in combined, (
                    f"Expected AD DC rejection ('Client not found in Kerberos "
                    f"database'); got unexpected error:\n{combined[:600]}"
                )
        finally:
            tasks.kinit_admin(self.master)
            self.master.run_command([
                'ipa', 'idoverrideuser-del',
                'Default Trust View', ad_user_fq,
            ], raiseonerr=False)

    def test_oidc_attestation_wrong_key_rejected(self):
        """
        IPA KDB plugin rejects attestation cert signed with an unknown key.

        If the host_pubkey embedded in the id-ce-kerberosServiceIssuerBinding
        extension does not match any ipaKrbServiceAttestationKey registered on
        the host service entry, the IPA KDB plugin must reject the certificate
        and the KDC must return an error.  Verifies that acquire_s4u_creds()
        raises GSSError rather than returning credentials.
        """
        realm = self.master.domain.realm
        hostname = self.master.hostname
        keytab_path = self.keytab_path
        ipa_test_user = self.ipa_test_user
        service_name = f'service/{hostname}'

        # Build an inline script that uses a freshly generated, unregistered
        # key as the host_pubkey.  Embed all path/name literals so the script
        # runs without command-line arguments.
        wrong_key_script = textwrap.dedent(f"""\
            import hashlib
            import sys
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.hazmat.primitives import serialization
            from ipalib.x509_attestation import (
                get_principal_keytab_key,
                build_oidc_attestation_cert,
                acquire_s4u_creds,
            )
            import gssapi

            wrong_key = ec.generate_private_key(ec.SECP256R1()).public_key()
            keytab_entry = get_principal_keytab_key(
                '{service_name}@{realm}',
                keytab_path={keytab_path!r},
            )
            dummy_token = '{ipa_test_user}@{realm}:test_oidc_token'.encode()
            cert_der = build_oidc_attestation_cert(
                user={ipa_test_user!r},
                realm={realm!r},
                issuer=f'https://{hostname}',
                access_token_hash=hashlib.sha256(dummy_token).digest(),
                host_pubkey=wrong_key,
                keytab_entry=keytab_entry,
                amr=['pwd'],
            )
            try:
                creds = acquire_s4u_creds(
                    cert_der=cert_der,
                    host_principal='{service_name}@{realm}',
                    keytab_path={keytab_path!r},
                )
                print('UNEXPECTED_SUCCESS')
            except gssapi.exceptions.GSSError as exc:
                print(f'KDC_REJECTED: {{exc}}')
        """)

        result = self.master.run_command(
            ['python3', '-c', wrong_key_script],
            raiseonerr=False,
        )
        output = result.stdout_text + result.stderr_text
        assert 'UNEXPECTED_SUCCESS' not in output, (
            "Expected IPA KDB plugin to reject cert with unregistered key; "
            "S4U2Self succeeded unexpectedly"
        )
        assert 'KDC_REJECTED' in output, (
            "Expected GSSError from KDC when using unregistered attestation "
            f"key; got: {output[:400]!r}"
        )

        tasks.kinit_admin(self.master)
        self.master.run_command([
            'ipa', 'service-del', service_name
        ])
