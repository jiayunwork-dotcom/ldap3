"""Integration tests for SecureSyncStrategy using the mock directory."""

import unittest

from ldap3 import ANONYMOUS, SIMPLE, SASL, GSSAPI
from ldap3.core.exceptions import LDAPReferralError

from secure_referrals.exceptions import (
    ReferralConnectionError,
    ReferralLimitExceededError,
    ReferralLoopError,
    ReferralTargetDeniedError,
    ReferralTLSError,
)
from secure_referrals.policy import MAX_REFERRAL_HOPS, ReferralPolicy
from secure_referrals.strategy import SecureSyncStrategy

from .mock_directory import FakeConnection, FakeDirectory, FakeServer, FakeTls, build_strategy


def make_root(tls=None, ssl=False, user='cn=admin', password='secret',
              authentication=SIMPLE, sasl_mechanism=None, sasl_credentials=None,
              allowed=None, tls_started=False):
    directory = FakeDirectory()
    server = FakeServer(host='root.example', port=636 if ssl else 389,
                        ssl=ssl, tls=tls,
                        allowed_referral_hosts=allowed)
    conn = FakeConnection(server=server, user=user, password=password,
                          authentication=authentication,
                          sasl_mechanism=sasl_mechanism,
                          sasl_credentials=sasl_credentials)
    conn.bound = True
    conn.tls_started = tls_started
    strategy = build_strategy(directory, server, conn,
                              chain_policy=ReferralPolicy(allowed))
    return directory, server, conn, strategy

class CredentialPropagationTests(unittest.TestCase):
    def test_default_config_follows_anonymously(self):
        # allowed_referral_hosts not supplied at all
        directory, server, root, strategy = make_root(allowed=None)
        directory.add_target('ref.example', 389, 'ldap')

        target, conn, _ = strategy.create_referral_connection(
            ['ldap://ref.example:389/dc=org'])

        self.assertIsNone(conn.user)
        self.assertIsNone(conn.password)
        self.assertEqual(conn.authentication, ANONYMOUS)
        self.assertIsNone(conn.sasl_mechanism)
        self.assertIsNone(conn.sasl_credentials)
        bind = conn.binds[0]
        self.assertIsNone(bind['user'])
        self.assertIsNone(bind['password'])

    def test_explicit_truthful_host_receives_simple_credentials(self):
        allowed = [('ref.example', True)]
        directory, _, root, strategy = make_root(allowed=allowed)
        directory.add_target('ref.example', 389, 'ldap')

        _, conn, _ = strategy.create_referral_connection(
            ['ldap://ref.example:389/'])

        self.assertEqual(conn.user, 'cn=admin')
        self.assertEqual(conn.password, 'secret')
        self.assertEqual(conn.authentication, SIMPLE)

    def test_hostname_matching_is_case_insensitive(self):
        allowed = [('Ref.Example', True)]
        directory, _, _, strategy = make_root(allowed=allowed)
        directory.add_target('ref.example', 389, 'ldap')

        _, conn, _ = strategy.create_referral_connection(
            ['LDAP://REF.EXAMPLE:389/'])
        self.assertEqual(conn.user, 'cn=admin')

    def test_false_entry_keeps_credentials_local(self):
        allowed = [('ref.example', False)]
        directory, _, _, strategy = make_root(allowed=allowed)
        directory.add_target('ref.example', 389, 'ldap')

        _, conn, _ = strategy.create_referral_connection(['ldap://ref.example/'])
        self.assertIsNone(conn.user)
        self.assertEqual(conn.authentication, ANONYMOUS)

    def test_unlisted_host_denied_with_explicit_allowlist(self):
        allowed = [('known.example', True)]
        directory, _, _, strategy = make_root(allowed=allowed)
        directory.add_target('evil.example', 389, 'ldap')

        with self.assertRaises(ReferralTargetDeniedError):
            strategy.create_referral_connection(['ldap://evil.example/'])
        # No connection must have been created for the denied target.
        self.assertEqual(directory.created_connections, [])

    def test_sasl_credentials_never_sent_to_anonymous_target(self):
        directory, _, _, strategy = make_root(
            allowed=None, authentication=SASL,
            sasl_mechanism=GSSAPI, sasl_credentials=('ticket',))
        directory.add_target('ref.example', 389, 'ldap')

        _, conn, _ = strategy.create_referral_connection(['ldap://ref.example/'])
        self.assertEqual(conn.authentication, ANONYMOUS)
        self.assertIsNone(conn.sasl_credentials)

    def test_sasl_credentials_sent_only_to_trusted_target(self):
        allowed = [('ref.example', True)]
        directory, _, _, strategy = make_root(
            allowed=allowed, authentication=SASL,
            sasl_mechanism=GSSAPI, sasl_credentials=('ticket',))
        directory.add_target('ref.example', 389, 'ldap')

        _, conn, _ = strategy.create_referral_connection(['ldap://ref.example/'])
        self.assertEqual(conn.sasl_mechanism, GSSAPI)
        self.assertEqual(conn.sasl_credentials, ('ticket',))

    def test_client_certificate_and_key_only_on_trusted_tls_target(self):
        tls = FakeTls(private_key_file='/etc/ssl/client.key',
                      certificate_file='/etc/ssl/client.crt')
        # Anonymous-only target: certificate/key must be stripped.
        directory, _, _, strategy = make_root(allowed=None, tls=tls, ssl=True)
        directory.add_target('anon.example', 636, 'ldaps')
        directory.add_target('trusted.example', 636, 'ldaps')

        _, anon_conn, _ = strategy.create_referral_connection(
            ['ldaps://anon.example:636/'])
        self.assertIsNone(anon_conn.server.tls.private_key_file)
        self.assertIsNone(anon_conn.server.tls.certificate_file)

        # Explicitly trusted target receives the client material.
        directory2, _, _, strategy2 = make_root(
            allowed=[('trusted.example', True)], tls=tls, ssl=True)
        directory2.add_target('trusted.example', 636, 'ldaps')
        _, trusted_conn, _ = strategy2.create_referral_connection(
            ['ldaps://trusted.example:636/'])
        self.assertEqual(trusted_conn.server.tls.private_key_file, '/etc/ssl/client.key')
        self.assertEqual(trusted_conn.server.tls.certificate_file, '/etc/ssl/client.crt')

    def test_client_material_stripped_on_starttls_anonymous_target(self):
        tls = FakeTls(private_key_file='/etc/ssl/client.key',
                      certificate_file='/etc/ssl/client.crt')
        # Plain ldap target reached via StartTLS from a TLS parent; the
        # default (unconfigured) policy forces an anonymous bind, so the
        # client certificate/key must not be configured on the new connection.
        directory, _, _, strategy = make_root(
            allowed=None, ssl=True, tls=tls, tls_started=True)
        directory.add_target('ref.example', 1389, 'ldap', start_tls_ok=True)
        _, conn, _ = strategy.create_referral_connection(
            ['ldap://ref.example:1389/'])
        self.assertTrue(conn.tls_started)
        # A Tls object exists for the StartTLS upgrade but carries no client
        # certificate or private key.
        self.assertIsNotNone(conn.server.tls)
        self.assertIsNone(conn.server.tls.private_key_file)
        self.assertIsNone(conn.server.tls.certificate_file)

    def test_client_material_kept_on_trusted_starttls_target(self):
        tls = FakeTls(private_key_file='/etc/ssl/client.key',
                      certificate_file='/etc/ssl/client.crt')
        directory, _, _, strategy = make_root(
            allowed=[('ref.example', True)], ssl=True, tls=tls,
            tls_started=True)
        directory.add_target('ref.example', 1389, 'ldap', start_tls_ok=True)
        _, conn, _ = strategy.create_referral_connection(
            ['ldap://ref.example:1389/'])
        self.assertTrue(conn.tls_started)
        self.assertEqual(conn.server.tls.private_key_file, '/etc/ssl/client.key')
        self.assertEqual(conn.server.tls.certificate_file, '/etc/ssl/client.crt')


class TlsDowngradeTests(unittest.TestCase):
    def test_ldap_referral_from_tls_parent_uses_starttls(self):
        directory, _, root, strategy = make_root(
            allowed=None, ssl=True, tls_started=True)
        target_server = directory.add_target('ref.example', 1389, 'ldap',
                                             start_tls_ok=True)
        _, conn, _ = strategy.create_referral_connection(
            ['ldap://ref.example:1389/'])
        self.assertEqual(conn.start_tls_calls, 1)
        self.assertTrue(conn.tls_started)

    def test_failed_starttls_blocks_the_bind(self):
        directory, _, _, strategy = make_root(
            allowed=None, ssl=True, tls_started=True)
        directory.add_target('ref.example', 1389, 'ldap', start_tls_ok=False)

        with self.assertRaises(ReferralTLSError):
            strategy.create_referral_connection(
                ['ldap://ref.example:1389/'])
        self.assertEqual(directory.created_connections[0].binds, [],
                         'no bind must happen on an unencrypted channel')

    def test_ldaps_target_needs_no_starttls(self):
        directory, _, _, strategy = make_root(
            allowed=None, ssl=True, tls_started=True)
        directory.add_target('ref.example', 636, 'ldaps')
        _, conn, _ = strategy.create_referral_connection(
            ['ldaps://ref.example:636/'])
        self.assertEqual(conn.start_tls_calls, 0)

    def test_plaintext_parent_allows_plaintext_referral(self):
        directory, _, _, strategy = make_root(allowed=None)
        directory.add_target('ref.example', 389, 'ldap')
        _, conn, _ = strategy.create_referral_connection(['ldap://ref.example/'])
        self.assertEqual(conn.start_tls_calls, 0)


class CandidateSelectionTests(unittest.TestCase):
    def test_rejected_candidate_does_not_block_later_usable_one(self):
        allowed = [('good.example', True)]
        directory, _, _, strategy = make_root(allowed=allowed)
        directory.add_target('good.example', 389, 'ldap')
        # 'bad.example' is not scripted nor allowed; the policy must skip it
        # and still reach good.example.
        _, conn, _ = strategy.create_referral_connection([
            'ldap://bad.example/',
            'ldap://good.example/',
        ])
        self.assertEqual(conn.server.host, 'good.example')
        self.assertTrue(any('bad.example' in uri for uri, _ in strategy.chain_errors))

    def test_all_candidates_rejected_raises_instead_of_silent_fallback(self):
        allowed = [('known.example', True)]
        directory, _, root, strategy = make_root(allowed=allowed)

        with self.assertRaises(LDAPReferralError):
            strategy.create_referral_connection([
                'ldap://evil1.example/',
                'ldap://evil2.example/',
            ])
        # The root connection must remain untouched and usable.
        self.assertIs(strategy.connection, root)

    def test_connection_failure_falls_through_to_next_candidate(self):
        directory, _, _, strategy = make_root(allowed=None)
        directory.add_target('broken.example', 389, 'ldap', bind_ok=False)
        directory.add_target('working.example', 389, 'ldap')

        _, conn, _ = strategy.create_referral_connection([
            'ldap://broken.example/',
            'ldap://working.example/',
        ])
        self.assertEqual(conn.server.host, 'working.example')

    def test_every_candidate_failing_raises_referral_error(self):
        directory, _, _, strategy = make_root(allowed=None)
        directory.add_target('a.example', 389, 'ldap', bind_ok=False)
        directory.add_target('b.example', 389, 'ldap', bind_ok=False)

        with self.assertRaises(ReferralConnectionError):
            strategy.create_referral_connection([
                'ldap://a.example/', 'ldap://b.example/'])

    def test_same_scheme_as_parent_preferred(self):
        directory, _, _, strategy = make_root(allowed=None, ssl=True,
                                              tls_started=True)
        directory.add_target('plain.example', 389, 'ldap')
        directory.add_target('secure.example', 636, 'ldaps')

        target, _, _ = strategy.create_referral_connection([
            'ldap://plain.example/',
            'ldaps://secure.example:636/',
        ])
        self.assertEqual(target.host, 'secure.example')


class LoopAndHopLimitTests(unittest.TestCase):
    def _chain_targets(self, strategy, uris):
        # Simulate successive referral responses along one chain.
        connections = []
        for uri in uris:
            target, conn, _ = strategy.create_referral_connection([uri])
            connections.append((target, conn))
        return connections

    def test_repeated_target_stops_the_chain(self):
        directory, _, _, strategy = make_root(allowed=None)
        directory.add_target('a.example', 389, 'ldap')
        self._chain_targets(strategy, ['ldap://a.example/'])
        with self.assertRaises(ReferralLoopError):
            strategy.create_referral_connection(['ldap://a.example/'])

    def test_hop_limit_of_five_enforced(self):
        directory, _, _, strategy = make_root(allowed=None)
        for i in range(MAX_REFERRAL_HOPS):
            directory.add_target('hop%d.example' % i, 389, 'ldap')
        for i in range(MAX_REFERRAL_HOPS):
            strategy.create_referral_connection(['ldap://hop%d.example/' % i])
        directory.add_target('hop5.example', 389, 'ldap')
        with self.assertRaises(ReferralLimitExceededError):
            strategy.create_referral_connection(['ldap://hop5.example/'])

    def test_distinct_port_or_scheme_resets_loop_identity(self):
        directory, _, _, strategy = make_root(allowed=None)
        directory.add_target('a.example', 389, 'ldap')
        directory.add_target('a.example', 1389, 'ldap')
        self._chain_targets(strategy, [
            'ldap://a.example:389/',
            'ldap://a.example:1389/',
        ])  # no exception

    def test_chain_resets_between_operations(self):
        directory, _, _, strategy = make_root(allowed=None)
        directory.add_target('a.example', 389, 'ldap')
        strategy.start_chain()
        strategy.create_referral_connection(['ldap://a.example/'])
        strategy.end_chain()
        strategy.start_chain()
        # Same target is fine again in a fresh chain.
        target, _, _ = strategy.create_referral_connection(['ldap://a.example/'])
        self.assertEqual(target.host, 'a.example')


class NestedReferralTests(unittest.TestCase):
    def test_nested_referral_shares_chain_and_cache(self):
        directory, _, _, strategy = make_root(allowed=None)
        directory.add_target('a.example', 389, 'ldap',
                             referrals=['ldap://b.example/'])
        directory.add_target('b.example', 389, 'ldap')

        target_a, conn_a, _ = strategy.create_referral_connection(
            ['ldap://a.example/'])
        # The nested connection must have been wired to the same chain.
        self.assertIs(conn_a.strategy.chain, strategy.chain)
        self.assertIs(conn_a.strategy.referral_cache, strategy.referral_cache)

        target_b, conn_b, _ = conn_a.strategy.create_referral_connection(
            ['ldap://b.example/'])
        self.assertEqual(strategy.chain.hop_count, 2)
        self.assertEqual(strategy.chain.visited, {
            ('root.example', 389, 'ldap'),
            ('a.example', 389, 'ldap'),
            ('b.example', 389, 'ldap'),
        })

    def test_loop_across_nested_hops_detected(self):
        directory, _, _, strategy = make_root(allowed=None)
        directory.add_target('a.example', 389, 'ldap',
                             referrals=['ldap://root.example:389/'])
        target_a, conn_a, _ = strategy.create_referral_connection(
            ['ldap://a.example/'])
        with self.assertRaises(ReferralLoopError):
            conn_a.strategy.create_referral_connection(
                ['ldap://root.example:389/'])


if __name__ == '__main__':
    unittest.main()
