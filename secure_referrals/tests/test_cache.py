"""Tests for the credential-aware referral connection cache."""

import unittest

from ldap3 import ANONYMOUS, SIMPLE, SASL, GSSAPI

from secure_referrals.state import (
    ReferralConnectionCache,
    credential_fingerprint,
    tls_mode,
)
from secure_referrals.policy import ReferralPolicy

from .mock_directory import FakeConnection, FakeDirectory, FakeServer, FakeTls, build_strategy


class TlsModeTests(unittest.TestCase):
    def test_three_distinct_modes(self):
        self.assertEqual(tls_mode(True, False), 'ldaps')
        self.assertEqual(tls_mode(False, True), 'starttls')
        self.assertEqual(tls_mode(False, False), 'none')


class CredentialFingerprintTests(unittest.TestCase):
    def _conn(self, **overrides):
        attrs = dict(user='cn=admin', password='secret', authentication=SIMPLE,
                     sasl_mechanism=None, sasl_credentials=None,
                     server=FakeServer('h', 389, False, tls=None))
        attrs.update(overrides)
        return type('C', (), attrs)()

    def test_password_change_changes_fingerprint(self):
        first = credential_fingerprint(self._conn())
        second = credential_fingerprint(self._conn(password='other'))
        self.assertNotEqual(first, second)

    def test_user_change_changes_fingerprint(self):
        first = credential_fingerprint(self._conn())
        second = credential_fingerprint(self._conn(user='cn=other'))
        self.assertNotEqual(first, second)

    def test_sasl_credential_change_changes_fingerprint(self):
        first = credential_fingerprint(self._conn(
            authentication=SASL, sasl_mechanism=GSSAPI,
            sasl_credentials=('a',)))
        second = credential_fingerprint(self._conn(
            authentication=SASL, sasl_mechanism=GSSAPI,
            sasl_credentials=('b',)))
        self.assertNotEqual(first, second)

    def test_client_key_change_changes_fingerprint(self):
        tls1 = FakeTls(private_key_file='/k1', certificate_file='/c1')
        tls2 = FakeTls(private_key_file='/k2', certificate_file='/c1')
        first = credential_fingerprint(self._conn(
            server=FakeServer('h', 389, True, tls=tls1)))
        second = credential_fingerprint(self._conn(
            server=FakeServer('h', 389, True, tls=tls2)))
        self.assertNotEqual(first, second)

    def test_identical_credentials_same_fingerprint(self):
        self.assertEqual(
            credential_fingerprint(self._conn()),
            credential_fingerprint(self._conn()))


class CacheKeyTests(unittest.TestCase):
    def setUp(self):
        self.cache = ReferralConnectionCache()
        self.policy = ReferralPolicy()
        self.target = self.policy.parse_target('ldap://h.example:389/', 389)

    def test_different_fingerprints_get_different_keys(self):
        key1 = self.cache.build_key(self.target, 'fp1', 'none', True)
        key2 = self.cache.build_key(self.target, 'fp2', 'none', True)
        self.assertNotEqual(key1, key2)

    def test_different_tls_modes_get_different_keys(self):
        key1 = self.cache.build_key(self.target, 'fp', 'ldaps', True)
        key2 = self.cache.build_key(self.target, 'fp', 'starttls', True)
        self.assertNotEqual(key1, key2)

    def test_different_targets_get_different_keys(self):
        other = self.policy.parse_target('ldap://h.example:1389/', 389)
        key1 = self.cache.build_key(self.target, 'fp', 'none', True)
        key2 = self.cache.build_key(other, 'fp', 'none', True)
        self.assertNotEqual(key1, key2)

    def test_closed_or_unbound_entries_evicted_on_get(self):
        conn = FakeConnection(FakeServer('h', 389, False))
        conn.bound = True
        key = self.cache.build_key(self.target, 'fp', 'none', True)
        self.cache.put(key, conn)
        self.assertIs(self.cache.get(key), conn)

        conn.bound = False
        self.assertIsNone(self.cache.get(key))
        self.assertNotIn(key, self.cache)

    def test_clear_unbinds_every_connection(self):
        entries = []
        for i in range(3):
            conn = FakeConnection(FakeServer('h%d' % i, 389, False))
            conn.bound = True
            entries.append(conn)
            target = self.policy.parse_target('ldap://h%d.example:389/' % i, 389)
            self.cache.put(self.cache.build_key(target, 'fp', 'none', True), conn)
        self.assertEqual(len(self.cache), 3)
        self.cache.clear()
        self.assertEqual(len(self.cache), 0)
        self.assertTrue(all(conn.closed for conn in entries))


class StrategyCacheBehaviourTests(unittest.TestCase):
    def _setup(self, allowed=None):
        directory = FakeDirectory()
        server = FakeServer(host='root.example', port=389, ssl=False,
                            tls=None, allowed_referral_hosts=allowed)
        root = FakeConnection(server=server, user='cn=admin', password='secret',
                              authentication=SIMPLE)
        root.bound = True
        root.use_referral_cache = True
        strategy = build_strategy(directory, server, root,
                                  chain_policy=ReferralPolicy(allowed))
        return directory, root, strategy

    def test_referral_connection_reused_for_same_target_and_identity(self):
        directory, root, strategy = self._setup(allowed=[('ref.example', True)])
        directory.add_target('ref.example', 389, 'ldap')

        _, conn1, key1 = strategy.create_referral_connection(['ldap://ref.example/'])
        # New chain simulates a second operation against the same target.
        root.server._referral_policy = ReferralPolicy([('ref.example', True)])
        strategy.end_chain()
        strategy.start_chain()
        _, conn2, key2 = strategy.create_referral_connection(['ldap://ref.example/'])

        self.assertIs(conn1, conn2)
        self.assertEqual(key1, key2)
        # Only one physical connection was ever built.
        self.assertEqual(len(directory.created_connections), 1)

    def test_anonymous_and_authenticated_connections_not_shared(self):
        # First policy: anonymous only. Then the same target is trusted.
        directory, root, strategy = self._setup(allowed=None)
        directory.add_target('ref.example', 389, 'ldap')
        _, anon_conn, anon_key = strategy.create_referral_connection(
            ['ldap://ref.example/'])
        self.assertEqual(anon_conn.authentication, ANONYMOUS)

        # Swap to a policy that authorises credential propagation before
        # starting the next chain.
        new_policy = ReferralPolicy([('ref.example', True)])
        root.server._referral_policy = new_policy
        strategy.end_chain()
        strategy.start_chain()
        _, auth_conn, auth_key = strategy.create_referral_connection(
            ['ldap://ref.example/'])
        self.assertEqual(auth_conn.authentication, SIMPLE)
        self.assertIsNot(anon_conn, auth_conn)
        self.assertNotEqual(anon_key, auth_key)
        self.assertEqual(len(directory.created_connections), 2)

    def test_cache_partitioned_by_tls_mode(self):
        directory = FakeDirectory()
        tls = FakeTls()
        server = FakeServer(host='root.example', port=636, ssl=True, tls=tls)
        root = FakeConnection(server=server, user='cn=admin', password='secret',
                              authentication=SIMPLE)
        root.bound = True
        root.tls_started = True
        root.use_referral_cache = True
        strategy = build_strategy(directory, server, root,
                                  chain_policy=ReferralPolicy([('ref.example', True)]))
        directory.add_target('ref.example', 636, 'ldaps')
        directory.add_target('ref.example', 1389, 'ldap', start_tls_ok=True)

        _, ldaps_conn, ldaps_key = strategy.create_referral_connection(
            ['ldaps://ref.example:636/'])
        strategy.end_chain()
        strategy.start_chain()
        _, starttls_conn, starttls_key = strategy.create_referral_connection(
            ['ldap://ref.example:1389/'])

        self.assertIsNot(ldaps_conn, starttls_conn)
        self.assertNotEqual(ldaps_key, starttls_key)
        self.assertEqual(ldaps_key[2], 'ldaps')
        self.assertEqual(starttls_key[2], 'starttls')


if __name__ == '__main__':
    unittest.main()
