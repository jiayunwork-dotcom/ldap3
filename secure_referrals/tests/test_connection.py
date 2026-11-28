"""Tests for SecureConnection, SecureServer and the secure paged search.

Everything runs against the mock directory: no real directory service, DNS or
socket is required.
"""

import unittest

from ldap3 import ANONYMOUS, SIMPLE, SUBTREE
from ldap3.core.exceptions import LDAPReferralError

from secure_referrals import SecureConnection, SecureServer, secure_paged_search
from secure_referrals.strategy import SecureSyncStrategy

from .mock_directory import FakeConnection, FakeDirectory, FakeTls


class FakeDirectoryServer(SecureServer):
    """SecureServer whose referral connections are served by a FakeDirectory."""

    def __init__(self, directory, host, port=389, use_ssl=False, tls=None,
                 allowed_referral_hosts=None):
        self._fake_directory = directory
        super(FakeDirectoryServer, self).__init__(
            host, port=port, use_ssl=use_ssl, tls=tls,
            allowed_referral_hosts=allowed_referral_hosts, get_info=None)

    def attach_strategy(self, strategy):
        strategy.referral_connection_factory = self._fake_directory.factory
        strategy.referral_server_builder = self._fake_directory.server_builder


def make_connection(directory, host='root.example', port=389, use_ssl=False,
                    tls=None, allowed=None, user='cn=admin', password='secret',
                    use_referral_cache=False, tls_started=False):
    server = FakeDirectoryServer(directory, host, port=port, use_ssl=use_ssl,
                                 tls=tls, allowed_referral_hosts=allowed)
    conn = SecureConnection(server, user=user, password=password,
                            authentication=SIMPLE, lazy=True,
                            use_referral_cache=use_referral_cache,
                            raise_exceptions=True, auto_bind=False)
    # lazy=True avoids any real socket; mark the session as already bound so
    # the strategy performs referral binds as it would in production.
    conn.bound = True
    conn.closed = False
    conn.tls_started = tls_started
    conn.strategy.thread_safe = False
    server.attach_strategy(conn.strategy)
    return conn, server


class SecureConnectionConstructionTests(unittest.TestCase):
    def test_uses_secure_strategy(self):
        directory = FakeDirectory()
        conn, _ = make_connection(directory)
        self.assertIsInstance(conn.strategy, SecureSyncStrategy)

    def test_auto_bind_is_deferred_until_secure_strategy_installed(self):
        # Construction must never run an auto-bind through a plain
        # SyncStrategy: with auto_bind requested but a lazy connection, the
        # secure strategy is installed and the auto-bind flag is preserved for
        # the first real operation without opening a socket in __init__.
        directory = FakeDirectory()
        server = FakeDirectoryServer(directory, 'root.example')
        conn = SecureConnection(server, user='cn=admin', password='secret',
                                authentication=SIMPLE, lazy=True,
                                auto_bind='NO_TLS', raise_exceptions=True)
        self.assertIsInstance(conn.strategy, SecureSyncStrategy)
        self.assertEqual(conn.strategy_type, 'SECURE_SYNC')
        self.assertEqual(conn.auto_bind, 'NO_TLS')
        # A lazy connection never opens a socket during construction; the bind
        # is deferred to the first real operation, by which time the secure
        # strategy is already installed.
        self.assertFalse(conn.listening)
        self.assertTrue(conn._deferred_bind or conn.closed or not conn.socket)

    def test_server_carries_anonymous_default_policy(self):
        directory = FakeDirectory()
        conn, server = make_connection(directory, allowed=None)
        self.assertFalse(server._referral_policy._explicit)
        self.assertEqual(server._referral_policy._rules, ())

    def test_server_carries_explicit_rules(self):
        directory = FakeDirectory()
        conn, server = make_connection(
            directory, allowed=[('trusted.example', True)])
        self.assertTrue(server._referral_policy._explicit)
        self.assertEqual(server._referral_policy._rules[0].host, 'trusted.example')


class EndToEndReferralTests(unittest.TestCase):
    def test_search_follows_referral_and_returns_remote_entries(self):
        directory = FakeDirectory()
        directory.add_target('ref.example', 389, 'ldap')
        conn, _ = make_connection(directory, allowed=None)
        # Simulate the root returning a referral result.
        conn.result = {'result': 10, 'description': 'referral', 'dn': '',
                       'message': '', 'referrals': ['ldap://ref.example/'],
                       'type': 'searchResultDone', 'controls': {}}
        request = {'type': 'searchRequest', 'base': 'dc=org',
                   'filter': '(objectClass=*)', 'scope': SUBTREE,
                   'dereferenceAlias': 3, 'attributes': ['*'], 'sizeLimit': 0,
                   'timeLimit': 0, 'typesOnly': False, 'controls': None}

        response, result = conn.strategy.do_operation_on_referral(
            request, ['ldap://ref.example/'])

        self.assertEqual(len(response), 1)
        self.assertEqual(directory.created_connections[0].authentication,
                         ANONYMOUS)
        self.assertEqual(directory.created_connections[0].search_calls[0][0],
                         'dc=org')

    def test_all_candidates_rejected_raises_referral_error(self):
        directory = FakeDirectory()
        conn, _ = make_connection(
            directory, allowed=[('known.example', True)])
        request = {'type': 'searchRequest', 'base': 'dc=org',
                   'filter': '(objectClass=*)', 'scope': SUBTREE,
                   'dereferenceAlias': 3, 'attributes': ['*'], 'sizeLimit': 0,
                   'timeLimit': 0, 'typesOnly': False, 'controls': None}
        with self.assertRaises(LDAPReferralError):
            conn.strategy.do_operation_on_referral(
                request, ['ldap://evil.example/', 'ldap://evil2.example/'])

    def test_chain_lifecycle_resets_after_operation(self):
        directory = FakeDirectory()
        directory.add_target('ref.example', 389, 'ldap')
        conn, _ = make_connection(directory, allowed=None)
        request = {'type': 'searchRequest', 'base': 'dc=org',
                   'filter': '(objectClass=*)', 'scope': SUBTREE,
                   'dereferenceAlias': 3, 'attributes': ['*'], 'sizeLimit': 0,
                   'timeLimit': 0, 'typesOnly': False, 'controls': None}
        conn.strategy.start_chain()
        conn.strategy.do_operation_on_referral(request, ['ldap://ref.example/'])
        conn.strategy.end_chain()
        self.assertIsNone(conn.strategy.chain)


class RebindCacheInvalidationTests(unittest.TestCase):
    def test_rebind_with_new_password_clears_referral_cache(self):
        directory = FakeDirectory()
        directory.add_target('ref.example', 389, 'ldap')
        conn, _ = make_connection(
            directory, allowed=[('ref.example', True)],
            use_referral_cache=True)
        request = {'type': 'searchRequest', 'base': 'dc=org',
                   'filter': '(objectClass=*)', 'scope': SUBTREE,
                   'dereferenceAlias': 3, 'attributes': ['*'], 'sizeLimit': 0,
                   'timeLimit': 0, 'typesOnly': False, 'controls': None}
        conn.strategy.start_chain()
        conn.strategy.do_operation_on_referral(request, ['ldap://ref.example/'])
        conn.strategy.end_chain()
        self.assertEqual(len(conn.strategy.referral_cache), 1)
        cached = list(conn.strategy.referral_cache._entries.values())[0]

        # A rebind changing the password must invalidate the cached session.
        conn.password = 'brand-new-secret'
        conn._invalidate_referral_cache_if_credentials_changed()

        self.assertEqual(len(conn.strategy.referral_cache), 0)
        self.assertTrue(cached.closed)

    def test_rebind_with_same_credentials_keeps_cache(self):
        directory = FakeDirectory()
        directory.add_target('ref.example', 389, 'ldap')
        conn, _ = make_connection(
            directory, allowed=[('ref.example', True)],
            use_referral_cache=True)
        request = {'type': 'searchRequest', 'base': 'dc=org',
                   'filter': '(objectClass=*)', 'scope': SUBTREE,
                   'dereferenceAlias': 3, 'attributes': ['*'], 'sizeLimit': 0,
                   'timeLimit': 0, 'typesOnly': False, 'controls': None}
        conn.strategy.start_chain()
        conn.strategy.do_operation_on_referral(request, ['ldap://ref.example/'])
        conn.strategy.end_chain()
        conn._invalidate_referral_cache_if_credentials_changed()
        self.assertEqual(len(conn.strategy.referral_cache), 1)


class SecurePagedSearchTests(unittest.TestCase):
    def _paged_root(self, directory, referrals=None, use_referral_cache=False):
        server = FakeDirectoryServer(directory, 'root.example',
                                     allowed_referral_hosts=None)
        conn = SecureConnection(server, user='cn=admin', password='secret',
                                authentication=SIMPLE, lazy=True,
                                use_referral_cache=use_referral_cache,
                                raise_exceptions=True, auto_bind=False)
        conn.bound = True
        conn.closed = False
        conn.auto_referrals = True
        server.attach_strategy(conn.strategy)
        # Script the root's search result: first call returns a referral.
        original_search = conn.search
        state = {'calls': 0}

        def scripted_search(*args, **kwargs):
            state['calls'] += 1
            if state['calls'] == 1 and referrals:
                conn.response = []
                conn.result = {'result': 10, 'description': 'referral',
                               'dn': '', 'message': '',
                               'referrals': list(referrals),
                               'type': 'searchResultDone',
                               'controls': {}}
                return False
            conn.response = [{'dn': 'cn=page%d,dc=org' % state['calls'],
                              'type': 'searchResEntry'}]
            conn.result = {'result': 0, 'description': 'success', 'dn': '',
                           'message': '', 'referrals': None,
                           'type': 'searchResultDone',
                           'controls': {'1.2.840.113556.1.4.319':
                                        {'value': {'cookie': b''}}}}
            return True

        conn.search = scripted_search
        return conn

    def test_paged_search_follows_manual_referral_path(self):
        directory = FakeDirectory()
        directory.add_target('ref.example', 389, 'ldap')
        conn = self._paged_root(directory, referrals=['ldap://ref.example/'])

        entries = list(secure_paged_search(conn, 'dc=org', '(objectClass=*)'))
        self.assertTrue(entries)
        referral_conn = directory.created_connections[0]
        self.assertEqual(referral_conn.authentication, ANONYMOUS)
        self.assertTrue(referral_conn.search_calls)

    def test_paged_search_raises_when_every_candidate_rejected(self):
        directory = FakeDirectory()
        # No scripted target and an explicit allow list: all referrals denied.
        server = FakeDirectoryServer(
            directory, 'root.example',
            allowed_referral_hosts=[('known.example', True)])
        conn = SecureConnection(server, user='cn=admin', password='secret',
                                authentication=SIMPLE, lazy=True,
                                raise_exceptions=True, auto_bind=False)
        conn.bound = True
        conn.closed = False
        conn.auto_referrals = True
        server.attach_strategy(conn.strategy)

        def scripted_search(*args, **kwargs):
            conn.response = []
            conn.result = {'result': 10, 'description': 'referral', 'dn': '',
                           'message': '',
                           'referrals': ['ldap://evil.example/'],
                           'type': 'searchResultDone', 'controls': {}}
            return False

        conn.search = scripted_search
        with self.assertRaises(LDAPReferralError):
            list(secure_paged_search(conn, 'dc=org', '(objectClass=*)'))

    def test_paged_search_restores_connection_settings(self):
        directory = FakeDirectory()
        directory.add_target('ref.example', 389, 'ldap')
        conn = self._paged_root(directory, referrals=['ldap://ref.example/'])
        list(secure_paged_search(conn, 'dc=org', '(objectClass=*)'))
        self.assertTrue(conn.auto_referrals)


if __name__ == '__main__':
    unittest.main()
