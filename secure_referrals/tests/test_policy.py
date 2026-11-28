"""Unit tests for the pure ReferralPolicy decision logic."""

import unittest

from secure_referrals.exceptions import (
    ReferralLimitExceededError,
    ReferralLoopError,
    ReferralTLSError,
)
from secure_referrals.policy import MAX_REFERRAL_HOPS, ReferralPolicy


class PolicyParsingTests(unittest.TestCase):
    def test_parse_ldap_uri_with_explicit_port(self):
        policy = ReferralPolicy()
        # RFC4516 layout: /base?attributes?scope?filter
        target = policy.parse_target('ldap://host.example:1389/dc=org??sub?(cn=x)', 389)
        self.assertEqual(target.host, 'host.example')
        self.assertEqual(target.port, 1389)
        self.assertEqual(target.scheme, 'ldap')
        self.assertFalse(target.ssl)
        self.assertEqual(target.base, 'dc=org')
        self.assertEqual(target.scope, 'SUBTREE')
        self.assertEqual(target.filter, '(cn=x)')
        self.assertEqual(target.key, ('host.example', 1389, 'ldap'))

    def test_parse_ldaps_defaults_to_636(self):
        policy = ReferralPolicy()
        target = policy.parse_target('ldaps://secure.example', 389)
        self.assertEqual(target.port, 636)
        self.assertTrue(target.ssl)
        self.assertEqual(target.scheme, 'ldaps')

    def test_parse_ldap_without_port_uses_parent_port_then_389(self):
        policy = ReferralPolicy()
        self.assertEqual(policy.parse_target('ldap://h.example', 1389).port, 1389)
        self.assertEqual(policy.parse_target('ldap://h.example', None).port, 389)

    def test_unparseable_uri_returns_none(self):
        policy = ReferralPolicy()
        self.assertIsNone(policy.parse_target('http://host.example', 389))
        self.assertIsNone(policy.parse_target('ldap://host.example:99999', 389))
        self.assertIsNone(policy.parse_target('ldap://host.example:bad', 389))


class DefaultConfigTests(unittest.TestCase):
    def setUp(self):
        self.policy = ReferralPolicy()  # allowed_referral_hosts not given

    def test_any_host_followed_but_anonymous_only(self):
        target = self.policy.parse_target('ldap://stranger.example:389', 389)
        decision = self.policy.evaluate_host(target)
        self.assertTrue(decision.allowed)
        self.assertFalse(decision.send_credentials)
        self.assertTrue(decision.anonymous_only)

    def test_wildcard_true_is_not_inferred_when_unconfigured(self):
        # The key security property: nothing in the default config allows
        # credential propagation, even though ldap3 itself defaults to *.
        target = self.policy.parse_target('ldaps://stranger.example:636', 389)
        self.assertFalse(self.policy.evaluate_host(target).send_credentials)


class ExplicitRulesTests(unittest.TestCase):
    def setUp(self):
        self.policy = ReferralPolicy([
            ('Trusted.Example.COM', True),
            ('anon.example', False),
        ])

    def test_exact_host_match_is_case_insensitive(self):
        target = self.policy.parse_target('ldap://trusted.example.com', 389)
        decision = self.policy.evaluate_host(target)
        self.assertTrue(decision.allowed)
        self.assertTrue(decision.send_credentials)

    def test_false_rule_forces_anonymous(self):
        target = self.policy.parse_target('ldap://ANON.example:1389', 389)
        decision = self.policy.evaluate_host(target)
        self.assertTrue(decision.allowed)
        self.assertFalse(decision.send_credentials)

    def test_unlisted_host_denied_with_explicit_config(self):
        target = self.policy.parse_target('ldap://evil.example', 389)
        decision = self.policy.evaluate_host(target)
        self.assertFalse(decision.allowed)
        self.assertFalse(decision.send_credentials)

    def test_exact_host_wins_over_wildcard(self):
        policy = ReferralPolicy([('*', True), ('anon.example', False)])
        target = policy.parse_target('ldap://anon.example', 389)
        decision = policy.evaluate_host(target)
        self.assertTrue(decision.allowed)
        self.assertFalse(decision.send_credentials,
                         'exact (host, False) must override (*, True)')

    def test_wildcard_true_allows_credentials_for_any_host(self):
        policy = ReferralPolicy([('*', True)])
        target = policy.parse_target('ldaps://anything.example:636', 389)
        self.assertTrue(policy.evaluate_host(target).send_credentials)

    def test_wildcard_false_anonymous_only(self):
        policy = ReferralPolicy([('*', False)])
        target = policy.parse_target('ldap://anything.example', 389)
        decision = policy.evaluate_host(target)
        self.assertTrue(decision.allowed)
        self.assertFalse(decision.send_credentials)

    def test_single_tuple_accepted(self):
        policy = ReferralPolicy(('host.example', True))
        target = policy.parse_target('ldap://HOST.example', 389)
        self.assertTrue(policy.evaluate_host(target).send_credentials)

    def test_malformed_entries_ignored(self):
        policy = ReferralPolicy([('only-host',), (42, True), ('ok.example', True)])
        target = policy.parse_target('ldap://ok.example', 389)
        self.assertTrue(policy.evaluate_host(target).send_credentials)


class TlsPolicyTests(unittest.TestCase):
    def setUp(self):
        self.policy = ReferralPolicy()

    def test_plain_parent_allows_either_scheme(self):
        target = self.policy.parse_target('ldap://h.example', 389)
        # Must not raise.
        self.policy.check_tls(parent_tls=False, target=target, start_tls_ok=None)

    def test_tls_parent_accepts_ldaps_target(self):
        target = self.policy.parse_target('ldaps://h.example:636', 389)
        self.policy.check_tls(parent_tls=True, target=target, start_tls_ok=None)

    def test_tls_parent_accepts_ldap_after_successful_starttls(self):
        target = self.policy.parse_target('ldap://h.example:1389', 389)
        self.policy.check_tls(parent_tls=True, target=target, start_tls_ok=True)

    def test_tls_parent_rejects_plain_ldap_without_upgrade(self):
        target = self.policy.parse_target('ldap://h.example:1389', 389)
        with self.assertRaises(ReferralTLSError):
            self.policy.check_tls(parent_tls=True, target=target, start_tls_ok=None)

    def test_tls_parent_rejects_failed_starttls(self):
        target = self.policy.parse_target('ldap://h.example:1389', 389)
        with self.assertRaises(ReferralTLSError):
            self.policy.check_tls(parent_tls=True, target=target, start_tls_ok=False)

    def test_requires_tls_upgrade(self):
        ldap_target = self.policy.parse_target('ldap://h.example', 389)
        ldaps_target = self.policy.parse_target('ldaps://h.example:636', 389)
        self.assertTrue(self.policy.requires_tls_upgrade(True, ldap_target))
        self.assertFalse(self.policy.requires_tls_upgrade(True, ldaps_target))
        self.assertFalse(self.policy.requires_tls_upgrade(False, ldap_target))


class ChainPolicyTests(unittest.TestCase):
    def setUp(self):
        self.policy = ReferralPolicy()

    def _target(self, host, port=389, scheme='ldap'):
        uri = '%s://%s:%d' % (scheme, host, port)
        return self.policy.parse_target(uri, 389)

    def test_second_occurrence_of_same_target_raises(self):
        target = self._target('a.example')
        visited = {target.key}
        with self.assertRaises(ReferralLoopError):
            self.policy.check_chain(target, visited, hop_count=1)

    def test_same_host_different_port_is_distinct_target(self):
        t1 = self._target('a.example', 389)
        t2 = self._target('a.example', 1389)
        visited = {t1.key}
        # Must not raise.
        self.policy.check_chain(t2, visited, hop_count=1)

    def test_same_host_port_different_scheme_is_distinct_target(self):
        t1 = self._target('a.example', 389, 'ldap')
        t2 = self.policy.parse_target('ldaps://a.example:389', 389)
        visited = {t1.key}
        self.policy.check_chain(t2, visited, hop_count=1)  # no raise

    def test_hop_limit_enforced(self):
        target = self._target('hop5.example')
        with self.assertRaises(ReferralLimitExceededError):
            self.policy.check_chain(target, set(), hop_count=MAX_REFERRAL_HOPS)

    def test_hop_limit_allows_exactly_five(self):
        for hop in range(MAX_REFERRAL_HOPS):
            target = self._target('hop%d.example' % hop)
            self.policy.check_chain(target, set(), hop_count=hop)  # no raise

    def test_host_case_normalised_in_target_key(self):
        upper = self._target('Host.Example')
        lower = self._target('host.example')
        self.assertEqual(upper.key, lower.key)


if __name__ == '__main__':
    unittest.main()
