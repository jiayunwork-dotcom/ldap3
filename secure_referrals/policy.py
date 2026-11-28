"""Security policy for ldap3 referral chasing.

The policy is a *pure* decision layer: it never opens sockets and never builds
ldap3 objects.  Given a referral URI and the state of the current chain it
decides whether the target may be contacted and, if so, whether the parent
connection's credentials may travel with the new connection.

Rules implemented here (see project README for the full rationale):

* ``allowed_referral_hosts`` not supplied (``None``) => every host may be
  followed, but only with an **anonymous** bind.  Credentials never leave the
  original connection.
* An entry ``(hostname, True)`` (or ``('*', True)``) is the *only* way to
  authorise sending user/password, SASL credentials or the client certificate
  and private key to a target.
* An entry ``(hostname, False)`` matches the host but forces an anonymous bind.
* Hostname matching is case insensitive; an exact hostname always wins over a
  ``'*'`` wildcard.  Port and scheme are taken from the URI itself via the
  standard ldap3 URI parser.
* When the parent connection is protected by TLS, the target must be reached
  over LDAPS or a successful StartTLS must complete before any bind, so a
  referral can never downgrade a protected session to plaintext.
"""

from collections import namedtuple

from ldap3.utils.uri import parse_uri

from .exceptions import ReferralLoopError, ReferralLimitExceededError, ReferralTLSError

#: Maximum number of referral connections in a single chain.
MAX_REFERRAL_HOPS = 5

DEFAULT_PORTS = {'ldap': 389, 'ldaps': 636}


class HostRule(namedtuple('HostRule', ['host', 'send_credentials'])):
    """One entry of ``allowed_referral_hosts`` after normalisation."""

    @property
    def host_lc(self):
        return self.host.lower()

    def matches(self, host_lc):
        return self.host == '*' or self.host_lc == host_lc


class ReferralTarget(namedtuple('ReferralTarget', ['uri', 'host', 'port', 'scheme', 'ssl', 'base', 'filter', 'scope', 'attributes'])):
    """A parsed referral URI plus everything the operation layer needs."""

    @property
    def key(self):
        """Identity of the target for loop detection and cache partitioning."""
        return self.host.lower(), self.port, self.scheme

    def __str__(self):
        return '%s://%s:%d' % (self.scheme, self.host, self.port)


class ReferralDecision(namedtuple('ReferralDecision', ['allowed', 'send_credentials', 'reason'])):
    """Result of a policy evaluation.

    ``allowed`` is False when the target must not be contacted at all.
    ``send_credentials`` is only meaningful when allowed and tells whether the
    parent connection's bind material may be reused.
    """

    @property
    def anonymous_only(self):
        return self.allowed and not self.send_credentials


class ReferralPolicy(object):
    """Stateless policy object: the same instance can serve many connections."""

    def __init__(self, allowed_referral_hosts=None, max_hops=MAX_REFERRAL_HOPS):
        self._rules = self._normalise_rules(allowed_referral_hosts)
        # None means "the user never configured anything": anonymous follow
        # for any host remains possible.
        self._explicit = allowed_referral_hosts is not None
        self.max_hops = max_hops

    @staticmethod
    def _normalise_rules(allowed_referral_hosts):
        if allowed_referral_hosts is None:
            return ()
        if isinstance(allowed_referral_hosts, tuple):  # a single (host, bool)
            allowed_referral_hosts = [allowed_referral_hosts]
        rules = []
        for entry in allowed_referral_hosts:
            try:
                host, send_credentials = entry
            except (TypeError, ValueError):
                continue
            if not isinstance(host, str) or not isinstance(send_credentials, bool):
                continue
            rules.append(HostRule(host=host, send_credentials=send_credentials))
        return tuple(rules)

    # ------------------------------------------------------------------ #
    # URI parsing
    # ------------------------------------------------------------------ #
    def parse_target(self, uri, parent_port):
        """Parse an LDAP/LDAPS URI into a :class:`ReferralTarget`.

        Returns ``None`` for URIs the ldap3 parser cannot understand; ports
        missing from the URI fall back to 636/389 exactly as ldap3 does.
        Scheme casing is normalised because the stock ldap3 URI parser only
        accepts lowercase ``ldap``/``ldaps``.
        """
        if '://' in uri:
            scheme, rest = uri.split('://', 1)
            normalised = scheme.lower() + '://' + rest
        else:
            normalised = uri
        parsed = parse_uri(normalised)
        if not parsed:
            return None
        scheme = 'ldaps' if parsed['ssl'] else 'ldap'
        port = parsed['port']
        if port is None:
            port = parent_port or DEFAULT_PORTS[scheme]
        return ReferralTarget(
            uri=uri,
            host=parsed['host'],
            port=int(port),
            scheme=scheme,
            ssl=parsed['ssl'],
            base=parsed['base'],
            filter=parsed['filter'],
            scope=parsed['scope'],
            attributes=parsed['attributes'],
        )

    # ------------------------------------------------------------------ #
    # Host / credential authorisation
    # ------------------------------------------------------------------ #
    def evaluate_host(self, target):
        """Decide whether ``target`` may be contacted and with what identity."""
        host_lc = target.host.lower()
        exact = [rule for rule in self._rules if rule.host != '*' and rule.matches(host_lc)]
        wildcard = [rule for rule in self._rules if rule.host == '*']

        if exact:
            rule = exact[0]
            return ReferralDecision(True, rule.send_credentials,
                                    'exact host rule %r' % (rule.host,))
        if wildcard:
            rule = wildcard[0]
            return ReferralDecision(True, rule.send_credentials,
                                    'wildcard rule')
        # No matching rule.  With no explicit configuration anonymous
        # following of any host is still permitted; an explicit allow list
        # denies everything it does not mention.
        if not self._explicit:
            return ReferralDecision(True, False, 'default anonymous follow')
        return ReferralDecision(False, False,
                                'host %r not present in allowed_referral_hosts' % target.host)

    # ------------------------------------------------------------------ #
    # TLS: no downgrade from a protected parent connection
    # ------------------------------------------------------------------ #
    @staticmethod
    def requires_tls_upgrade(parent_tls, target):
        """True when the target needs StartTLS before it may be used."""
        return bool(parent_tls) and not target.ssl

    def check_tls(self, parent_tls, target, start_tls_ok):
        """Validate the TLS requirement for ``target``.

        ``start_tls_ok`` is the actual result of the StartTLS exchange, filled
        in by the connection layer (``None`` when no StartTLS was attempted).
        """
        if not parent_tls:
            return
        if target.ssl:
            return
        if start_tls_ok:
            return
        if start_tls_ok is None:
            raise ReferralTLSError(
                'referral target %s uses plaintext ldap:// while the parent '
                'connection is TLS protected; StartTLS must be negotiated '
                'before binding' % (target,))
        raise ReferralTLSError(
            'StartTLS on referral target %s failed, refusing to bind over an '
            'unencrypted channel' % (target,))

    # ------------------------------------------------------------------ #
    # Chain bookkeeping (hop limit + loop detection)
    # ------------------------------------------------------------------ #
    def check_chain(self, target, visited, hop_count):
        """Raise if following ``target`` would loop or exceed the hop limit."""
        if target.key in visited:
            raise ReferralLoopError(
                'referral target %s already visited in this chain: %s'
                % (target, sorted(visited)))
        if hop_count >= self.max_hops:
            raise ReferralLimitExceededError(
                'referral chain exceeded the maximum of %d hop(s) while '
                'trying to reach %s' % (self.max_hops, target))

    # ------------------------------------------------------------------ #
    # Convenience used by the connection layer
    # ------------------------------------------------------------------ #
    def deny_reason(self, target):
        """Human readable reason when :meth:`evaluate_host` denies a target."""
        decision = self.evaluate_host(target)
        return decision.reason
