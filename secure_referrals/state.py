"""Per-connection referral state: chain tracking and the connection cache."""

import hashlib

from .exceptions import ReferralLimitExceededError, ReferralLoopError


def credential_fingerprint(connection):
    """Hash every piece of bind material that could travel to a target.

    The fingerprint partitions the referral cache: two connections to the same
    target with different credentials never share a cached, already-bound
    connection, and a ``rebind`` that changes any of these values invalidates
    every cached entry of the parent connection.
    """
    hasher = hashlib.sha256()

    def feed(value):
        hasher.update(repr(value).encode('utf-8'))
        hasher.update(b'|')

    feed(connection.user)
    feed(connection.password)
    feed(connection.authentication)
    feed(connection.sasl_mechanism)
    feed(connection.sasl_credentials)
    tls = getattr(connection.server, 'tls', None)
    if tls is not None:
        feed(getattr(tls, 'private_key_file', None))
        feed(getattr(tls, 'certificate_file', None))
    else:
        feed(None)
        feed(None)
    return hasher.hexdigest()


def tls_mode(server_ssl, tls_started):
    """TLS dimension of a cache key: LDAPS, negotiated StartTLS or plaintext."""
    if server_ssl:
        return 'ldaps'
    if tls_started:
        return 'starttls'
    return 'none'


class ReferralChain(object):
    """State of one referral walk, shared by every strategy along the chain.

    A new chain starts for every top-level operation and is reset afterwards.
    Nested referral connections receive the same instance, so the hop counter
    and the visited-set stay consistent across the whole walk.
    """

    def __init__(self, root_key, policy):
        self.root_key = root_key
        self.policy = policy
        self.visited = {root_key}
        self.hop_count = 0
        self.decisions = []  # audit trail: (uri, allowed, send_credentials, reason)

    def record_decision(self, target, decision):
        self.decisions.append((target.uri, decision.allowed,
                               decision.send_credentials, decision.reason))

    def register(self, target):
        """Apply loop / hop-limit checks and mark the target as visited."""
        if target.key in self.visited:
            raise ReferralLoopError(
                'referral target %s already visited in this chain: %s'
                % (target, sorted(self.visited)))
        if self.hop_count >= self.policy.max_hops:
            raise ReferralLimitExceededError(
                'referral chain exceeded the maximum of %d hop(s) while '
                'trying to reach %s' % (self.policy.max_hops, target))
        self.visited.add(target.key)
        self.hop_count += 1
        return self.hop_count


class ReferralConnectionCache(object):
    """Caches already-bound referral connections.

    Cache keys include the target (host/port/scheme), the credential
    fingerprint and the TLS mode, so changing credentials or the way TLS is
    established never reuses a connection bound for a different identity.
    """

    def __init__(self):
        self._entries = {}

    @staticmethod
    def build_key(target, fingerprint, tls, send_credentials):
        # send_credentials partitions anonymous from authenticated binds:
        # both derive from the same parent fingerprint, so without this flag
        # an anonymous cached connection could be wrongly reused once a target
        # is later trusted for credential propagation.
        return target.key, fingerprint, tls, bool(send_credentials)

    def get(self, key):
        connection = self._entries.get(key)
        if connection is None:
            return None
        # A cached entry may have been closed/unbound out of band.
        if getattr(connection, 'closed', False) or not getattr(connection, 'bound', False):
            self._entries.pop(key, None)
            return None
        return connection

    def put(self, key, connection):
        self._entries[key] = connection

    def discard(self, key):
        return self._entries.pop(key, None)

    def clear(self):
        """Close and drop every cached connection (e.g. after a rebind)."""
        connections = list(self._entries.values())
        self._entries.clear()
        for connection in connections:
            try:
                if not getattr(connection, 'closed', False):
                    connection.unbind()
            except Exception:  # pragma: no cover - best effort cleanup
                pass

    def __len__(self):
        return len(self._entries)

    def __contains__(self, key):
        return key in self._entries


def policy_for(server):
    """Return the :class:`ReferralPolicy` attached to an ldap3 Server.

    The secure :class:`~secure_referrals.connection.SecureConnection` attaches
    the policy at construction time; a plain ldap3 Server gets a default
    anonymous-only policy so that accidentally using one can never expose
    credentials.
    """
    policy = getattr(server, '_referral_policy', None)
    if policy is None:
        # Imported lazily to avoid a policy <-> state import cycle.
        from .policy import ReferralPolicy
        policy = ReferralPolicy(None)
        server._referral_policy = policy
    return policy
