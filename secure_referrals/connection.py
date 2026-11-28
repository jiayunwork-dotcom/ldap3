"""Public entry points: SecureServer, SecureConnection and paged search."""

from ldap3.core.connection import Connection
from ldap3.core.server import Server
from ldap3.core.results import DO_NOT_RAISE_EXCEPTIONS, RESULT_SIZE_LIMIT_EXCEEDED
from ldap3.core.exceptions import LDAPOperationResult, LDAPReferralError
from ldap3 import SUBTREE, DEREF_ALWAYS, SYNC, AUTO_BIND_NONE
from ldap3.utils.dn import safe_dn

from .policy import ReferralPolicy
from .state import credential_fingerprint
from .strategy import SECURE_STRATEGY_NAME, SecureSyncStrategy

__all__ = ['SecureServer', 'SecureConnection', 'secure_paged_search']


class SecureServer(Server):
    """ldap3 Server that carries a :class:`ReferralPolicy`."""

    def __init__(self, host, allowed_referral_hosts=None, **kwargs):
        # Keep the raw configuration before Server.__init__ rewrites a missing
        # value into the insecure [('*', True)] default.
        self._secure_allowed_referral_hosts = allowed_referral_hosts
        super(SecureServer, self).__init__(
            host, allowed_referral_hosts=allowed_referral_hosts, **kwargs)
        self._referral_policy = ReferralPolicy(allowed_referral_hosts)


class SecureConnection(Connection):
    """Connection whose referral chasing is governed by a ReferralPolicy.

    ``client_strategy`` defaults to the secure synchronous strategy; every
    other ldap3 parameter behaves exactly as in the stock Connection.
    """

    def __init__(self, server, user=None, password=None, **kwargs):
        # The stock Connection would run any auto-bind at the end of __init__
        # through a plain SyncStrategy, before we can install the secure one.
        # Defer auto-bind until the secure strategy (and its policy) is in
        # place, then perform it ourselves.
        requested_auto_bind = kwargs.pop('auto_bind', AUTO_BIND_NONE)
        kwargs['client_strategy'] = SYNC
        kwargs['auto_bind'] = AUTO_BIND_NONE
        super(SecureConnection, self).__init__(
            server, user=user, password=password, **kwargs)
        self.strategy = SecureSyncStrategy(self)
        self.send = self.strategy.send
        self.open = self.strategy.open
        self.get_response = self.strategy.get_response
        self.post_send_single_response = self.strategy.post_send_single_response
        self.post_send_search = self.strategy.post_send_search
        self.strategy_type = SECURE_STRATEGY_NAME
        self._credential_fingerprint = credential_fingerprint(self)

        if requested_auto_bind and requested_auto_bind != AUTO_BIND_NONE:
            # Reuse the stock auto-bind sequence (open/TLS/bind) now that every
            # operation is routed through the secure strategy.
            self.auto_bind = requested_auto_bind
            self._do_auto_bind()

    # ------------------------------------------------------------------ #
    # Cache invalidation: a rebind/credential change must never reuse a
    # connection that was authenticated with the previous identity.
    # ------------------------------------------------------------------ #
    def _invalidate_referral_cache_if_credentials_changed(self):
        new_fingerprint = credential_fingerprint(self)
        if new_fingerprint != self._credential_fingerprint:
            self.strategy.referral_cache.clear()
            self._credential_fingerprint = new_fingerprint

    def rebind(self, user=None, password=None, authentication=None,
               sasl_mechanism=None, sasl_credentials=None,
               read_server_info=True, controls=None):
        result = super(SecureConnection, self).rebind(
            user=user,
            password=password,
            authentication=authentication,
            sasl_mechanism=sasl_mechanism,
            sasl_credentials=sasl_credentials,
            read_server_info=read_server_info,
            controls=controls)
        self._invalidate_referral_cache_if_credentials_changed()
        return result

    def bind(self, read_server_info=True, controls=None):
        result = super(SecureConnection, self).bind(
            read_server_info=read_server_info, controls=controls)
        self._invalidate_referral_cache_if_credentials_changed()
        return result

    def unbind(self, controls=None):
        # Drop cached referral connections together with the parent session.
        self.strategy.referral_cache.clear()
        return super(SecureConnection, self).unbind(controls=controls)


# ---------------------------------------------------------------------- #
# Paged search with the same policy on the manual referral code path
# ---------------------------------------------------------------------- #
def secure_paged_search(connection,
                        search_base,
                        search_filter,
                        search_scope=SUBTREE,
                        dereference_aliases=DEREF_ALWAYS,
                        attributes=None,
                        size_limit=0,
                        time_limit=0,
                        types_only=False,
                        get_operational_attributes=False,
                        controls=None,
                        paged_size=100,
                        paged_criticality=False):
    """Paged search generator that enforces the referral policy.

    The stock ldap3 paged search disables auto referrals and follows them
    manually; that path used to unpack a ``None`` connection when every
    candidate was rejected and then crash on the next ``search`` call.  This
    generator goes through the same secure strategy and raises
    :class:`LDAPReferralError` when no candidate is acceptable.
    """
    if connection.check_names and search_base:
        search_base = safe_dn(search_base)

    responses = []
    original_connection = connection
    original_auto_referrals = connection.auto_referrals
    connection.auto_referrals = False
    cookie = True
    cache_key = None
    try:
        while cookie:
            result = connection.search(
                search_base, search_filter, search_scope, dereference_aliases,
                attributes, size_limit, time_limit, types_only,
                get_operational_attributes, controls, paged_size,
                paged_criticality, None if cookie is True else cookie)

            if not connection.strategy.sync:
                response, result = connection.get_response(result)
            else:
                if connection.strategy.thread_safe:
                    _, result, response, _ = result
                else:
                    response = connection.response
                    result = connection.result

            if result['referrals'] and original_auto_referrals:
                # Raises LDAPReferralError (subclass) when every candidate is
                # rejected, instead of returning a None connection.
                target, new_connection, cache_key = connection.strategy.create_referral_connection(
                    result['referrals'])
                if new_connection is None:  # defensive, policy already raises
                    raise LDAPReferralError(
                        'no usable referral connection for paged search')
                connection = new_connection
                continue

            responses.extend(response)
            try:
                cookie = result['controls']['1.2.840.113556.1.4.319']['value']['cookie']
            except KeyError:
                cookie = None

            if connection.raise_exceptions and result and result['result'] not in DO_NOT_RAISE_EXCEPTIONS:
                if result['result'] == RESULT_SIZE_LIMIT_EXCEEDED:
                    while responses:
                        yield responses.pop()
                raise LDAPOperationResult(
                    result=result['result'], description=result['description'],
                    dn=result['dn'], message=result['message'],
                    response_type=result['type'])

            while responses:
                yield responses.pop()
    finally:
        if connection is not original_connection:
            if original_connection.use_referral_cache and cache_key:
                original_connection.strategy.referral_cache.put(cache_key, connection)
            else:
                try:
                    connection.unbind()
                except Exception:  # pragma: no cover
                    pass
        original_connection.auto_referrals = original_auto_referrals
        original_connection.response = None
