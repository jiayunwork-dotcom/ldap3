"""Synchronous strategy that enforces the secure referral policy.

The class subclasses the stock ldap3 :class:`~ldap3.strategy.sync.SyncStrategy`
and replaces the three referral-related pieces that are unsafe upstream:

* :meth:`valid_referral_list`      -> policy based, anonymous by default
* :meth:`create_referral_connection` -> hop limit, loop detection, no TLS
  downgrade, credential-aware connection cache
* :meth:`do_operation_on_referral`  -> chain lifecycle, candidate fallback and
  a hard :class:`LDAPReferralError` when every candidate is rejected
"""

from ldap3 import ANONYMOUS, SYNC
from ldap3.core.exceptions import LDAPReferralError, LDAPStartTLSError
from ldap3.core.server import Server
from ldap3.core.tls import Tls
from ldap3.strategy.sync import SyncStrategy

from .exceptions import (
    ReferralConnectionError,
    ReferralPolicyError,
    ReferralTargetDeniedError,
    ReferralTLSError,
)
from .state import (
    ReferralChain,
    ReferralConnectionCache,
    credential_fingerprint,
    policy_for,
    tls_mode,
)

# Custom strategy identifier registered with ldap3 at import time.
SECURE_STRATEGY_NAME = 'SECURE_SYNC'


class SecureSyncStrategy(SyncStrategy):
    """SYNC strategy with a security policy wrapping every referral hop."""

    # Factory used to build each referral connection. Tests replace this with
    # a mock factory so no real directory service is ever contacted.
    referral_connection_factory = None  # type: callable | None
    # Builder for referral Server objects; separated out so tests can swap the
    # real ldap3 Server for a lightweight fake.
    referral_server_builder = None  # type: callable | None

    def __init__(self, ldap_connection):
        SyncStrategy.__init__(self, ldap_connection)
        # A fresh cache per parent connection; entries are partitioned by
        # target, credential fingerprint and TLS mode.
        self.referral_cache = ReferralConnectionCache()
        self._chain = None
        self._last_chain_errors = []

    # ------------------------------------------------------------------ #
    # Chain lifecycle
    # ------------------------------------------------------------------ #
    def _root_key(self):
        server = self.connection.server
        return server.host.lower(), server.port, 'ldaps' if server.ssl else 'ldap'

    def start_chain(self):
        """Begin a referral walk (called for every top-level operation)."""
        self._chain = ReferralChain(self._root_key(), policy_for(self.connection.server))
        self._last_chain_errors = []
        return self._chain

    def end_chain(self):
        self._chain = None

    def get_response(self, message_id, timeout=None, get_request=False):
        """Wrap the stock response loop with referral-chain lifecycle.

        A fresh chain is created for every top-level operation and always
        released afterwards, so the five-hop budget and the visited-target
        set cannot leak from one operation into the next.  Nested referral
        connections already carry the same chain and simply reuse it.
        """
        owns_chain = self._chain is None
        if owns_chain:
            self.start_chain()
        try:
            return SyncStrategy.get_response(
                self, message_id, timeout=timeout, get_request=get_request)
        finally:
            if owns_chain:
                self.end_chain()

    @property
    def chain(self):
        return self._chain

    @property
    def chain_errors(self):
        return tuple(self._last_chain_errors)

    def _ensure_chain(self):
        if self._chain is None:
            self.start_chain()
        return self._chain

    # ------------------------------------------------------------------ #
    # Candidate filtering (replaces BaseStrategy.valid_referral_list)
    # ------------------------------------------------------------------ #
    def valid_referral_list(self, referrals):
        """Return the policy-acceptable targets among a referral response.

        Rejected URIs are recorded (with their reason) instead of silently
        dropped, and they never block later candidates in the same response.
        """
        chain = self._ensure_chain()
        parent_port = self.connection.server.port
        accepted = []
        for uri in referrals:
            target = chain.policy.parse_target(uri, parent_port)
            if target is None:
                self._last_chain_errors.append((uri, 'unparseable LDAP URI'))
                continue
            decision = chain.policy.evaluate_host(target)
            chain.record_decision(target, decision)
            if not decision.allowed:
                self._last_chain_errors.append((uri, decision.reason))
                continue
            accepted.append((target, decision))
        return accepted

    # ------------------------------------------------------------------ #
    # Connection construction
    # ------------------------------------------------------------------ #
    def _referral_tls(self, target, decision):
        """Build the Tls object for a referral target (or None for plaintext).

        A Tls object is needed both for native LDAPS and for a StartTLS
        upgrade of an ldap:// target.  The client certificate/private key are
        only attached when the policy authorises sending credentials to this
        target; an anonymous target never receives the client material.
        """
        parent_server = self.connection.server
        parent_tls = self.connection.tls_started or parent_server.ssl
        needs_tls = target.ssl or (parent_tls and not target.ssl)
        if not needs_tls:
            return None

        include_client_material = decision.send_credentials and parent_server.tls is not None
        if include_client_material:
            return Tls(
                local_private_key_file=parent_server.tls.private_key_file,
                local_certificate_file=parent_server.tls.certificate_file,
                validate=parent_server.tls.validate,
                version=parent_server.tls.version,
                ca_certs_file=parent_server.tls.ca_certs_file,
            )
        # Anonymous LDAPS or anonymous StartTLS: keep the trust/validation
        # settings but never the client certificate and key.
        return Tls(
            validate=parent_server.tls.validate if parent_server.tls else None,
            version=parent_server.tls.version if parent_server.tls else None,
            ca_certs_file=parent_server.tls.ca_certs_file if parent_server.tls else None,
        )

    def _build_referral_server(self, target, decision):
        parent_server = self.connection.server
        tls = self._referral_tls(target, decision)
        raw_rules = getattr(parent_server, '_secure_allowed_referral_hosts', None)
        if self.referral_server_builder is not None:
            return self.referral_server_builder(
                target=target, decision=decision, tls=tls,
                allowed_referral_hosts=raw_rules)
        return Server(
            host=target.host,
            port=target.port,
            use_ssl=target.ssl,
            get_info=parent_server.get_info,
            formatter=parent_server.custom_formatter,
            connect_timeout=parent_server.connect_timeout,
            mode=parent_server.mode,
            # Propagate the same raw configuration so nested referrals keep
            # the exact same security policy.
            allowed_referral_hosts=raw_rules,
            tls=tls,
        )

    def _build_referral_connection(self, referral_server, decision):
        parent = self.connection
        if decision.send_credentials:
            user = parent.user
            password = parent.password
            authentication = parent.authentication
            sasl_mechanism = parent.sasl_mechanism
            sasl_credentials = parent.sasl_credentials
        else:
            # Anonymous-only target: nothing identifying leaves the parent.
            user = None
            password = None
            authentication = ANONYMOUS
            sasl_mechanism = None
            sasl_credentials = None

        kwargs = dict(
            server=referral_server,
            user=user,
            password=password,
            version=parent.version,
            authentication=authentication,
            client_strategy=SYNC,
            auto_referrals=True,
            read_only=parent.read_only,
            check_names=parent.check_names,
            raise_exceptions=parent.raise_exceptions,
            fast_decoder=parent.fast_decoder,
            receive_timeout=parent.receive_timeout,
            sasl_mechanism=sasl_mechanism,
            sasl_credentials=sasl_credentials,
        )
        if self.referral_connection_factory is not None:
            return self.referral_connection_factory(**kwargs)

        # Nested referral connections use the same secure connection class so
        # the policy, hop limit and cache apply recursively.
        from .connection import SecureConnection
        kwargs.pop('client_strategy', None)
        return SecureConnection(**kwargs)

    def _upgrade_starttls(self, referral_connection, target, chain):
        parent_tls = self.connection.tls_started or self.connection.server.ssl
        if not chain.policy.requires_tls_upgrade(parent_tls, target):
            return
        ok = referral_connection.start_tls()
        if self.connection.strategy.thread_safe:
            ok = ok[0]
        chain.policy.check_tls(parent_tls, target, bool(ok))

    # ------------------------------------------------------------------ #
    # Replicates BaseStrategy.create_referral_connection with policy checks
    # ------------------------------------------------------------------ #
    def create_referral_connection(self, referrals):
        """Return ``(target, connection, cache_key)`` for a usable candidate.

        Every candidate is tried in order; a rejected or failing candidate is
        skipped and the next one is attempted.  When no candidate can be used
        a :class:`~ldap3.core.exceptions.LDAPReferralError` subclass is raised
        and the original connection is never silently reused.
        """
        chain = self._ensure_chain()
        candidates = self.valid_referral_list(referrals)
        if not candidates:
            raise ReferralTargetDeniedError(
                'no acceptable referral target among %r; reasons: %r'
                % (referrals, self._last_chain_errors))

        # Preserve ldap3's preference for targets using the same scheme as the
        # parent, while keeping relative order stable (no random choice).
        parent_ssl = self.connection.server.ssl
        candidates.sort(key=lambda item: item[0].ssl != parent_ssl)

        parent_tls = self.connection.tls_started or self.connection.server.ssl
        fingerprint = credential_fingerprint(self.connection)

        last_error = None
        for target, decision in candidates:
            referral_connection = None
            try:
                chain.policy.check_chain(target, chain.visited, chain.hop_count)
            except ReferralPolicyError:
                # Loop/hop-limit violations terminate the whole chain even if
                # other candidates remain: the chain itself is invalid.
                raise

            mode = tls_mode(target.ssl, parent_tls and not target.ssl)
            cache_key = self.referral_cache.build_key(
                target, fingerprint, mode, decision.send_credentials)

            cached = None
            if self.connection.use_referral_cache:
                cached = self.referral_cache.get(cache_key)
            if cached is not None:
                # A cached connection already performed this hop; keep the
                # chain bookkeeping consistent for nested referrals.
                chain.register(target)
                if self.connection.usage:
                    self.connection._usage.referrals_followed += 1
                return target, cached, cache_key

            try:
                referral_server = self._build_referral_server(target, decision)
                referral_connection = self._build_referral_connection(referral_server, decision)
                referral_connection.open()
                # Nested referrals share the exact same chain and cache.
                referral_connection.strategy._chain = chain
                referral_connection.strategy.referral_cache = self.referral_cache
                referral_connection.strategy._last_chain_errors = self._last_chain_errors

                self._upgrade_starttls(referral_connection, target, chain)

                if self.connection.bound:
                    bind_ok = referral_connection.bind()
                    if self.connection.strategy.thread_safe:
                        bind_ok = bind_ok[0]
                    if not bind_ok:
                        raise LDAPReferralError(
                            'bind to referral target %s failed: %s'
                            % (target, referral_connection.last_error))

                chain.register(target)
                if self.connection.use_referral_cache:
                    # Publish immediately so a second operation reuses the
                    # authenticated connection even if the operation layer
                    # (e.g. manual paged-search referral handling) calls this
                    # method directly.
                    self.referral_cache.put(cache_key, referral_connection)
                if self.connection.usage:
                    self.connection._usage.referrals_connections += 1
                    self.connection._usage.referrals_followed += 1
                return target, referral_connection, cache_key
            except ReferralTLSError:
                # A downgrade is a hard policy violation, not a candidate
                # availability problem: surface it immediately.
                self._cleanup_failed(referral_connection)
                raise
            except (ReferralPolicyError, LDAPStartTLSError, LDAPReferralError) as err:
                last_error = err
                self._last_chain_errors.append((target.uri, str(err)))
                self._cleanup_failed(referral_connection)
                continue
            except Exception as err:  # network/socket failures -> next candidate
                last_error = err
                self._last_chain_errors.append((target.uri, '%s: %s' % (type(err).__name__, err)))
                self._cleanup_failed(referral_connection)
                continue

        raise ReferralConnectionError(
            'every referral candidate was rejected or unreachable; last '
            'error: %s; details: %r' % (last_error, self._last_chain_errors))

    @staticmethod
    def _cleanup_failed(connection):
        if connection is None:
            return
        try:
            if not getattr(connection, 'closed', False):
                connection.unbind()
        except Exception:  # pragma: no cover - best effort cleanup
            pass

    # ------------------------------------------------------------------ #
    # Operation execution (replaces BaseStrategy.do_operation_on_referral)
    # ------------------------------------------------------------------ #
    def do_operation_on_referral(self, request, referrals):
        # create_referral_connection raises an LDAPReferralError subclass when
        # nothing is usable; the original connection is never reused silently.
        selected, referral_connection, cache_key = self.create_referral_connection(referrals)
        return self._execute_on_referral(request, selected, referral_connection, cache_key)

    def _execute_on_referral(self, request, selected, referral_connection, cache_key):
        try:
            if request['type'] == 'searchRequest':
                referral_connection.search(
                    selected.base or request['base'],
                    selected.filter or request['filter'],
                    selected.scope or request['scope'],
                    request['dereferenceAlias'],
                    selected.attributes or request['attributes'],
                    request['sizeLimit'],
                    request['timeLimit'],
                    request['typesOnly'],
                    controls=request['controls'])
            elif request['type'] == 'addRequest':
                referral_connection.add(selected.base or request['entry'], None,
                                        request['attributes'], controls=request['controls'])
            elif request['type'] == 'compareRequest':
                referral_connection.compare(selected.base or request['entry'],
                                            request['attribute'], request['value'],
                                            controls=request['controls'])
            elif request['type'] == 'delRequest':
                referral_connection.delete(selected.base or request['entry'],
                                           controls=request['controls'])
            elif request['type'] == 'extendedReq':
                referral_connection.extended(request['name'], request['value'],
                                             controls=request['controls'], no_encode=True)
            elif request['type'] == 'modifyRequest':
                from ldap3.protocol.convert import prepare_changes_for_request
                referral_connection.modify(selected.base or request['entry'],
                                           prepare_changes_for_request(request['changes']),
                                           controls=request['controls'])
            elif request['type'] == 'modDNRequest':
                referral_connection.modify_dn(selected.base or request['entry'],
                                              request['newRdn'], request['deleteOldRdn'],
                                              request['newSuperior'],
                                              controls=request['controls'])
            else:
                raise LDAPReferralError('referral operation not permitted: %s' % request['type'])

            response = referral_connection.response
            result = referral_connection.result
            if self.connection.use_referral_cache:
                self.referral_cache.put(cache_key, referral_connection)
            else:
                referral_connection.unbind()
            return response, result
        except LDAPReferralError:
            self._cleanup_failed(referral_connection)
            self.referral_cache.discard(cache_key)
            raise
