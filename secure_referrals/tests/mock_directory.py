"""Mock infrastructure for exercising the secure referral layer offline.

No socket is ever opened.  A fake directory maps (host, port, scheme) targets
to scripted behaviour: what to bind as, which referrals to return and whether
StartTLS would succeed.  The secure strategy's ``referral_connection_factory``
is pointed at :class:`FakeConnection` so every hop is fully observable and the
assertions can verify exactly which credentials and TLS material reached each
target.
"""

from ldap3 import ANONYMOUS, SIMPLE, SASL, SUBTREE

from secure_referrals.strategy import SecureSyncStrategy


class FakeTls(object):
    def __init__(self, private_key_file=None, certificate_file=None,
                 validate=None, version=None, ca_certs_file=None):
        self.private_key_file = private_key_file
        self.certificate_file = certificate_file
        self.validate = validate
        self.version = version
        self.ca_certs_file = ca_certs_file


class FakeServer(object):
    """Stand-in for ldap3.Server: only the attributes the strategy touches."""

    def __init__(self, host, port, ssl, tls=None, referrals=None,
                 start_tls_ok=True, bind_ok=True, get_info=None,
                 custom_formatter=None, connect_timeout=None, mode=None,
                 allowed_referral_hosts=None):
        self.host = host
        self.port = port
        self.ssl = ssl
        self.tls = tls
        self.referrals = list(referrals or [])
        self.start_tls_ok = start_tls_ok
        self.bind_ok = bind_ok
        self.get_info = get_info
        self.custom_formatter = custom_formatter
        self.connect_timeout = connect_timeout
        self.mode = mode
        self.allowed_referral_hosts = allowed_referral_hosts
        self._secure_allowed_referral_hosts = allowed_referral_hosts
        self.custom_formatter = custom_formatter
        # Policy is attached by SecureServer in real code; tests may attach it.
        self._referral_policy = None

    @property
    def name(self):
        scheme = 'ldaps' if self.ssl else 'ldap'
        return '%s://%s:%s' % (scheme, self.host, self.port)


class FakeConnection(object):
    """Records every bind/TLS detail and returns scripted referrals."""

    def __init__(self, server, user=None, password=None, version=3,
                 authentication=ANONYMOUS, sasl_mechanism=None,
                 sasl_credentials=None, **kwargs):
        self.server = server
        self.user = user
        self.password = password
        self.version = version
        self.authentication = authentication
        self.sasl_mechanism = sasl_mechanism
        self.sasl_credentials = sasl_credentials
        self.kwargs = kwargs
        self.bound = False
        self.closed = False
        self.tls_started = False
        self.last_error = None
        self.use_referral_cache = False
        self.usage = None
        # Attributes the strategy reads when building referral connections.
        self.version = version
        self.read_only = False
        self.check_names = False
        self.raise_exceptions = False
        self.fast_decoder = False
        self.receive_timeout = None
        self.response = []
        self.result = {'result': 0, 'description': 'success', 'dn': '',
                       'message': '', 'referrals': None, 'type': 'searchResultDone',
                       'controls': {}}
        # Real strategy attached by the test when this is the root connection.
        self.strategy = None
        self.opened = 0
        self.binds = []
        self.start_tls_calls = 0
        self.unbinds = 0
        self.search_calls = []

    @property
    def thread_safe(self):
        return False

    # ------------------------------------------------------------------ #
    def open(self, *args, **kwargs):
        self.opened += 1
        self.closed = False
        return True

    def bind(self, *args, **kwargs):
        self.binds.append({
            'user': self.user,
            'password': self.password,
            'authentication': self.authentication,
            'sasl_mechanism': self.sasl_mechanism,
            'sasl_credentials': self.sasl_credentials,
            'client_cert': getattr(self.server.tls, 'certificate_file', None)
            if self.server.tls else None,
            'client_key': getattr(self.server.tls, 'private_key_file', None)
            if self.server.tls else None,
            'tls_started': self.tls_started,
        })
        if not self.server.bind_ok:
            self.last_error = 'invalid credentials'
            self.bound = False
            return False
        self.bound = True
        return True

    def start_tls(self, *args, **kwargs):
        self.start_tls_calls += 1
        if self.server.start_tls_ok:
            self.tls_started = True
            return True
        self.last_error = 'startTLS refused'
        return False

    def unbind(self, *args, **kwargs):
        self.unbinds += 1
        self.bound = False
        self.closed = True
        return True

    def search(self, base, search_filter, search_scope=SUBTREE, *args, **kwargs):
        self.search_calls.append((base, search_filter, search_scope))
        self.response = [{'dn': 'cn=entry,%s' % base, 'type': 'searchResEntry'}]
        self.result = {
            'result': 10 if self.server.referrals else 0,
            'description': 'referral' if self.server.referrals else 'success',
            'dn': '', 'message': '',
            'referrals': list(self.server.referrals) if self.server.referrals else None,
            'type': 'searchResultDone', 'controls': {},
        }
        return not bool(self.server.referrals)


class FakeDirectory(object):
    """Registry of fake targets and a factory for FakeConnection objects."""

    def __init__(self):
        self.targets = {}
        self.created_connections = []

    def add_target(self, host, port, scheme='ldap', **kwargs):
        target = FakeServer(host=host, port=port, ssl=(scheme == 'ldaps'), **kwargs)
        self.targets[(host.lower(), port, scheme)] = target
        return target

    def find(self, host, port, scheme):
        return self.targets.get((host.lower(), port, scheme))

    def server_builder(self, target, decision, tls, allowed_referral_hosts):
        """Return the scripted FakeServer while keeping the strategy-built Tls."""
        known = self.find(target.host, target.port, target.scheme)
        if known is None:
            raise AssertionError(
                'unscripted target contacted: %s' % (target,))
        known.tls = tls  # observe what certificate/key the strategy attached
        known.allowed_referral_hosts = allowed_referral_hosts
        known._secure_allowed_referral_hosts = allowed_referral_hosts
        return known

    def factory(self, **kwargs):
        server = kwargs['server']
        scheme = 'ldaps' if server.ssl else 'ldap'
        # Sanity check: every target the strategy dials must be scripted.
        known = self.find(server.host, server.port, scheme)
        if known is None:
            raise AssertionError(
                'unscripted target contacted: %s://%s:%s' % (scheme, server.host, server.port))
        # Use the scripted FakeServer (preserving its referral behaviour) but
        # keep the tls object the strategy actually configured, so assertions
        # can inspect certificate/key propagation.
        scripted = known
        scripted.tls = server.tls
        conn = FakeConnection(server=scripted,
                              user=kwargs.get('user'),
                              password=kwargs.get('password'),
                              authentication=kwargs.get('authentication', ANONYMOUS),
                              sasl_mechanism=kwargs.get('sasl_mechanism'),
                              sasl_credentials=kwargs.get('sasl_credentials'))
        # Give the fake referral connection its own secure strategy (as a real
        # SecureConnection would have); the parent strategy then links the
        # shared chain and cache onto it.
        nested = SecureSyncStrategy(conn)
        nested.referral_connection_factory = self.factory
        nested.referral_server_builder = self.server_builder
        conn.strategy = nested
        self.created_connections.append(conn)
        return conn


def build_strategy(directory, root_server, root_connection, chain_policy=None):
    """Wire a SecureSyncStrategy onto a FakeConnection as the root hop."""
    from secure_referrals.policy import ReferralPolicy
    from secure_referrals.state import policy_for

    if chain_policy is not None:
        root_server._referral_policy = chain_policy
    else:
        root_server._referral_policy = policy_for(root_server)
    root_server.port = root_server.port or 389
    strategy = SecureSyncStrategy(root_connection)
    strategy.referral_connection_factory = directory.factory
    strategy.referral_server_builder = directory.server_builder
    root_connection.strategy = strategy
    root_connection.server = root_server
    return strategy
