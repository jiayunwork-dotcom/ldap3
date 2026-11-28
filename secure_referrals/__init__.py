"""Secure referral chasing for ldap3.

Drop-in replacements for :class:`ldap3.Server`/:class:`ldap3.Connection` that
wrap the stock referral mechanism with a credential and TLS safety policy:

* no ``allowed_referral_hosts`` configured => referrals are still followed, but
  only with anonymous binds;
* only ``('*', True)`` or an exact ``(hostname, True)`` entry authorises
  sending user/password, SASL credentials or the client certificate/key;
* a TLS-protected parent connection can never be downgraded to plaintext;
* referral chains are capped and loops are detected;
* referral connections are cached per target, identity and TLS mode.
"""

from .connection import SecureConnection, SecureServer, secure_paged_search
from .exceptions import (
    ReferralConnectionError,
    ReferralLimitExceededError,
    ReferralLoopError,
    ReferralPolicyError,
    ReferralTargetDeniedError,
    ReferralTLSError,
)
from .policy import MAX_REFERRAL_HOPS, ReferralPolicy
from .state import ReferralChain, ReferralConnectionCache, credential_fingerprint

__all__ = [
    'SecureServer',
    'SecureConnection',
    'secure_paged_search',
    'ReferralPolicy',
    'ReferralChain',
    'ReferralConnectionCache',
    'MAX_REFERRAL_HOPS',
    'credential_fingerprint',
    'ReferralPolicyError',
    'ReferralTargetDeniedError',
    'ReferralLoopError',
    'ReferralLimitExceededError',
    'ReferralTLSError',
    'ReferralConnectionError',
]

__version__ = '1.0.0'
