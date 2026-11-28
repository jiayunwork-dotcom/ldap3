"""Exceptions raised by the secure referral layer.

All of them derive from :class:`ldap3.core.exceptions.LDAPReferralError` so
existing code that already handles referral failures keeps working unchanged.
"""

from ldap3.core.exceptions import LDAPReferralError

__all__ = [
    'ReferralPolicyError',
    'ReferralTargetDeniedError',
    'ReferralLoopError',
    'ReferralLimitExceededError',
    'ReferralTLSError',
    'ReferralConnectionError',
]


class ReferralPolicyError(LDAPReferralError):
    """Base class for every security-policy violation in the referral layer."""


class ReferralTargetDeniedError(ReferralPolicyError):
    """A referral target cannot be reached under the configured policy.

    Either no allowed_referral_hosts entry matches the target, or following it
    would leak credentials/TLS material to a target that is only allowed an
    anonymous bind.
    """


class ReferralLoopError(ReferralPolicyError):
    """The same (host, port, scheme) target appears a second time in a chain."""


class ReferralLimitExceededError(ReferralPolicyError):
    """A single referral chain would need more than the permitted hop count."""


class ReferralTLSError(ReferralPolicyError):
    """Following the referral would downgrade an existing TLS-protected session."""


class ReferralConnectionError(ReferralPolicyError):
    """Every acceptable candidate failed while opening/binding/upgrading TLS."""
