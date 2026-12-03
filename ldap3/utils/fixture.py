"""
Sanitized search fixtures for Mock replay.

Created on 2026.12.03

Copyright 2013 - 2026 Giovanni Cannata

This file is part of ldap3.

ldap3 is free software: you can redistribute it and/or modify
it under the terms of the GNU Lesser General Public License as published
by the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

ldap3 is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU Lesser General Public License for more details.

You should have received a copy of the GNU Lesser General Public License
along with ldap3 in the COPYING and COPYING.LESSER files.
If not, see <http://www.gnu.org/licenses/>.
"""

import json
import re
import threading
from random import SystemRandom

from .. import SEQUENCE_TYPES
from ..core.exceptions import LDAPDefinitionError, LDAPInvalidDnError
from .dn import parse_dn


#: Attributes carried in a fixture entry, always emitted as lowercase names.
FIXTURE_ATTRIBUTE_NAMES = ('member', 'manager')

#: A replacement label is exactly 32 lowercase hexadecimal characters.
FIXTURE_LABEL_RE = re.compile(r'^[0-9a-f]{32}$')

#: A sanitized fixture DN is a sequence of ``cn=<label>`` RDNs.
FIXTURE_DN_RE = re.compile(r'^cn=[0-9a-f]{32}(?:,cn=[0-9a-f]{32})*$')

_FIXTURE_TOP_LEVEL_KEYS = frozenset(('entries',))
_FIXTURE_ENTRY_KEYS = frozenset(('dn', 'raw'))
_FIXTURE_RAW_KEYS = frozenset(FIXTURE_ATTRIBUTE_NAMES)

_HEX_DIGITS = frozenset('0123456789abcdefABCDEF')
_ATTRIBUTE_MISSING = object()


def _unescape_attribute_value(value):
    """Decode the RFC 4514 escapes of an attribute value returned by
    :func:`ldap3.utils.dn.parse_dn` (``escape=False``).

    Hexadecimal escape pairs are restored to their octets and ordinary
    characters are encoded as UTF-8, so ``cn=a\\,b`` and ``cn=a\\2cb``
    produce the same canonical bytes.
    """
    decoded = bytearray()
    i = 0
    length = len(value)
    while i < length:
        char = value[i]
        if char == '\\':
            if i + 2 < length and value[i + 1] in _HEX_DIGITS and value[i + 2] in _HEX_DIGITS:
                decoded.append(int(value[i + 1:i + 3], 16))
                i += 3
                continue
            if i + 1 < length:  # single-character escape (e.g. ``\\,`` or ``\\\\``)
                decoded.extend(value[i + 1].encode('utf-8'))
                i += 2
                continue
            raise ValueError('trailing escape sequence in DN value')
        decoded.extend(char.encode('utf-8'))
        i += 1
    return bytes(decoded)


def _rdn_levels(parsed_dn):
    """Group the AVAs returned by :func:`parse_dn` into RDN levels.

    Each level is a ``frozenset`` of canonical ``(attribute_name_lower,
    unescaped_value_bytes)`` pairs: AVAs joined by ``+`` belong to the same
    RDN and their order is irrelevant.  Levels are returned from the leftmost
    (leaf) RDN to the root RDN.
    """
    levels = []
    current_rdn = []
    for attribute_type, attribute_value, separator in parsed_dn:
        current_rdn.append((attribute_type.lower(), _unescape_attribute_value(attribute_value)))
        if separator in (',', ''):  # end of the current RDN (',' starts the next level)
            levels.append(frozenset(current_rdn))
            current_rdn = []
    if current_rdn:  # pragma: no cover - parse_dn always supplies a terminator
        levels.append(frozenset(current_rdn))
    return levels


def canonical_suffix_key(dn):
    """Return the identity key of every level of ``dn``.

    The result is a tuple with one element per RDN level (leaf first); each
    element is the tuple of canonical RDNs from that level to the root, i.e.
    the complete suffix identity of the level.  The key honours ASCII
    case-insensitive attribute names, exact comparison of unescaped values
    and unordered AVAs inside a multi-valued RDN.
    """
    if not isinstance(dn, str) or not dn:
        raise ValueError('empty DN')
    try:
        parsed = parse_dn(dn)
    except LDAPInvalidDnError as exc:
        raise ValueError('invalid DN %r: %s' % (dn, exc)) from exc
    levels = _rdn_levels(parsed)
    return tuple(tuple(levels[i:]) for i in range(len(levels)))


class FixtureScope(object):
    """A private, thread-safe namespace for sanitized fixture labels.

    Every DN level is identified by its complete suffix (see
    :func:`canonical_suffix_key`) and is replaced with ``cn=`` followed by
    32 random lowercase hexadecimal characters.  Labels are memoized for the
    lifetime of the scope, so repeated or concurrent exports using the same
    scope assign the same label to the same suffix while distinct suffixes
    always receive distinct labels.

    A new ``FixtureScope`` generates an independent set of random labels;
    the original directory names and the suffix-to-label correspondence are
    never exposed through the public API.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._labels_by_suffix = {}
        self._used_labels = set()
        self._random = SystemRandom()

    def _label_for_suffix(self, suffix_key):
        with self._lock:
            label = self._labels_by_suffix.get(suffix_key)
            if label is None:
                while True:
                    candidate = '%032x' % self._random.getrandbits(128)
                    if candidate not in self._used_labels:
                        self._used_labels.add(candidate)
                        label = candidate
                        break
                self._labels_by_suffix[suffix_key] = label
            return label

    def replace_dn(self, dn):
        """Return the sanitized form of ``dn`` using this scope's labels."""
        suffix_keys = canonical_suffix_key(dn)
        return ','.join('cn=' + self._label_for_suffix(key) for key in suffix_keys)


def _case_insensitive_values(raw_attributes, attribute_name):
    """Return the raw values of ``attribute_name`` from a response's
    ``raw_attributes`` mapping, matching attribute names without regard to
    ASCII case.  Returns the ``_ATTRIBUTE_MISSING`` sentinel when the
    attribute is absent; a present attribute with no values decodes to
    ``None`` or an empty list."""
    if raw_attributes is None:
        return _ATTRIBUTE_MISSING
    target = attribute_name.lower()
    try:
        keys = raw_attributes.keys()
    except AttributeError:
        return _ATTRIBUTE_MISSING
    for key in keys:
        if str(key).lower() == target:
            return raw_attributes[key]
    return _ATTRIBUTE_MISSING


def _reference_dn_from_raw(value):
    """Decode one raw ``member``/``manager`` value as strict UTF-8 and return
    the DN string it contains."""
    if isinstance(value, bytes):
        try:
            return value.decode('utf-8')
        except UnicodeDecodeError as exc:
            raise ValueError('member/manager reference is not valid UTF-8') from exc
    if isinstance(value, str):
        return value
    raise ValueError('member/manager reference must be a UTF-8 encoded DN')


def build_fixture_entries(search_result, scope):
    """Build the sanitized ``entries`` list for a search response sequence.

    Every ``searchResEntry`` is converted to ``{'dn': <sanitized dn>,
    'raw': {'member': [<sanitized dn>, ...], 'manager': [...]}}``.  Only the
    two reference attributes are retained and their names are emitted as
    lowercase strings.  References are mapped through the same scope even
    when their target entry is not part of the exported result.

    :raises ValueError: for an empty or malformed entry/reference DN or for
        a reference value that is not valid UTF-8.  All validation and
        labeling happens before the caller writes anything to a stream.
    """
    if not isinstance(scope, FixtureScope):
        raise TypeError('fixture_scope must be a ldap3.FixtureScope instance')

    fixture_entries = []
    for response in search_result:
        if not isinstance(response, dict) or response.get('type') != 'searchResEntry':
            continue

        original_dn = response.get('dn')
        try:
            sanitized_dn = scope.replace_dn(original_dn)
        except ValueError as exc:
            raise ValueError('unable to sanitize search entry DN %r: %s' % (original_dn, exc)) from exc

        raw_attributes = response.get('raw_attributes')
        fixture_raw = {}
        for attribute_name in FIXTURE_ATTRIBUTE_NAMES:
            values = _case_insensitive_values(raw_attributes, attribute_name)
            if values is _ATTRIBUTE_MISSING:
                continue
            if values is None:  # attribute present but with no values
                fixture_raw[attribute_name] = []
                continue
            if isinstance(values, (str, bytes)) or not isinstance(values, SEQUENCE_TYPES):
                values = [values]
            references = []
            for raw_value in values:
                if raw_value is None:
                    continue
                reference_dn = _reference_dn_from_raw(raw_value)
                try:
                    references.append(scope.replace_dn(reference_dn))
                except ValueError as exc:
                    raise ValueError('unable to sanitize %s reference %r: %s'
                                     % (attribute_name, reference_dn, exc)) from exc
            fixture_raw[attribute_name] = references

        fixture_entries.append({'dn': sanitized_dn, 'raw': fixture_raw})

    return fixture_entries


def _fixture_object_pairs_hook(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise LDAPDefinitionError('invalid fixture JSON: duplicate object key %r' % key)
        result[key] = value
    return result


def read_fixture_json_file(path):
    """Read and parse a fixture JSON file, rejecting duplicate JSON keys."""
    try:
        with open(path, 'r', encoding='utf-8') as fixture_file:
            return json.load(fixture_file, object_pairs_hook=_fixture_object_pairs_hook)
    except LDAPDefinitionError:
        raise
    except ValueError as exc:  # json.JSONDecodeError and UnicodeDecodeError are ValueErrors
        raise LDAPDefinitionError('invalid fixture JSON file %r: %s' % (path, exc)) from exc


def _validate_fixture_dn(value, context):
    if not isinstance(value, str) or not FIXTURE_DN_RE.match(value):
        raise LDAPDefinitionError('invalid fixture %s: %r is not a sanitized cn=<32 hex> DN'
                                  % (context, value))


def validate_fixture_definition(definition):
    """Strictly validate a parsed fixture document.

    Returns a list of ``(dn, raw)`` plans where ``raw`` is a dict mapping
    the lowercase ``member``/``manager`` names to lists of sanitized DN
    strings.  Any structural, type or label-format problem raises
    :class:`LDAPDefinitionError`.
    """
    if not isinstance(definition, dict) or set(definition.keys()) != _FIXTURE_TOP_LEVEL_KEYS:
        raise LDAPDefinitionError('invalid fixture definition: top level must contain only an "entries" array')

    entries = definition['entries']
    if not isinstance(entries, list):
        raise LDAPDefinitionError('invalid fixture definition: "entries" must be a list')

    plans = []
    for index, entry in enumerate(entries):
        context = 'entries[%d]' % index
        if not isinstance(entry, dict) or set(entry.keys()) != _FIXTURE_ENTRY_KEYS:
            raise LDAPDefinitionError('invalid fixture %s: each entry must contain exactly "dn" and "raw"' % context)

        dn = entry['dn']
        _validate_fixture_dn(dn, context + '.dn')

        raw = entry['raw']
        if not isinstance(raw, dict) or set(raw.keys()) - _FIXTURE_RAW_KEYS:
            raise LDAPDefinitionError('invalid fixture %s.raw: only "member" and "manager" '
                                      'string lists are allowed' % context)

        plan_raw = {}
        for attribute_name in FIXTURE_ATTRIBUTE_NAMES:
            if attribute_name not in raw:
                continue
            values = raw[attribute_name]
            if not isinstance(values, list) or any(not isinstance(reference, str) for reference in values):
                raise LDAPDefinitionError('invalid fixture %s.raw.%s: must be a list of strings'
                                          % (context, attribute_name))
            for reference_index, reference in enumerate(values):
                _validate_fixture_dn(reference, '%s.raw.%s[%d]' % (context, attribute_name, reference_index))
            plan_raw[attribute_name] = list(values)

        plans.append((dn, plan_raw))

    return plans
