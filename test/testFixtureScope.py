"""
Tests for sanitized FixtureScope export/import (LDAP search replay fixtures).

The tests use only the in-repository Mock strategy (Server('dummy') /
MOCK_SYNC, no schema) and DN strings in the style of testDnParsing.py.
They do not require an external LDAP server or the test.config lab setup.
"""

# Created on 2026.12.03
#
# Copyright 2013 - 2026 Giovanni Cannata
#
# This file is part of ldap3.
#
# ldap3 is free software: you can redistribute it and/or modify
# it under the terms of the GNU Lesser General Public License as published
# by the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# ldap3 is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Lesser General Public License for more details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with ldap3 in the COPYING and COPYING.LESSER files.
# If not, see <http://www.gnu.org/licenses/>.

import base64
import io
import json
import os
import tempfile
import threading
import unittest

import ldap3
from ldap3 import Server, Connection, MOCK_SYNC, SUBTREE, FixtureScope, OFFLINE_SLAPD_2_4
from ldap3.core.exceptions import LDAPDefinitionError
from ldap3.utils.fixture import canonical_suffix_key, FIXTURE_DN_RE


def label(n):
    """A valid single-level sanitized DN built from an integer seed."""
    return 'cn=' + ('%032x' % n)


def multi_dn(*seeds):
    return ','.join(label(seed) for seed in seeds)


def decode_ldif(text):
    """Minimal RFC 2849 LDIF content decoder used to verify the LDIF export."""
    unfolded = []
    for line in text.split('\n'):
        if line.startswith(' ') and unfolded:
            unfolded[-1] += line[1:]
        else:
            unfolded.append(line)

    records = []
    current = None
    for line in unfolded:
        if line == '':
            if current is not None:
                records.append(current)
                current = None
            continue
        if line.startswith('#') or line[:7].lower() == 'version':
            continue
        if ':' not in line:
            continue
        name, _, value = line.partition(':')
        name = name.lower()
        if value.startswith('::'):
            value = base64.b64decode(value[2:].strip()).decode('utf-8')
        else:
            value = value[1:] if value.startswith(' ') else value
        if current is None:
            current = {'dn': '', 'raw': {}}
        if name == 'dn':
            current['dn'] = value
        else:
            current['raw'].setdefault(name, []).append(value)
    if current is not None:
        records.append(current)
    return records


def make_mock(server_name='fixture-test', schema=None):
    server = Server(server_name, get_info=schema) if schema else Server(server_name)
    connection = Connection(server, client_strategy=MOCK_SYNC)
    connection.open()
    return server, connection


def write_json_file(directory, document, name='fixture.json', raw_text=None):
    path = os.path.join(directory, name)
    with open(path, 'w', encoding='utf-8') as handle:
        if raw_text is not None:
            handle.write(raw_text)
        else:
            json.dump(document, handle)
    return path


# A rich, hierarchy-shaped source DIT with forward references and DN escaping.
SOURCE_ENTRIES = [
    ('cn=alice,ou=users,dc=example,dc=com',
     {'member': ['cn=bob,ou=users,dc=example,dc=com',
                 'cn=carol,ou=groups,dc=example,dc=com',
                 'cn=dan\\2ca,ou=users,dc=example,dc=com'],
      'manager': ['cn=boss,ou=managers,dc=example,dc=com']}),
    ('cn=bob,ou=users,dc=example,dc=com', {'sn': 'Bob'}),
    ('cn=carol,ou=groups,dc=example,dc=com', {}),
    ('cn=boss,ou=managers,dc=example,dc=com', {}),
    ('cn=dan\\,a,ou=users,dc=example,dc=com', {'sn': 'Dana'}),
]

ORIGINAL_TOKENS = ['alice', 'bob', 'carol', 'boss', 'dana', 'users', 'groups',
                  'managers', 'example', 'com']


class FixtureScopeLabelTest(unittest.TestCase):
    def test_fixture_scope_is_exported(self):
        self.assertIs(ldap3.FixtureScope, FixtureScope)
        from ldap3.utils import fixture as fixture_module
        self.assertIs(fixture_module.FixtureScope, FixtureScope)

    def test_labels_have_required_format(self):
        scope = FixtureScope()
        for dn in ['cn=admin', 'cn=alice,ou=users,dc=example,dc=com',
                   'cn=a+sn=b,ou=x,dc=y', 'cn=us\\,er,ou=o']:
            replaced = scope.replace_dn(dn)
            self.assertRegex(replaced, FIXTURE_DN_RE)
            for rdn in replaced.split(','):
                self.assertRegex(rdn, r'^cn=[0-9a-f]{32}$')

    def test_hierarchy_shared_suffixes_get_same_label(self):
        scope = FixtureScope()
        alice = scope.replace_dn('cn=alice,ou=users,dc=example,dc=com')
        bob = scope.replace_dn('cn=bob,ou=users,dc=example,dc=com')
        carol = scope.replace_dn('cn=carol,ou=groups,dc=example,dc=com')
        alice_levels = alice.split(',')
        bob_levels = bob.split(',')
        carol_levels = carol.split(',')
        # leaf labels differ
        self.assertNotEqual(alice_levels[0], bob_levels[0])
        self.assertNotEqual(alice_levels[0], carol_levels[0])
        # the shared ou=users suffix level and the dc levels are identical
        self.assertEqual(alice_levels[1:], bob_levels[1:])
        # the dc=example,dc=com suffix is shared by every entry
        self.assertEqual(alice_levels[2:], carol_levels[2:])
        self.assertEqual(alice_levels[-1], bob_levels[-1])
        self.assertEqual(alice_levels[-1], carol_levels[-1])

    def test_attribute_names_are_ascii_case_insensitive(self):
        scope = FixtureScope()
        lower = scope.replace_dn('cn=alice,ou=users,dc=example,dc=com')
        upper = scope.replace_dn('CN=alice,OU=users,DC=example,DC=com')
        mixed = scope.replace_dn('Cn=alice,Ou=users,Dc=example,Dc=com')
        self.assertEqual(lower, upper)
        self.assertEqual(lower, mixed)

    def test_escaped_values_are_unescaped_before_exact_compare(self):
        scope = FixtureScope()
        comma_escape = scope.replace_dn('cn=dan\\,a,ou=users,dc=example,dc=com')
        hex_escape = scope.replace_dn('cn=dan\\2ca,ou=users,dc=example,dc=com')
        self.assertEqual(comma_escape, hex_escape)
        # a different literal value is a different identity (values stay exact)
        other = scope.replace_dn('cn=dan\\2cb,ou=users,dc=example,dc=com')
        self.assertNotEqual(comma_escape, other)

    def test_multi_rdn_attribute_order_is_irrelevant(self):
        scope = FixtureScope()
        first = scope.replace_dn('cn=alice+sn=smith,ou=users,dc=example,dc=com')
        second = scope.replace_dn('sn=smith+cn=alice,ou=users,dc=example,dc=com')
        self.assertEqual(first, second)
        # the collapsed RDN is still a single cn=<label> level
        self.assertEqual(len(first.split(',')), 4)

    def test_new_scope_generates_independent_labels(self):
        dn = 'cn=alice,ou=users,dc=example,dc=com'
        scope1 = FixtureScope()
        scope2 = FixtureScope()
        self.assertNotEqual(scope1.replace_dn(dn), scope2.replace_dn(dn))
        # each scope is internally stable across calls
        self.assertEqual(scope1.replace_dn(dn), scope1.replace_dn(dn))

    def test_distinct_suffixes_never_share_a_label(self):
        scope = FixtureScope()
        dns = ['cn=user%03d,ou=dept%d,dc=example,dc=com' % (i, i % 7) for i in range(300)]
        for dn in dns:
            scope.replace_dn(dn)
        key_to_label = dict(scope._labels_by_suffix)
        self.assertEqual(len(key_to_label), len(set(key_to_label.values())))

    def test_concurrent_replacements_are_consistent(self):
        scope = FixtureScope()
        dns = ['cn=user%03d,ou=dept%d,dc=example,dc=com' % (i, i % 5) for i in range(200)]
        expected = {dn: scope.replace_dn(dn) for dn in dns}
        results = {}
        errors = []

        def worker():
            try:
                results[threading.get_ident()] = {dn: scope.replace_dn(dn) for dn in dns}
            except Exception as exc:  # pragma: no cover - reported below
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)
            self.assertFalse(thread.is_alive())
        self.assertFalse(errors)
        for result in results.values():
            self.assertEqual(result, expected)

    def test_canonical_key_shape(self):
        key = canonical_suffix_key('cn=a,ou=u,dc=e,dc=c')
        self.assertEqual(len(key), 4)  # one suffix tuple per level


class FixtureExportJSONTest(unittest.TestCase):
    def setUp(self):
        self.server, self.conn = make_mock('export-json-source')
        for dn, attributes in SOURCE_ENTRIES:
            self.assertTrue(self.conn.strategy.add_entry(dn, attributes))
        self.assertTrue(self.conn.search('dc=example,dc=com', '(cn=*)', search_scope=SUBTREE,
                                         attributes=['member', 'manager']))
        self.scope = FixtureScope()
        self.json_text = self.conn.response_to_json(fixture_scope=self.scope)
        self.document = json.loads(self.json_text)

    def tearDown(self):
        self.conn.unbind()

    def test_top_level_shape(self):
        self.assertEqual(set(self.document.keys()), {'entries'})
        self.assertEqual(len(self.document['entries']), len(SOURCE_ENTRIES))
        for entry in self.document['entries']:
            self.assertEqual(set(entry.keys()), {'dn', 'raw'})
            self.assertIsInstance(entry['dn'], str)
            self.assertRegex(entry['dn'], FIXTURE_DN_RE)
            self.assertIsInstance(entry['raw'], dict)
            for attr, values in entry['raw'].items():
                self.assertIn(attr, ('member', 'manager'))
                self.assertEqual(attr, attr.lower())
                self.assertIsInstance(values, list)
                for value in values:
                    self.assertIsInstance(value, str)
                    self.assertRegex(value, FIXTURE_DN_RE)

    def test_no_original_names_or_values_leak(self):
        for token in ORIGINAL_TOKENS:
            self.assertNotIn(token, self.json_text.lower().replace('\\', ''),
                             'original token %r leaked into fixture JSON' % token)
        # the scope must not expose a public mapping table
        public_state = {name for name in vars(self.scope) if not name.startswith('_')}
        self.assertEqual(public_state, set())

    def test_references_match_target_labels_including_escaped_forms(self):
        by_dn = {entry['dn']: entry['raw'] for entry in self.document['entries']}
        # locate the sanitized Dana entry (its leaf label is the one derived
        # from the canonical key of cn=dan\,a,...)
        dana_leaf_suffix = canonical_suffix_key('cn=dan\\,a,ou=users,dc=example,dc=com')[0]
        dana_leaf_rdn = 'cn=' + self.scope._label_for_suffix(dana_leaf_suffix)
        dana_dn = next(dn for dn in by_dn if dn.split(',')[0] == dana_leaf_rdn)
        dana_entry = next(entry for entry in self.document['entries'] if entry['dn'] == dana_dn)
        self.assertEqual(dana_entry['raw'].get('member'), [])

        alice = next(entry for entry in self.document['entries']
                     if any('member' in entry['raw'] and entry['raw']['member']))
        member_dns = alice['raw']['member']
        # the hex-escaped reference to Dana maps exactly to Dana's exported DN
        self.assertIn(dana_dn, member_dns)
        # every reference resolves to a label DN present in the same scope mapping
        for ref in member_dns + alice['raw'].get('manager', []):
            self.assertRegex(ref, FIXTURE_DN_RE)

    def test_forward_reference_to_unexported_entry_still_maps(self):
        # A response containing only Alice, with a member pointing at an entry
        # that is not part of the exported search result.
        alice_response = [resp for resp in self.conn.response
                          if resp['dn'] == 'cn=alice,ou=users,dc=example,dc=com'][0]
        scope = FixtureScope()
        text = self.conn.response_to_json(search_result=[alice_response], fixture_scope=scope)
        doc = json.loads(text)
        self.assertEqual(len(doc['entries']), 1)
        alice_fixture = doc['entries'][0]
        ghost = 'cn=ghost,ou=users,dc=example,dc=com'
        # add the ghost reference into a synthetic response
        synthetic = [{'type': 'searchResEntry',
                      'dn': 'cn=alice,ou=users,dc=example,dc=com',
                      'raw_attributes': {'member': [b'cn=ghost,ou=users,dc=example,dc=com']}}]
        text2 = self.conn.response_to_json(search_result=synthetic, fixture_scope=scope)
        doc2 = json.loads(text2)
        expected_ghost = scope.replace_dn(ghost)
        self.assertEqual(doc2['entries'][0]['raw']['member'], [expected_ghost])
        # and a later export of the ghost target with the same scope agrees
        ghost_text = self.conn.response_to_json(
            search_result=[{'type': 'searchResEntry', 'dn': ghost, 'raw_attributes': {}}],
            fixture_scope=scope)
        ghost_doc = json.loads(ghost_text)
        self.assertEqual(ghost_doc['entries'][0]['dn'], expected_ghost)

    def test_same_scope_repeated_exports_are_identical(self):
        second = json.loads(self.conn.response_to_json(fixture_scope=self.scope))
        self.assertEqual(self.document, second)

    def test_concurrent_exports_share_scope_labels(self):
        server, conn = make_mock('export-concurrent-source')
        try:
            for dn, attributes in SOURCE_ENTRIES:
                conn.strategy.add_entry(dn, attributes)
            scope = FixtureScope()
            outputs = []
            errors = []
            lock = threading.Lock()

            def export_worker():
                try:
                    c = Connection(server, client_strategy=MOCK_SYNC)
                    c.open()
                    c.search('dc=example,dc=com', '(cn=*)', search_scope=SUBTREE,
                             attributes=['member', 'manager'])
                    text = c.response_to_json(fixture_scope=scope)
                    doc = json.loads(text)
                    with lock:
                        outputs.append({e['dn']: e['raw'] for e in doc['entries']})
                    c.unbind()
                except Exception as exc:  # pragma: no cover
                    with lock:
                        errors.append(exc)

            threads = [threading.Thread(target=export_worker) for _ in range(6)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(20)
                self.assertFalse(thread.is_alive())
            self.assertFalse(errors, errors)
            self.assertEqual(len(outputs), 6)
            reference = outputs[0]
            for output in outputs[1:]:
                self.assertEqual(output, reference)
        finally:
            conn.unbind()

    def test_stream_receives_complete_json(self):
        stream = io.StringIO()
        text = self.conn.response_to_json(fixture_scope=FixtureScope(), stream=stream)
        self.assertEqual(stream.getvalue(), text)
        json.loads(stream.getvalue())

    def test_bad_entry_dn_raises_value_error_and_writes_nothing(self):
        for bad_dn in ['', 'cn=bad,ou=,dc=x', 'not-a-dn', 'cn=', 'cn=ok,,dc=x']:
            stream = io.StringIO()
            response = [{'type': 'searchResEntry', 'dn': bad_dn, 'raw_attributes': {}}]
            with self.assertRaises(ValueError):
                self.conn.response_to_json(search_result=response, fixture_scope=FixtureScope(), stream=stream)
            self.assertEqual(stream.getvalue(), '')

    def test_bad_reference_dn_raises_value_error_and_writes_nothing(self):
        response = [{'type': 'searchResEntry', 'dn': 'cn=ok,dc=example,dc=com',
                     'raw_attributes': {'manager': [b'not a valid dn']}}]
        stream = io.StringIO()
        with self.assertRaises(ValueError):
            self.conn.response_to_json(search_result=response, fixture_scope=FixtureScope(), stream=stream)
        self.assertEqual(stream.getvalue(), '')

    def test_non_utf8_reference_raises_value_error(self):
        response = [{'type': 'searchResEntry', 'dn': 'cn=ok,dc=example,dc=com',
                     'raw_attributes': {'member': [b'cn=\xff\xfe,dc=example,dc=com']}}]
        for method in ('json', 'ldif'):
            stream = io.StringIO()
            with self.assertRaises(ValueError):
                if method == 'json':
                    self.conn.response_to_json(search_result=response, fixture_scope=FixtureScope(), stream=stream)
                else:
                    self.conn.response_to_ldif(search_result=response, fixture_scope=FixtureScope(), stream=stream)
            self.assertEqual(stream.getvalue(), '')

    def test_case_insensitive_attribute_name_in_raw(self):
        response = [{'type': 'searchResEntry', 'dn': 'cn=root,dc=example,dc=com',
                     'raw_attributes': {'MEMBER': [b'cn=ref,dc=example,dc=com'],
                                        'Manager': [b'cn=boss,dc=example,dc=com']}}]
        doc = json.loads(self.conn.response_to_json(search_result=response, fixture_scope=FixtureScope()))
        raw = doc['entries'][0]['raw']
        self.assertEqual(set(raw.keys()), {'member', 'manager'})
        self.assertEqual(len(raw['member']), 1)
        self.assertEqual(len(raw['manager']), 1)

    def test_wrong_scope_type_raises_type_error(self):
        with self.assertRaises(TypeError):
            self.conn.response_to_json(fixture_scope=object())
        with self.assertRaises(TypeError):
            self.conn.response_to_ldif(fixture_scope=object())

    def test_omitting_scope_keeps_legacy_json_shape(self):
        text = self.conn.response_to_json()
        doc = json.loads(text)
        self.assertIn('attributes', doc['entries'][0])
        self.assertNotIn('raw', doc['entries'][0])

    def test_omitting_scope_keeps_legacy_ldif_with_real_dn(self):
        ldif = self.conn.response_to_ldif()
        self.assertIn('version: 1', ldif)
        self.assertIn('cn=alice,ou=users,dc=example,dc=com', ldif)
        self.assertNotIn('fixture', ldif.lower())


class FixtureExportLDIFTest(unittest.TestCase):
    def setUp(self):
        self.server, self.conn = make_mock('export-ldif-source')
        for dn, attributes in SOURCE_ENTRIES:
            self.conn.strategy.add_entry(dn, attributes)
        self.conn.search('dc=example,dc=com', '(cn=*)', search_scope=SUBTREE,
                         attributes=['member', 'manager'])
        self.scope = FixtureScope()
        self.json_doc = json.loads(self.conn.response_to_json(fixture_scope=self.scope))
        self.ldif_text = self.conn.response_to_ldif(fixture_scope=self.scope)
        self.records = decode_ldif(self.ldif_text)

    def tearDown(self):
        self.conn.unbind()

    def test_ldif_header_and_record_count(self):
        self.assertTrue(self.ldif_text.startswith('version: 1'))
        self.assertEqual(len(self.records), len(self.json_doc['entries']))

    def test_ldif_decodes_to_same_dn_and_values_as_json(self):
        json_by_dn = {entry['dn']: entry['raw'] for entry in self.json_doc['entries']}
        ldif_by_dn = {record['dn']: record['raw'] for record in self.records}
        self.assertEqual(set(json_by_dn), set(ldif_by_dn))
        for dn, raw in json_by_dn.items():
            ldif_raw = ldif_by_dn[dn]
            self.assertEqual(set(ldif_raw) <= {'member', 'manager'}, True)
            for attribute in ('member', 'manager'):
                self.assertEqual(ldif_raw.get(attribute, []), raw.get(attribute, []),
                                 'mismatch for %s on %s' % (attribute, dn))

    def test_ldif_stream_atomic_on_error(self):
        bad = [{'type': 'searchResEntry', 'dn': 'bad dn', 'raw_attributes': {}}]
        stream = io.StringIO()
        with self.assertRaises(ValueError):
            self.conn.response_to_ldif(search_result=bad, fixture_scope=FixtureScope(), stream=stream)
        self.assertEqual(stream.getvalue(), '')

    def test_ldif_stream_contains_document(self):
        stream = io.StringIO()
        returned = self.conn.response_to_ldif(fixture_scope=self.scope, stream=stream)
        self.assertIn('version: 1', stream.getvalue())
        self.assertIn(returned.split('\n')[1], stream.getvalue())


class FixtureImportTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_path = self.tmp.name
        self.src_server, self.src = make_mock('import-source')
        for dn, attributes in SOURCE_ENTRIES:
            self.src.strategy.add_entry(dn, attributes)
        self.src.search('dc=example,dc=com', '(cn=*)', search_scope=SUBTREE,
                        attributes=['member', 'manager'])
        self.scope = FixtureScope()
        self.fixture_json = self.src.response_to_json(fixture_scope=self.scope)
        self.fixture_path = write_json_file(self.tmp_path, None, name='fixture.json',
                                            raw_text=self.fixture_json)
        self.dst_server, self.dst = make_mock('import-target')

    def tearDown(self):
        self.src.unbind()
        self.dst.unbind()
        self.tmp.cleanup()

    def test_import_returns_none_and_replays(self):
        result = self.dst.strategy.entries_from_json(self.fixture_path, fixture=True)
        self.assertIsNone(result)
        doc = json.loads(self.fixture_json)
        for entry in doc['entries']:
            self.assertIn(entry['dn'], self.dst.strategy.entries)
            stored = self.dst.strategy.entries[entry['dn']]
            for attribute in ('member', 'manager'):
                expected = [value.encode('utf-8') for value in entry['raw'].get(attribute, [])]
                actual = stored.get(attribute, [])
                if actual is None:
                    actual = []
                self.assertEqual(list(actual), expected)

    def test_replayed_search_returns_sanitized_references(self):
        self.dst.strategy.entries_from_json(self.fixture_path, fixture=True)
        self.assertTrue(self.dst.search('', '(cn=*)', search_scope=SUBTREE,
                                       attributes=['member', 'manager']))
        doc = json.loads(self.fixture_json)
        expected = {entry['dn']: entry['raw'] for entry in doc['entries']}
        seen = {}
        for response in self.dst.response:
            raw = response['raw_attributes']
            groups = {}
            for attribute in ('member', 'manager'):
                values = raw.get(attribute)
                groups[attribute] = [v.decode('utf-8') for v in values] if values else []
            seen[response['dn']] = groups
        for dn, raw in expected.items():
            self.assertIn(dn, seen)
            for attribute in ('member', 'manager'):
                self.assertEqual(seen[dn][attribute], raw.get(attribute, []))

    def test_references_may_be_imported_before_targets(self):
        ref_dn = multi_dn(100, 101)
        target_dn = multi_dn(100, 102)  # shares the first (root) suffix label
        document = {'entries': [
            {'dn': target_dn, 'raw': {'member': [ref_dn]}},
            {'dn': ref_dn, 'raw': {}},
        ]}
        path = write_json_file(self.tmp_path, document, name='order.json')
        self.assertIsNone(self.dst.strategy.entries_from_json(path, fixture=True))
        self.assertIn(target_dn, self.dst.strategy.entries)
        self.assertIn(ref_dn, self.dst.strategy.entries)
        self.assertEqual(self.dst.strategy.entries[target_dn]['member'], [ref_dn.encode('utf-8')])

    def test_reimport_is_idempotent_and_skips_identical_groups(self):
        self.assertIsNone(self.dst.strategy.entries_from_json(self.fixture_path, fixture=True))
        size_after_first = len(self.dst.strategy.entries)
        self.assertIsNone(self.dst.strategy.entries_from_json(self.fixture_path, fixture=True))
        self.assertEqual(len(self.dst.strategy.entries), size_after_first)

    def test_missing_and_empty_lists_are_equivalent(self):
        dn_empty = label(200)
        self.dst.strategy.add_entry(dn_empty, {})  # no member/manager attributes
        # explicit empty lists in the file match the absent attributes
        path1 = write_json_file(self.tmp_path,
                                {'entries': [{'dn': dn_empty, 'raw': {'member': [], 'manager': []}}]},
                                name='empty1.json')
        self.dst.strategy.entries_from_json(path1, fixture=True)
        # missing groups in the file also match
        path2 = write_json_file(self.tmp_path,
                                {'entries': [{'dn': dn_empty, 'raw': {}}]},
                                name='empty2.json')
        self.dst.strategy.entries_from_json(path2, fixture=True)

        dn_stored_empty = label(201)
        self.dst.strategy.add_entry(dn_stored_empty, {'member': [], 'manager': []})
        path3 = write_json_file(self.tmp_path,
                                {'entries': [{'dn': dn_stored_empty, 'raw': {}}]},
                                name='empty3.json')
        self.dst.strategy.entries_from_json(path3, fixture=True)

    def test_same_name_different_values_raises_and_batch_not_written(self):
        existing_dn = label(300)
        ref_a = label(301)
        ref_b = label(302)
        self.dst.strategy.add_entry(existing_dn, {'member': [ref_a]})
        new_before = label(303)
        new_after = label(304)
        document = {'entries': [
            {'dn': new_before, 'raw': {}},
            {'dn': existing_dn, 'raw': {'member': [ref_b]}},  # item-by-item mismatch
            {'dn': new_after, 'raw': {}},
        ]}
        path = write_json_file(self.tmp_path, document, name='conflict.json')
        with self.assertRaises(LDAPDefinitionError):
            self.dst.strategy.entries_from_json(path, fixture=True)
        self.assertNotIn(new_before, self.dst.strategy.entries)
        self.assertNotIn(new_after, self.dst.strategy.entries)
        # the conflicting existing entry is untouched
        self.assertEqual(self.dst.strategy.entries[existing_dn]['member'], [ref_a.encode('utf-8')])

    def test_different_order_of_reference_values_is_conflict(self):
        dn = label(400)
        r1, r2 = label(401), label(402)
        self.dst.strategy.add_entry(dn, {'member': [r1, r2]})
        path = write_json_file(self.tmp_path,
                               {'entries': [{'dn': dn, 'raw': {'member': [r2, r1]}}]},
                               name='order-conflict.json')
        with self.assertRaises(LDAPDefinitionError):
            self.dst.strategy.entries_from_json(path, fixture=True)

    def test_schema_target_is_rejected_without_writes(self):
        schema_server, schema_conn = make_mock('import-schema-target', schema=OFFLINE_SLAPD_2_4)
        try:
            self.assertIsNotNone(schema_server.schema)
            before = set(schema_conn.strategy.entries.keys())
            with self.assertRaises(LDAPDefinitionError):
                schema_conn.strategy.entries_from_json(self.fixture_path, fixture=True)
            self.assertEqual(set(schema_conn.strategy.entries.keys()), before)
        finally:
            schema_conn.unbind()

    def test_empty_entries_batch_is_accepted(self):
        path = write_json_file(self.tmp_path, {'entries': []}, name='empty-batch.json')
        self.assertIsNone(self.dst.strategy.entries_from_json(path, fixture=True))

    def test_strict_format_rejections(self):
        good_dn = label(500)
        good_ref = label(501)
        bad_documents = [
            ('top-level-list', []),
            ('top-level-empty', {}),
            ('entries-not-list', {'entries': {}}),
            ('entry-missing-keys', {'entries': [{}]}),
            ('entry-extra-key', {'entries': [{'dn': good_dn, 'raw': {}, 'extra': 1}]}),
            ('top-level-extra-key', {'entries': [], 'extra': 1}),
            ('dn-uppercase', {'entries': [{'dn': 'cn=' + 'A' * 32, 'raw': {}}]}),
            ('dn-wrong-length', {'entries': [{'dn': 'cn=' + 'a' * 31, 'raw': {}}]}),
            ('dn-wrong-attr', {'entries': [{'dn': 'uid=' + 'a' * 32, 'raw': {}}]}),
            ('dn-bad-hierarchy', {'entries': [{'dn': good_dn + ',ou=workers', 'raw': {}}]}),
            ('dn-empty', {'entries': [{'dn': '', 'raw': {}}]}),
            ('raw-not-dict', {'entries': [{'dn': good_dn, 'raw': []}]}),
            ('raw-extra-attribute', {'entries': [{'dn': good_dn, 'raw': {'sn': ['x']}}]}),
            ('raw-uppercase-name', {'entries': [{'dn': good_dn, 'raw': {'Member': [good_ref]}}]}),
            ('member-not-list', {'entries': [{'dn': good_dn, 'raw': {'member': good_ref}}]}),
            ('member-non-string', {'entries': [{'dn': good_dn, 'raw': {'member': [123]}}]}),
            ('member-bad-label', {'entries': [{'dn': good_dn, 'raw': {'member': ['cn=not-a-label']}}]}),
            ('manager-bad-label', {'entries': [{'dn': good_dn, 'raw': {'manager': ['cn=' + 'z' * 32]}}]}),
        ]
        for name, document in bad_documents:
            with self.subTest(case=name):
                path = write_json_file(self.tmp_path, document, name='bad-%s.json' % name)
                before = len(self.dst.strategy.entries)
                with self.assertRaises(LDAPDefinitionError):
                    self.dst.strategy.entries_from_json(path, fixture=True)
                self.assertEqual(len(self.dst.strategy.entries), before)

    def test_duplicate_json_keys_and_malformed_json_rejected(self):
        dup_text = ('{"entries":[{"dn":"%s","dn":"%s","raw":{}}]}' % (label(600), label(601)))
        path = write_json_file(self.tmp_path, None, name='dup.json', raw_text=dup_text)
        with self.assertRaises(LDAPDefinitionError):
            self.dst.strategy.entries_from_json(path, fixture=True)

        bad_text = '{this is not json'
        path = write_json_file(self.tmp_path, None, name='malformed.json', raw_text=bad_text)
        with self.assertRaises(LDAPDefinitionError):
            self.dst.strategy.entries_from_json(path, fixture=True)

    def test_legacy_entries_from_json_still_works(self):
        legacy = {'entries': [{'dn': 'cn=legacy-user,ou=test,o=lab',
                               'raw': {'sn': ['Legacy Surname'],
                                       'member': ['cn=legacy-ref,ou=test,o=lab']}}]}
        path = write_json_file(self.tmp_path, legacy, name='legacy.json')
        # fixture defaults to False: the original permissive loader is unchanged
        self.assertIsNone(self.dst.strategy.entries_from_json(path))
        self.assertIn('cn=legacy-user,ou=test,o=lab', self.dst.strategy.entries)
        self.assertEqual(self.dst.strategy.entries['cn=legacy-user,ou=test,o=lab']['sn'],
                         [b'Legacy Surname'])

    def test_legacy_raw_json_export_round_trip(self):
        legacy_server, legacy_conn = make_mock('legacy-roundtrip-source')
        try:
            legacy_conn.strategy.add_entry('cn=legacy,ou=lab', {'sn': 'legacy-sn'})
            self.assertTrue(legacy_conn.search('ou=lab', '(cn=legacy)', SUBTREE, attributes=['sn']))
            text = legacy_conn.response_to_json(raw=True)
            path = write_json_file(self.tmp_path, None, name='legacy-export.json', raw_text=text)
            replay_server, replay_conn = make_mock('legacy-roundtrip-target')
            try:
                replay_conn.strategy.entries_from_json(path)
                self.assertIn('cn=legacy,ou=lab', replay_conn.strategy.entries)
                self.assertEqual(replay_conn.strategy.entries['cn=legacy,ou=lab']['sn'],
                                 [b'legacy-sn'])
            finally:
                replay_conn.unbind()
        finally:
            legacy_conn.unbind()

    def test_concurrent_searches_see_only_before_or_after_batch(self):
        atomic_server, importer = make_mock('atomic-import')
        try:
            importer.strategy.add_entry('cn=baseline,ou=root', {})
            batch_size = 150
            document = {'entries': [{'dn': label(700 + i), 'raw': {}} for i in range(batch_size)]}
            batch_path = write_json_file(self.tmp_path, document, name='atomic-batch.json')

            stop = threading.Event()
            counts = []
            errors = []
            counts_lock = threading.Lock()

            def search_worker():
                connection = Connection(atomic_server, client_strategy=MOCK_SYNC)
                connection.open()
                try:
                    while not stop.is_set():
                        try:
                            connection.search('', '(cn=*)', search_scope=SUBTREE, attributes=['cn'])
                            with counts_lock:
                                counts.append(len(connection.response))
                        except Exception as exc:  # pragma: no cover
                            with counts_lock:
                                errors.append(exc)
                            return
                finally:
                    connection.unbind()

            threads = [threading.Thread(target=search_worker) for _ in range(8)]
            for thread in threads:
                thread.start()
            # wait until searchers have observed the pre-batch directory
            deadline = threading.Event()
            import time
            end = time.time() + 5
            while time.time() < end and len(counts) < 40:
                time.sleep(0.01)
            self.assertGreaterEqual(len(counts), 1)

            self.assertIsNone(importer.strategy.entries_from_json(batch_path, fixture=True))
            time.sleep(0.5)
            stop.set()
            for thread in threads:
                thread.join(20)
                self.assertFalse(thread.is_alive())
            self.assertFalse(errors, errors)

            expected_counts = {2, 2 + batch_size}  # cn=schema + baseline, then +batch
            for count in counts:
                self.assertIn(count, expected_counts,
                              'search observed a partial batch count: %d' % count)
            self.assertIn(2, counts)  # pre-commit state was observed
            self.assertEqual(len(atomic_server.dit), 2 + batch_size)
        finally:
            importer.unbind()


if __name__ == '__main__':
    unittest.main()
