Sanitized fixtures for Mock replay
###################################

When you capture LDAP searches to hand to someone else for Mock replay, the raw
JSON/LDIF output contains the real directory names (DNs) and every attribute
value.  The :class:`~ldap3.FixtureScope` provides a privacy-preserving export
format: every DN level is replaced by an opaque ``cn=`` label made of 32 random
lowercase hexadecimal characters, while the tree hierarchy and the
``member``/``manager`` references are preserved so the fixture can be replayed
and traversed exactly like the original search result.

The sanitized files can only be loaded back into a **schema-less** Mock server
with the dedicated strict importer
:meth:`~ldap3.strategy.mockBase.MockBaseStrategy.entries_from_json` using
``fixture=True``.

Exporting a sanitized JSON fixture
-----------------------------------

Create a :class:`~ldap3.FixtureScope` and pass it to
:meth:`~ldap3.core.connection.Connection.response_to_json`::

    from ldap3 import Server, Connection, ALL_ATTRIBUTES, FixtureScope

    server = Server('my_real_server')
    connection = Connection(server, 'cn=my_user,ou=test,o=lab', 'my_password', auto_bind=True)

    connection.search('ou=test,o=lab', '(objectclass=*)',
                      search_scope='SUBTREE', attributes=['member', 'manager'])

    scope = FixtureScope()
    fixture_json = connection.response_to_json(fixture_scope=scope)

    with open('sanitized_entries.json', 'w', encoding='utf-8') as handle:
        handle.write(fixture_json)

The generated document has exactly the following shape::

    {
        "entries": [
            {
                "dn": "cn=3f9a...e1,cn=7b2c...04,cn=aa10...",
                "raw": {
                    "member": ["cn=91dd...", "cn=04ab..."],
                    "manager": ["cn=c77e..."]
                }
            }
        ]
    }

Each entry keeps only the replaced DN and the replaced ``member`` and
``manager`` DN lists (the attribute names are always emitted as lowercase
strings).  Other account attributes are never written to the fixture.
References are read from the raw attributes as UTF-8 and are mapped through the
same scope even when the referenced entry is not part of the exported search
result, so a forward reference to an entry exported later still resolves to the
same label.

Exporting sanitized LDIF
------------------------

The same scope can be used with
:meth:`~ldap3.core.connection.Connection.response_to_ldif`::

    fixture_ldif = connection.response_to_ldif(fixture_scope=scope)
    with open('sanitized_entries.ldif', 'w', encoding='utf-8') as handle:
        handle.write(fixture_ldif)

The LDIF document decodes to the same DNs and ``member``/``manager`` values as
the JSON produced with the same scope (long lines are folded according to
RFC 2849 and are unfolded by any compliant LDIF decoder).

How the labels are derived
--------------------------

* DNs are split with the library own DN parser
  (:func:`ldap3.utils.dn.parse_dn`, RFC 4514 syntax).
* Attribute type names are compared ignoring ASCII case; attribute values are
  unescaped (for example ``cn=dan\,a`` and ``cn=dan\2ca`` are the same
  identity) and then compared exactly.
* AVAs joined by ``+`` inside the same RDN are unordered, so
  ``cn=alice+sn=smith,...`` and ``sn=smith+cn=alice,...`` identify the same
  level.
* Each level is identified by its **complete suffix from that level to the
  root**.  That suffix identity is replaced by ``cn=<32 lowercase hex>``.
  Shared parent levels therefore receive the same label in every entry, keeping
  the hierarchy intact::

      cn=<leaf-alice>,cn=<ou-users>,cn=<dc-example>,cn=<dc-com>
      cn=<leaf-bob>  ,cn=<ou-users>,cn=<dc-example>,cn=<dc-com>

* Labels are random and are memoized inside the scope.  Repeated or concurrent
  exports using the **same** scope assign the same label to the same suffix and
  different suffixes never receive the same label.  The scope is thread-safe.
* A new ``FixtureScope()`` generates an independent random labeling for the same
  directory.  The scope does not expose the original names or the
  suffix-to-label correspondence; the mapping lives only in private state and
  is never serialized.

Passing a scope is optional: when ``fixture_scope`` is omitted both
``response_to_json`` and ``response_to_ldif`` behave exactly as before.

Replaying the fixture in a Mock server
--------------------------------------

Use a plain, schema-less :class:`~ldap3.Server` with the ``MOCK_SYNC`` (or
``MOCK_ASYNC``) strategy and load the JSON file with ``fixture=True``::

    from ldap3 import Server, Connection, MOCK_SYNC, SUBTREE

    mock_server = Server('sanitized-fixture')  # no schema attached
    mock_connection = Connection(mock_server, client_strategy=MOCK_SYNC)
    mock_connection.open()

    result = mock_connection.strategy.entries_from_json(
        'sanitized_entries.json', fixture=True)
    assert result is None

    mock_connection.search('', '(cn=*)', search_scope=SUBTREE,
                          attributes=['member', 'manager'])
    for entry in mock_connection.response:
        print(entry['dn'], entry['raw_attributes'])

The importer is strict:

* The document must contain only an ``entries`` array; every entry must contain
  exactly ``dn`` and ``raw``; ``raw`` may contain only the lowercase
  ``member``/``manager`` names, each a list of strings.
* Every DN (the entry DN and every reference) must match the sanitized label
  format ``cn=<32 lowercase hex>`` repeated with commas.
* References may point to entries that appear later in the file; no referential
  integrity check is performed during import.
* Loading the same file again is idempotent: an existing entry whose
  ``member``/``manager`` lists are item-by-item identical to the file is
  skipped.  A missing attribute and an empty list are treated as equivalent.
* A format violation, a target Mock that has a schema attached, or an existing
  same-DN entry with different reference values raises
  :class:`~ldap3.core.exceptions.LDAPDefinitionError`.  Validation and the
  compatibility checks complete before any write, and the whole batch is
  committed under the server DIT lock, so the batch is all-or-nothing.
  Concurrent searches on the same server observe either the directory before
  the commit or the directory after the complete batch.

A complete offline example
--------------------------

The following script builds a small directory in a Mock, exports a sanitized
fixture, and replays it in a second Mock without any network access::

    import json
    from ldap3 import Server, Connection, MOCK_SYNC, SUBTREE, FixtureScope

    # --- source directory (in a real use case this is a real Connection) ---
    source_server = Server('source')
    source = Connection(source_server, client_strategy=MOCK_SYNC)
    source.open()
    source.strategy.add_entry('cn=alice,ou=users,dc=example,dc=com', {
        'member': ['cn=bob,ou=users,dc=example,dc=com',
                   'cn=carol,ou=groups,dc=example,dc=com'],
        'manager': ['cn=boss,ou=managers,dc=example,dc=com'],
    })
    source.strategy.add_entry('cn=bob,ou=users,dc=example,dc=com', {})
    source.strategy.add_entry('cn=carol,ou=groups,dc=example,dc=com', {})
    source.strategy.add_entry('cn=boss,ou=managers,dc=example,dc=com', {})

    source.search('dc=example,dc=com', '(cn=*)', search_scope=SUBTREE,
                  attributes=['member', 'manager'])

    scope = FixtureScope()
    fixture = source.response_to_json(fixture_scope=scope)
    fixture_ldif = source.response_to_ldif(fixture_scope=scope)
    json.loads(fixture)  # valid JSON

    # --- hand the JSON file to someone else and replay it ---
    import tempfile, os
    path = os.path.join(tempfile.gettempdir(), 'sanitized_entries.json')
    with open(path, 'w', encoding='utf-8') as handle:
        handle.write(fixture)

    replay_server = Server('replay')
    replay = Connection(replay_server, client_strategy=MOCK_SYNC)
    replay.open()
    replay.strategy.entries_from_json(path, fixture=True)  # returns None

    replay.search('', '(cn=*)', search_scope=SUBTREE,
                  attributes=['member', 'manager'])
    for response in replay.response:
        print(response['dn'], response['raw_attributes'])

    source.unbind()
    replay.unbind()

The same ``fixture`` document can also be consumed by the legacy
``entries_from_json()`` loader (without ``fixture=True``), but the strict
``fixture=True`` path adds format validation, merge/skip semantics and atomic
batch commit.  The ordinary, unsanitized export/import workflow documented in
:doc:`mocking` is unchanged when ``fixture_scope`` is not provided.
