import sqlite3
import unittest
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from tests.test_project import EXCHANGE
from wiresift.project import SCHEMA_VERSION, Project, ProjectFormatError
from wiresift.project_cipher import ProjectEncryptionUnavailable, require_sqlcipher
from wiresift.resource_map import HTTP_RESOURCE_PAGE_SIZE, HttpResourcePage, ResourceObservation, ResourceOrigin


class ResourceMapTest(unittest.TestCase):
    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.path = Path(work.name) / "fixture.wiresift"

    def test_origins_normalize_and_each_exchange_keeps_exact_path_and_identity(self):
        http = ResourceOrigin("http", "loopback.example", 80)
        https = ResourceOrigin("https", "loopback.example", 443)
        fixtures = (
            ("HTTP://synthetic-user:synthetic-password@Loopback.Example:0080/a//../%2F/?token=synthetic-secret#fragment",
             http, "/a//../%2F/"),
            ("http://loopback.example/a//../%2F/?another-query", http, "/a//../%2F/"),
            ("http://loopback.example/a//../%2F", http, "/a//../%2F"),
            ("http://loopback.example/a//../%2f/", http, "/a//../%2f/"),
            ("http://loopback.example/a/", http, "/a/"),
            ("https://loopback.example:443?", https, "/"),
            ("https://loopback.example/#synthetic-fragment", https, "/"),
            ("https://loopback.example:444/", ResourceOrigin("https", "loopback.example", 444), "/"),
            ("http://[0:0:0:0:0:0:0:1]:80//a", ResourceOrigin("http", "::1", 80), "//a"),
            ("https://[::1]:8443/", ResourceOrigin("https", "::1", 8443), "/"),
            ("http://XN--BCHER-KVA.example/żółć", ResourceOrigin("http", "xn--bcher-kva.example", 80), "/żółć"),
        )
        expected = []
        with closing(Project(self.path)) as project:
            for index, (url, origin, path) in enumerate(fixtures):
                method = "OPTIONS" if index % 2 else "SYNTHETIC-CUSTOM"
                status = 200 + index
                exchange_id = project.append(replace(EXCHANGE, method=method, status=status, url=url))
                expected.append(ResourceObservation(exchange_id, origin, path, method, status))
            page = project.http_resource_page()
        self.assertEqual(page, HttpResourcePage(tuple(reversed(expected)), 0, None))
        self.assertEqual(http.label, "http://loopback.example")
        self.assertEqual(expected[-2].origin.label, "https://[::1]:8443")
        self.assertEqual(expected[-3].origin.label, "http://[::1]")
        for token in ("synthetic-user", "synthetic-password", "synthetic-secret", "synthetic-fragment", "another-query"):
            self.assertNotIn(token, repr(page))

    def test_wire_hosts_preserve_distinct_spellings_and_omit_non_ascii_authorities(self):
        with closing(Project(self.path)) as project:
            project.append(replace(EXCHANGE, url="https://faß.example/shared"))
            plain = project.append(replace(EXCHANGE, url="https://fass.example/shared"))
            punycode = project.append(replace(EXCHANGE, url="https://xn--fa-hia.example/shared"))
            page = project.http_resource_page()
        self.assertEqual(page.omitted_count, 1)
        self.assertEqual([(row.exchange_id, row.origin.label) for row in page.observations], [
            (punycode, "https://xn--fa-hia.example"), (plain, "https://fass.example"),
        ])

    def test_malformed_and_oversized_rows_are_counted_without_truncating_keys(self):
        invalid_urls = (
            "relative/path", "file://loopback.example/a", "https:///missing-host",
            "http://host.example:/", "http://host.example:0/", "http://host.example:65536/",
            "http://host.example:80:90/", "http://host.example..invalid/", "http://host%2eexample/",
            "http://[::1]junk/", "http://[::1%25test]/", "http://a@b@loopback.example/",
            "http://%oops@loopback.example/", "http://test\\name.example/",
            "http://exa\tmple.test/", " http://loopback.example/", "http://loopback.example/\x00",
            "http://" + "x" * 512 + "@loopback.example/",
            "http://loopback.example/" + "x" * 40000,
            "http://loopback.example/" + "x" * 8192,
        )
        with closing(Project(self.path)) as project:
            project.append_http_batch([replace(EXCHANGE, url=url) for url in invalid_urls])
            project.append(replace(EXCHANGE, method="IM POSSIBLE"))
            project.append(replace(EXCHANGE, method="A" * 257))
            bad_storage = project.append(EXCHANGE)
            malformed_text = project.append(EXCHANGE)
            project._db.execute("PRAGMA ignore_check_constraints = ON")
            with project._db:
                project._db.execute("UPDATE exchanges SET status = ? WHERE id = ?", ("x" * 40000, bad_storage))
                project._db.execute("UPDATE exchanges SET url = CAST(x'ff' AS TEXT) WHERE id = ?", (malformed_text,))
            valid = "http://loopback.example/"
            path = "/" + "x" * (8192 - len(valid))
            exchange_id = project.append(replace(EXCHANGE, url=valid + path[1:]))
            page = project.http_resource_page()
        self.assertEqual(page.omitted_count, len(invalid_urls) + 4)
        self.assertEqual([row.exchange_id for row in page.observations], [exchange_id])
        self.assertEqual(page.observations[0].path, path)
        self.assertIsNone(page.next_before_id)

    def test_cursor_tracks_scanned_rows_even_when_no_resource_was_valid(self):
        with closing(Project(self.path)) as project:
            self.assertEqual(project.http_resource_page(), HttpResourcePage((), 0, None))
            repeat = replace(EXCHANGE, url="http://127.0.0.1/same")
            project.append_http_batch([repeat] * (HTTP_RESOURCE_PAGE_SIZE + 1))
            project.append_http_batch([replace(EXCHANGE, url="relative")] * HTTP_RESOURCE_PAGE_SIZE)
            first = project.http_resource_page()
            self.assertEqual(first, HttpResourcePage((), HTTP_RESOURCE_PAGE_SIZE, HTTP_RESOURCE_PAGE_SIZE + 2))

            project.append(repeat)
            second = project.http_resource_page(before_id=first.next_before_id)
            self.assertEqual(second.omitted_count, 0)
            self.assertEqual(second.next_before_id, 2)
            self.assertEqual([row.exchange_id for row in second.observations],
                             list(range(HTTP_RESOURCE_PAGE_SIZE + 1, 1, -1)))
            self.assertEqual({row.path for row in second.observations}, {"/same"})
            final = project.http_resource_page(before_id=second.next_before_id)
            self.assertEqual([row.exchange_id for row in final.observations], [1])
            self.assertIsNone(final.next_before_id)
            self.assertEqual(project.http_resource_page(before_id=1), HttpResourcePage((), 0, None))
            for cursor in (0, -1, True, 2**63, 1.5, "2"):
                with self.subTest(cursor=cursor), self.assertRaises(ValueError):
                    project.http_resource_page(before_id=cursor)

    def test_reads_only_the_four_metadata_columns_and_preserves_a_reopened_project(self):
        with closing(Project(self.path)) as original:
            exchange_id = original.append(EXCHANGE)
            with original._db:
                original._db.execute("DROP TABLE history_filters")
                original._db.execute("PRAGMA user_version = 8")
        with closing(Project(self.path, create=False)) as migrated:
            self.assertEqual(migrated._db.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
        before = self.path.read_bytes()
        with closing(Project(self.path, create=False)) as project:
            reads = set()

            def authorize(action, table, column, _schema, _trigger):
                if action == sqlite3.SQLITE_READ and table == "exchanges":
                    reads.add(column)
                return sqlite3.SQLITE_OK

            project._db.execute("PRAGMA query_only = ON")
            project._db.set_authorizer(authorize)
            page = project.http_resource_page()
            self.assertEqual(reads, {"id", "method", "url", "status"})
            self.assertEqual(page.observations[0].exchange_id, exchange_id)
        self.assertEqual(self.path.read_bytes(), before)

    def test_rejects_bad_exchange_key_instead_of_scanning_unindexed_history(self):
        with closing(Project(self.path)) as project:
            with project._db:
                project._db.execute("CREATE TABLE wrong_key AS SELECT * FROM exchanges")
                project._db.execute("DROP TABLE exchanges")
                project._db.execute("ALTER TABLE wrong_key RENAME TO exchanges")
            with self.assertRaises(ProjectFormatError):
                project.http_resource_page()

    def test_rejects_a_generated_metadata_column(self):
        with closing(Project(self.path)) as project:
            with project._db:
                project._db.execute("ALTER TABLE exchanges RENAME COLUMN url TO stored_url")
                project._db.execute("ALTER TABLE exchanges ADD COLUMN url TEXT AS (stored_url)")
            with self.assertRaises(ProjectFormatError):
                project.http_resource_page()

    def test_validation_and_projection_read_the_same_schema_snapshot(self):
        with closing(Project(self.path)) as project, closing(sqlite3.connect(self.path)) as other:
            exchange_id = project.append(replace(EXCHANGE, url="http://127.0.0.1/original"))
            validate = project._validate_resource_table

            def replace_after_validation():
                validate()
                with other:
                    other.execute("CREATE TABLE wrong_key AS SELECT * FROM exchanges")
                    other.execute("DROP TABLE exchanges")
                    other.execute("ALTER TABLE wrong_key RENAME TO exchanges")
                    other.execute("UPDATE exchanges SET url = 'http://127.0.0.1/replacement'")

            with patch.object(project, "_validate_resource_table", side_effect=replace_after_validation):
                page = project.http_resource_page()
            self.assertEqual([(row.exchange_id, row.path) for row in page.observations], [(exchange_id, "/original")])
            self.assertFalse(project._db.in_transaction)
            with self.assertRaises(ProjectFormatError):
                project.http_resource_page()
            self.assertFalse(project._db.in_transaction)

    def test_encrypted_reopen_preserves_resource_metadata_and_private_url(self):
        try:
            require_sqlcipher()
        except ProjectEncryptionUnavailable as error:
            self.skipTest(str(error))
        path = self.path.with_suffix(".wiresiftx")
        password = "synthetic resource map key"
        url = "https://secret-name:secret-phrase@127.0.0.1:8000/one?token=synthetic-encrypted-token#hidden"
        with closing(Project(path, password=password)) as original:
            exchange_id = original.append(replace(EXCHANGE, url=url))
        before = path.read_bytes()
        with closing(Project(path, create=False, password=password)) as reopened:
            self.assertEqual(reopened.http_resource_page(), HttpResourcePage(
                (ResourceObservation(exchange_id, ResourceOrigin("https", "127.0.0.1", 8000),
                                     "/one", EXCHANGE.method, EXCHANGE.status),),
                0, None,
            ))
            self.assertEqual(reopened.get(exchange_id).url, url)
        self.assertEqual(path.read_bytes(), before)
