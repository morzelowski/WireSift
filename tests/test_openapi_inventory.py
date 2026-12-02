from contextlib import closing
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from tests.test_project import EXCHANGE
from wiresift.desktop_project import read_project
from wiresift.openapi_inventory import OPENAPI_RESULT_LIMIT
from wiresift.project import Project


class OpenApiInventoryTest(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.folder = Path(scratch.name).resolve()
        self.project = self.folder / "Recorded service.wiresift"
        self.definition = self.folder / "Service ą.json"

    def exchange(self, path, *, method="GET", origin="https://archive.example"):
        return replace(EXCHANGE, method=method, url=origin + path)

    def write_json(self, value):
        contents = json.dumps(value, ensure_ascii=False).encode("utf-8-sig")
        self.definition.write_bytes(contents)
        return contents

    def action(self, *, origin="https://archive.example", prefix="", **private):
        return {"action": "apiCompare", "_source": str(self.definition), "origin": origin, "prefix": prefix, **private}

    def stamp(self):
        return read_project(self.project, {"action": "open"})["_projectStamp"]

    def compare(self, *, stamp=None, **options):
        return read_project(self.project, self.action(**options), expected_stamp=stamp or self.stamp())

    def test_literal_priority_ambiguity_and_inferred_deployment(self):
        contents = self.write_json({
            "openapi": "3.1.1",
            "servers": [{"url": "https://archive.example/v1"}, {"url": "https://other.example/old"}],
            "paths": {
                "/things/{id}": {"get": {}},
                "/things/latest": {"get": {}},
                "/{type}/detail": {"get": {}},
                "/books/{id}": {"get": {}},
                "/only-declared": {"post": {}},
                "/mixed-{id}": {"get": {}},
                "/external": {"$ref": "https://reference.invalid/spec.json#/paths/~1external"},
                "/other-base": {"get": {"servers": [{"url": "/private"}]}},
            },
        })
        with closing(Project(self.project)) as project:
            project.append(self.exchange("/v1/things/one"))
            literal = project.append(self.exchange("/v1/things/latest"))
            templated = project.append(self.exchange("/v1/things/two%2Fpart"))
            ambiguous = project.append(self.exchange("/v1/books/detail"))
            observed = project.append(self.exchange("/v1/removed"))
            project.append(self.exchange("/v10/not-on-selected-deployment"))
            project.append(self.exchange("/v1/foreign", origin="https://other.example"))
        stamp = self.stamp()
        before = self.project.read_bytes()
        command = self.action(origin="HTTPS://ARCHIVE.EXAMPLE:443/")
        process = subprocess.run(
            [sys.executable, "-m", "wiresift.desktop_project", "--desktop-project-read", str(self.project), stamp],
            input=json.dumps(command).encode("utf-8"), capture_output=True, timeout=5, check=True,
        )
        self.assertFalse(process.stderr)
        reply = json.loads(process.stdout)
        self.assertEqual((reply["digest"], reply["name"], reply["version"]), (
            sha256(contents).hexdigest(), self.definition.name, "3.1.1",
        ))
        self.assertEqual((reply["origin"], reply["prefix"], reply["operationsOmitted"]), (
            "https://archive.example", "/v1", 3,
        ))
        self.assertEqual([(row["state"], row["path"], row["count"], row["id"]) for row in reply["rows"]], [
            ("matched", "/v1/things/latest", 1, str(literal)),
            ("matched", "/v1/things/{id}", 2, str(templated)),
            ("ambiguous", "/v1/books/detail", 1, str(ambiguous)),
            ("declared", "/v1/books/{id}", 0, None),
            ("declared", "/v1/only-declared", 0, None),
            ("declared", "/v1/{type}/detail", 0, None),
            ("observed", "/v1/removed", 1, str(observed)),
        ])
        self.assertEqual(self.project.read_bytes(), before)
        self.assertEqual(set(self.folder.iterdir()), {self.definition, self.project})
        self.definition.write_bytes(contents + b"\n")
        self.assertEqual(self.compare(stamp=stamp, _digest=reply["digest"]),
                         {"ok": False, "error": "api_source_changed"})
        self.assertEqual(self.compare(stamp=stamp, origin="https://archive.example/v1"),
                         {"ok": False, "error": "api_origin_invalid"})
        self.assertEqual(self.compare(stamp=stamp, prefix="//wrong"),
                         {"ok": False, "error": "api_origin_invalid"})

    def test_swagger_definition_only_and_explicit_root(self):
        self.write_json({"swagger": "2.0", "basePath": "/legacy", "paths": {"/health": {"get": {}}}})
        with closing(Project(self.project)) as project:
            project.append(self.exchange("/legacy/health"))
            root = project.append(self.exchange("/health"))
        canonical = self.compare(origin="")
        self.assertEqual((canonical["origin"], canonical["prefix"]), ("", "/legacy"))
        self.assertEqual(canonical["rows"], [
            {"method": "GET", "path": "/legacy/health", "state": "declared", "count": 0, "id": None},
        ])
        explicit = self.compare(prefix="/")
        self.assertEqual(explicit["prefix"], "")
        self.assertEqual(explicit["rows"][0], {
            "method": "GET", "path": "/health", "state": "matched", "count": 1, "id": str(root),
        })

    def test_openapi_3_2_additional_methods_preserve_capitalization(self):
        self.write_json({
            "openapi": "3.2.0", "paths": {"/health": {
                "query": {}, "additionalOperations": {"CustomVerb": {}, "POST": {}},
            }},
        })
        with closing(Project(self.project)) as project:
            query = project.append(self.exchange("/health", method="QUERY"))
            custom = project.append(self.exchange("/health", method="CustomVerb"))
        reply = self.compare()
        self.assertEqual(reply["operationsOmitted"], 1)
        self.assertEqual([(row["state"], row["method"], row["id"]) for row in reply["rows"]], [
            ("matched", "CustomVerb", str(custom)), ("matched", "QUERY", str(query)),
        ])

    def test_literal_and_ambiguous_path_selection_precede_method(self):
        self.write_json({
            "openapi": "3.1.1",
            "paths": {
                "/pets/mine": {"post": {}}, "/pets/locked": {}, "/pets/{id}": {"get": {}},
                "/books/{id}": {"get": {}}, "/{type}/detail": {"post": {}},
            },
        })
        with closing(Project(self.project)) as project:
            literal = project.append(self.exchange("/pets/mine"))
            empty = project.append(self.exchange("/pets/locked"))
            known = project.append(self.exchange("/pets/name"))
            get = project.append(self.exchange("/books/detail"))
            post = project.append(self.exchange("/books/detail", method="POST"))
        rows = self.compare()["rows"]
        self.assertEqual([(row["state"], row["method"], row["path"], row["count"], row["id"])
                          for row in rows if row["count"]], [
            ("matched", "GET", "/pets/{id}", 1, str(known)),
            ("ambiguous", "GET", "/books/detail", 1, str(get)),
            ("ambiguous", "POST", "/books/detail", 1, str(post)),
            ("observed", "GET", "/pets/locked", 1, str(empty)),
            ("observed", "GET", "/pets/mine", 1, str(literal)),
        ])

    def test_yaml_unsupported_constructs_are_refused_before_construction(self):
        try:
            import yaml  # noqa: F401
        except ImportError:
            self.skipTest("PyYAML unavailable")
        self.definition = self.definition.with_suffix(".yaml")
        with closing(Project(self.project)):
            pass
        stamp = self.stamp()
        before = self.project.read_bytes()
        self.definition.write_text(
            "openapi: 3.1.0\ninfo: {version: 2026-03-20}\nservers: [{url: /v1}]\n"
            "paths:\n  /health:\n    get:\n      responses:\n        200: {description: OK}\n"
            "components:\n  schemas:\n    Flags:\n      properties:\n"
            "        on: {example: true}\n        yes: {example: yes}\n"
            "        off: {example: false}\n        no: {example: no}\n",
            encoding="utf-8",
        )
        self.assertEqual(self.compare(stamp=stamp)["rows"][0]["path"], "/v1/health")
        for value in (
            "paths:\n  /health: &health\n    get: *health\n",
            "paths:\n  /health:\n    <<: {get: {}}\n",
            "paths:\n  /health:\n    get: !!binary SGVsbG8=\n",
            "paths:\n  /health:\n    get: {}\n    get: {}\n",
            "paths:\n  /health:\n    get:\n      responses:\n        200: {}\n        '200': {}\n",
        ):
            with self.subTest(value=value):
                self.definition.write_text("openapi: 3.1.0\n" + value, encoding="utf-8")
                self.assertEqual(self.compare(stamp=stamp), {"ok": False, "error": "api_invalid"})
        self.definition.write_text("openapi: 3.1.0\npaths: {}\nextra: " + "[" * 60 + "0" + "]" * 60, encoding="utf-8")
        self.assertEqual(self.compare(stamp=stamp), {"ok": False, "error": "api_limit"})
        self.assertEqual(self.project.read_bytes(), before)

    def test_observed_pages_and_result_rows_are_capped(self):
        with closing(Project(self.project)) as project:
            project.append_http_batch([self.exchange("/health")] * 1001)
        self.write_json({"openapi": "3.0.4", "paths": {"/health": {"get": {}}}})
        reply = self.compare()
        self.assertTrue(reply["capped"])
        self.assertEqual(reply["rows"][0]["count"], 1000)
        limit = OPENAPI_RESULT_LIMIT
        self.write_json({
            "openapi": "3.0.4",
            "paths": {f"/route-{index:04}": {"get": {}} for index in range(limit + 2)},
        })
        declarations = self.compare(origin="")
        self.assertEqual((len(declarations["rows"]), declarations["operationsOmitted"]), (limit, 2))
        self.assertTrue(declarations["capped"])
        self.write_json({
            "openapi": "3.1.1",
            "paths": {"/health": {"get": {}}, "/{entry}": {"get": {}}, "/{alias}": {"get": {}}},
        })
        with closing(Project(self.project)) as project:
            project.append(self.exchange("/other"))
        with patch("wiresift.openapi_inventory._MAX_TEMPLATE_PATHS", 1):
            limited_templates = self.compare()
        self.assertEqual((limited_templates["observedOmitted"], limited_templates["operationsOmitted"]), (1, 1))
        self.assertTrue(limited_templates["capped"])
        self.assertTrue(all(row["path"] != "/other" for row in limited_templates["rows"]))
