"""Compare offline API declarations with observed HTTP resources."""

from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from .message_preview import visible_text
from .resource_map import ResourceOrigin, resource_observation

if TYPE_CHECKING:
    from .project import Project


OPENAPI_SUFFIXES = {".json", ".yaml", ".yml"}
OPENAPI_SOURCE_PATH_BYTES = 8192
OPENAPI_ORIGIN_BYTES = 512
OPENAPI_PREFIX_BYTES = 512
OPENAPI_PATH_BYTES = 1024
OPENAPI_RESULT_LIMIT = 384
_FILE_BYTES = 2 * 1024 * 1024
_MAX_LINES = 65_536
_MAX_DEPTH = 48
_MAX_NODES = 120_000
_MAX_OPERATIONS = 1024
_MAX_TEMPLATE_PATHS = 1024
_MAX_OBSERVED_PAGES = 5
_MAX_FRAME_BYTES = 512 * 1024
_MAX_NAME_CHARS = 180
_OAS_VERSION = re.compile(r"3\.[0-9]{1,3}\.[0-9]{1,7}")
_PATH_VARIABLE = re.compile(r"\{[a-zA-Z0-9_.-]+\}")
_METHOD_TOKEN = re.compile(r"[a-zA-Z0-9!#$%&'*+\-.^_`|~]{1,80}")
_CLASSIC_METHODS = frozenset({"delete", "get", "head", "options", "patch", "post", "put"})
_PATH_OPERATIONS = _CLASSIC_METHODS | {"trace", "query"}
_FIXED_METHOD_TOKENS = frozenset(method.upper() for method in _PATH_OPERATIONS)


class ApiInvalid(ValueError):
    """The selected file is not a supported OpenAPI or Swagger document."""


class ApiLimit(ValueError):
    """The selected document exceeds a parser resource limit."""


class ApiSourceChanged(ValueError):
    """The bound definition no longer matches the reviewed file."""


class ApiOriginInvalid(ValueError):
    """The selected observed origin or deployment prefix is invalid."""


@dataclass(frozen=True, slots=True)
class _Operation:
    method: str
    path: str


@dataclass(frozen=True, slots=True)
class _DeclaredPath:
    path: str
    template: tuple[str | None, ...] | None


@dataclass(slots=True)
class _DeclaredRoutes:
    operations: list[_Operation]
    literals: set[str]
    templates: dict[int, list[_DeclaredPath]]
    capped_template_lengths: set[int]
    omitted: int
    capped: bool


@dataclass(slots=True)
class _Observations:
    count: int = 0
    exchange_id: int = 0

    def add(self, exchange_id: int) -> None:
        self.count += 1
        self.exchange_id = max(self.exchange_id, exchange_id)


def _read_source(path: Path, expected_digest: str | None) -> tuple[str, str, str]:
    try:
        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        with os.fdopen(os.open(path, flags), "rb") as stream:
            metadata = os.fstat(stream.fileno())
            if not stat.S_ISREG(metadata.st_mode):
                raise ApiInvalid("The definition must be a regular file")
            if metadata.st_size > _FILE_BYTES:
                raise ApiLimit("The definition exceeds the file size limit")
            data = stream.read(_FILE_BYTES + 1)
            if len(data) > _FILE_BYTES:
                raise ApiLimit("The definition exceeds the file size limit")
    except (OSError, ApiInvalid, ApiLimit) as error:
        if expected_digest is not None:
            raise ApiSourceChanged("The definition changed after selection") from None
        if isinstance(error, OSError):
            raise ApiInvalid("The definition could not be opened") from None
        raise
    digest = sha256(data).hexdigest()
    if expected_digest is not None and digest != expected_digest:
        raise ApiSourceChanged("The definition changed after selection")
    try:
        contents = data.decode("utf-8-sig")
    except UnicodeError:
        raise ApiInvalid("The definition must be UTF-8") from None
    line_breaks = contents.count("\n") + contents.count("\r") - contents.count("\r\n")
    line_breaks += sum(contents.count(character) for character in "\x85\u2028\u2029")
    if line_breaks >= _MAX_LINES:
        raise ApiLimit("The definition exceeds the line limit")
    name = visible_text(path.name, multiline=False).replace("\\", "_")
    if len(name) > _MAX_NAME_CHARS:
        name = name[:_MAX_NAME_CHARS - 1] + "…"
    return contents, digest, name


def _json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ApiInvalid("The definition contains duplicate mapping keys")
    return result


def _invalid_constant(_value: str) -> None:
    raise ApiInvalid("The definition contains a nonfinite number")


def _validate_json_limits(document: object) -> None:
    nodes = 0

    def visit(value: object, depth: int) -> None:
        nonlocal nodes
        nodes += 1
        if depth > _MAX_DEPTH or nodes > _MAX_NODES:
            raise ApiLimit("The definition exceeds the nesting or node limit")
        if isinstance(value, dict):
            nodes += len(value)
            for child in value.values():
                visit(child, depth + 1)
        elif isinstance(value, list):
            for child in value:
                visit(child, depth + 1)

    visit(document, 1)


def _load_yaml(text: str) -> object:
    import yaml

    class InventoryLoader(yaml.SafeLoader):
        # OpenAPI documents represent JSON values. Keep dates and YAML 1.1 aliases as strings.
        yaml_implicit_resolvers = {
            key: [(tag, pattern) for tag, pattern in rules
                  if tag not in ("tag:yaml.org,2002:timestamp", "tag:yaml.org,2002:bool")]
            for key, rules in yaml.SafeLoader.yaml_implicit_resolvers.items()
        }
        json_tags = {"tag:yaml.org,2002:" + name for name in ("map", "seq", "str", "null", "bool", "int", "float")}

        def __init__(self, stream):
            super().__init__(stream)
            self.depth = 0
            self.nodes = 0

        def compose_node(self, parent, index):
            if self.check_event(yaml.AliasEvent):
                raise ApiInvalid("YAML aliases are unsupported")
            self.depth += 1
            self.nodes += 1
            if self.depth > _MAX_DEPTH or self.nodes > _MAX_NODES:
                raise ApiLimit("The definition exceeds the nesting or node limit")
            try:
                node = super().compose_node(parent, index)
                # Reject merge, binary and application types before SafeLoader constructs anything.
                if node.tag not in self.json_tags:
                    raise ApiInvalid("The definition uses an unsupported YAML tag")
                return node
            finally:
                self.depth -= 1

        def construct_mapping(self, node, deep=False):
            if not isinstance(node, yaml.MappingNode):
                raise ApiInvalid("The definition contains an invalid mapping")
            result = {}
            for key, value in node.value:
                # Preserve unquoted response codes and scalar property names as textual keys.
                if not isinstance(key, yaml.ScalarNode):
                    raise ApiInvalid("OpenAPI mapping keys must be scalar text")
                if key.value in result:
                    raise ApiInvalid("The definition contains duplicate mapping keys")
                result[key.value] = self.construct_object(value, deep=deep)
            return result

    InventoryLoader.add_implicit_resolver(
        "tag:yaml.org,2002:bool", re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$"), "tTfF",
    )
    try:
        return yaml.load(text, Loader=InventoryLoader)
    except (yaml.YAMLError, ValueError, RecursionError) as error:
        if isinstance(error, (ApiInvalid, ApiLimit)):
            raise
        raise ApiInvalid("The definition is not valid YAML") from None


def _load_document(contents: str, suffix: str) -> dict:
    if suffix == ".json":
        try:
            document = json.loads(contents, object_pairs_hook=_json_object, parse_constant=_invalid_constant)
        except RecursionError:
            raise ApiLimit("The definition exceeds the nesting limit") from None
        except ValueError:
            raise ApiInvalid("The definition is not valid JSON") from None
        _validate_json_limits(document)
    else:
        document = _load_yaml(contents)
    if not isinstance(document, dict):
        raise ApiInvalid("The definition must be an OpenAPI object")
    return document


def _valid_path(value: object, limit: int, *, variables: bool = False) -> bool:
    forbidden = "?#\\" if variables else "?#\\{}"
    if (not isinstance(value, str) or not value.startswith("/") or value.startswith("//") or len(value) > limit
            or not value.isprintable() or any(character in value for character in forbidden)
            or any(character.isspace() for character in value)):
        return False
    try:
        return len(value.encode("utf-8")) <= limit
    except UnicodeError:
        return False


def _selected_origin(value: str) -> ResourceOrigin | None:
    if not value:
        return None
    if not value.isascii() or len(value) > OPENAPI_ORIGIN_BYTES or any(character in value for character in "@?#\\"):
        raise ApiOriginInvalid("Enter one absolute HTTP or HTTPS origin")
    candidate = resource_observation(0, value, "GET", 200)
    if candidate is None or candidate.path != "/":
        raise ApiOriginInvalid("Enter one absolute HTTP or HTTPS origin")
    return candidate.origin


def _automatic_prefix(document: dict, swagger: bool, origin: ResourceOrigin | None) -> str:
    if swagger:
        candidate = document.get("basePath")
        return candidate.rstrip("/") if _valid_path(candidate, OPENAPI_PREFIX_BYTES) else ""
    servers = document.get("servers")
    if not isinstance(servers, list):
        return ""
    prefixes = set()
    for server in servers:
        address = server.get("url") if isinstance(server, dict) else None
        if not isinstance(address, str) or len(address) > OPENAPI_PREFIX_BYTES + OPENAPI_ORIGIN_BYTES:
            continue
        if _valid_path(address, OPENAPI_PREFIX_BYTES):
            prefixes.add(address.rstrip("/"))
            continue
        try:
            parts = urlsplit(address)
            if not parts.netloc or any(character in address for character in "?#{}\\"):
                continue
            source = _selected_origin(f"{parts.scheme}://{parts.netloc}")
        except (ApiOriginInvalid, ValueError):
            continue
        path = parts.path or "/"
        if (origin is None or source == origin) and _valid_path(path, OPENAPI_PREFIX_BYTES):
            prefixes.add(path.rstrip("/"))
    return next(iter(prefixes)) if len(prefixes) == 1 else ""


def _segments(path: str) -> tuple[str, ...]:
    # Keep trailing and repeated separators. Compare each segment exactly as recorded.
    return tuple(path[1:].split("/"))


def _declared_path(path: object, prefix: str) -> _DeclaredPath | None:
    if not _valid_path(path, OPENAPI_PATH_BYTES, variables=True):
        return None
    full_path = prefix + path
    if len(full_path.encode("utf-8")) > OPENAPI_PATH_BYTES:
        return None
    if "{" not in path and "}" not in path:
        return _DeclaredPath(full_path, None)
    template = []
    variables = set()
    for segment in _segments(full_path):
        if not any(character in segment for character in "{}"):
            template.append(segment)
        elif _PATH_VARIABLE.fullmatch(segment) and segment not in variables:
            variables.add(segment)
            template.append(None)
        else:
            return None
    return _DeclaredPath(full_path, tuple(template))


def _declared_routes(document: dict, version: str, prefix: str) -> _DeclaredRoutes:
    paths = document.get("paths")
    if paths is None and version.startswith(("3.1.", "3.2.")) and (
        isinstance(document.get("components"), dict) or isinstance(document.get("webhooks"), dict)
    ):
        paths = {}
    if not isinstance(paths, dict):
        raise ApiInvalid("The definition is missing its Paths object")

    has_additional = version.startswith("3.2.")
    supported = _CLASSIC_METHODS if version == "2.0" else _CLASSIC_METHODS | {"trace"}
    if has_additional:
        supported |= {"query"}
    routes = _DeclaredRoutes([], set(), {}, set(), 0, False)
    template_count = 0
    for path, item in paths.items():
        if isinstance(path, str) and path.startswith("x-"):
            continue
        if not isinstance(item, dict):
            routes.omitted += 1
            continue
        entries = [(method.upper(), value, method in supported)
                   for method, value in item.items() if method in _PATH_OPERATIONS]
        additional = item.get("additionalOperations")
        if isinstance(additional, dict):
            if has_additional:
                entries.extend(
                    (method, value, isinstance(method, str) and method not in _FIXED_METHOD_TOKENS
                     and _METHOD_TOKEN.fullmatch(method) is not None)
                    for method, value in additional.items()
                )
            else:
                routes.omitted += len(additional)
        if not entries and "$ref" in item:
            routes.omitted += 1
        declaration = _declared_path(path, prefix)
        if declaration is None:
            routes.omitted += len(entries)
            continue
        template = declaration.template
        if template is None:
            routes.literals.add(path)
        elif template_count < _MAX_TEMPLATE_PATHS:
            routes.templates.setdefault(len(template), []).append(declaration)
            template_count += 1
        else:
            routes.capped = True
            routes.capped_template_lengths.add(len(template))
            routes.omitted += len(entries)
            continue
        # Local and external Path Item references and server overrides need separate resolution.
        has_override = "$ref" in item or "servers" in item
        for method, value, valid_method in entries:
            if (not valid_method or has_override or not isinstance(value, dict)
                    or "servers" in value or "$ref" in value):
                routes.omitted += 1
            elif len(routes.operations) >= _MAX_OPERATIONS:
                routes.omitted += 1
                routes.capped = True
            else:
                routes.operations.append(_Operation(method, declaration.path))
    webhooks = document.get("webhooks")
    if isinstance(webhooks, dict):
        for item in webhooks.values():
            count = sum(method in _PATH_OPERATIONS for method in item) if isinstance(item, dict) else 0
            routes.omitted += max(count, 1)
    return routes


def _matching_path(routes: _DeclaredRoutes, path: str, prefix: str) -> tuple[str | None, bool, bool]:
    if path[len(prefix):] in routes.literals:
        return path, False, False
    segments = _segments(path)
    candidate = None
    for entry in routes.templates.get(len(segments), ()):
        if all(bool(segment) if expected is None else segment == expected
               for segment, expected in zip(segments, entry.template, strict=True)):
            if candidate is not None:
                return None, True, False
            candidate = entry.path
    return candidate, False, len(segments) in routes.capped_template_lengths


def _json_size(value: object) -> int:
    return len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def compare_openapi(
    project: "Project", source: Path, origin_text: str, prefix_text: str, *, expected_digest: str | None = None,
) -> dict:
    """Return bounded read-only coverage of the selected definition and recorded resources."""
    origin = _selected_origin(origin_text)
    if prefix_text and not _valid_path(prefix_text, OPENAPI_PREFIX_BYTES):
        raise ApiOriginInvalid("Enter a deployment path beginning with a slash")
    contents, digest, name = _read_source(source, expected_digest)
    document = _load_document(contents, source.suffix.casefold())
    version = document.get("openapi")
    swagger_version = document.get("swagger")
    is_swagger = "openapi" not in document and (
        swagger_version == "2.0" or type(swagger_version) is float and swagger_version == 2.0
    )
    if is_swagger:
        version = "2.0"
    elif "swagger" in document or not isinstance(version, str) or not _OAS_VERSION.fullmatch(version):
        raise ApiInvalid("OpenAPI 3.x or Swagger 2.0 is required")
    prefix = prefix_text.rstrip("/") if prefix_text else _automatic_prefix(document, is_swagger, origin)
    declared = _declared_routes(document, version, prefix)
    by_operation = {(operation.method, operation.path): operation for operation in declared.operations}
    covered: dict[_Operation, _Observations] = {}
    observed: dict[tuple[str, str, str], _Observations] = {}
    cursor = None
    observed_omitted = 0
    if origin is not None:
        for _page_index in range(_MAX_OBSERVED_PAGES):
            page = project.http_resource_page(before_id=cursor)
            observed_omitted += page.omitted_count
            for item in page.observations:
                if item.origin != origin or (prefix and item.path != prefix and not item.path.startswith(prefix + "/")):
                    continue
                if (not _valid_path(item.path, OPENAPI_PATH_BYTES, variables=True)
                        or not 1 <= len(item.method) <= 80):
                    observed_omitted += 1
                    continue
                selected_path, ambiguous, uncertain = _matching_path(declared, item.path, prefix)
                if uncertain:
                    observed_omitted += 1
                    continue
                operation = by_operation.get((item.method, selected_path))
                if operation is not None:
                    covered.setdefault(operation, _Observations()).add(item.exchange_id)
                else:
                    state = "ambiguous" if ambiguous else "observed"
                    observed.setdefault((item.method, item.path, state), _Observations()).add(item.exchange_id)
            cursor = page.next_before_id
            if cursor is None:
                break

    def result_row(method: str, path: str, state: str, match: _Observations | None) -> dict:
        return {"method": method, "path": path, "state": state, "count": match.count if match else 0,
                "id": str(match.exchange_id) if match else None}

    rows = [
        result_row(entry.method, entry.path, "matched" if entry in covered else "declared", covered.get(entry))
        for entry in declared.operations
    ]
    rows.extend(result_row(*key, hits) for key, hits in observed.items())
    priority = {"matched": 0, "ambiguous": 1, "declared": 2, "observed": 3}
    rows.sort(key=lambda row: (priority[row["state"]], row["path"], row["method"]))
    reply = {
        "ok": True, "digest": digest, "name": name, "version": version,
        "origin": origin.label if origin else "", "prefix": prefix, "rows": [],
        "observedOmitted": observed_omitted, "capped": declared.capped or cursor is not None,
        "operationsOmitted": declared.omitted,
    }
    remaining = _MAX_FRAME_BYTES - _json_size(reply) - 48  # Leave room for final omission counts and framing.
    for row in rows:
        size = _json_size(row) + 1
        if len(reply["rows"]) < OPENAPI_RESULT_LIMIT and size <= remaining:
            reply["rows"].append(row)
            remaining -= size
        else:
            reply["capped"] = True
            reply["operationsOmitted"] += row["state"] in ("matched", "declared")
            reply["observedOmitted"] += row["count"]
    return reply
