"""Summarize parameter names from a bounded sample of recorded HTTP requests."""

from collections.abc import Callable
from collections import Counter
from dataclasses import dataclass
import json
import re
from sqlite3 import DataError
from typing import TYPE_CHECKING

from .message_preview import visible_text
from .project import ProjectFormatError, SQLITE_INT_MAX
from .resource_map import (
    HTTP_RESOURCE_PAGE_SIZE, ProjectScope, compile_project_scope, resource_observation,
)

if TYPE_CHECKING:
    from .model import HttpExchangePreview
    from .project import Project


RESOURCE_SUMMARY_REQUEST_FIELDS = {"action", "kind", "origin", "path", "scopeOnly"}
RESOURCE_SUMMARY_OPTIONAL_FIELDS = {"additionalBranches"}
RESOURCE_SUMMARY_FRAME_BYTES = 32 * 1024
RESOURCE_SUMMARY_SCAN_LIMIT = 1000
_ADDITIONAL_BRANCH_LIMIT = 7
_PATH_BYTES = 8192
_RESOURCE_KINDS = ("origin", "directory", "path")
_UNSAFE_PATH = re.compile(r"[\x00-\x20\x7f-\x9f?#]")
_DISPLAY_PATH_BYTES = 512
_PARAMETER_NAME_CHARS = 128
_URL_ROWS = 100
_PARAMETER_ROWS = 64
_PARAMETER_WITNESSES = 5
_SOURCE_NAMES = ("query", "form")
_URL_STATES = ("without", "unknown", "with")
_RESULT_FIELDS = {
    "ok", "scanned", "matched", "incomplete", "limited", "urlsWithParameters", "urlsWithoutParameters",
    "urlsUnknown", "urls", "parameters", "parametersOmitted", "urlsOmitted",
}


@dataclass(frozen=True, slots=True)
class ResourceSummaryBranch:
    kind: str
    origin: str
    path: str

    def contains(self, origin: str, path: str) -> bool:
        if origin != self.origin:
            return False
        if self.kind == "directory":
            return path.startswith(self.path)
        return self.kind == "origin" or path == self.path

    def descriptor(self) -> dict[str, str]:
        return {"kind": self.kind, "origin": self.origin, "path": self.path}


@dataclass(frozen=True, slots=True)
class ResourceSummarySelection(ResourceSummaryBranch):
    scope_only: bool
    additional_branches: tuple[ResourceSummaryBranch, ...] = ()

    @property
    def branches(self) -> tuple[ResourceSummaryBranch, ...]:
        return (ResourceSummaryBranch(self.kind, self.origin, self.path), *self.additional_branches)


def _parse_branch(kind: object, origin: object, path: object) -> ResourceSummaryBranch:
    if (not isinstance(kind, str) or kind not in _RESOURCE_KINDS or not isinstance(origin, str) or not 1 <= len(origin) <= 512
            or not origin.isascii() or not isinstance(path, str) or len(path) > _PATH_BYTES
            or len(path.encode("utf-8")) > _PATH_BYTES or _UNSAFE_PATH.search(path)
            or (kind == "origin" and path != "") or (kind != "origin" and not path.startswith("/"))
            or (kind == "directory" and not path.endswith("/"))):
        raise ValueError("Invalid resource summary selection")
    address = resource_observation(1, origin + "/", "GET", 200)
    if address is None or address.origin.label != origin:
        raise ValueError("Invalid resource summary origin")
    return ResourceSummaryBranch(kind, origin, path)


def _additional_branches(command: dict, primary: ResourceSummaryBranch) -> tuple[ResourceSummaryBranch, ...]:
    if "additionalBranches" not in command:
        return ()
    raw_branches = command["additionalBranches"]
    if not isinstance(raw_branches, list) or not 1 <= len(raw_branches) <= _ADDITIONAL_BRANCH_LIMIT:
        raise ValueError("Invalid additional resource summary branches")
    branches = []
    seen = {primary}
    path_bytes = len(primary.path.encode("utf-8"))
    for fields in raw_branches:
        if not isinstance(fields, dict) or fields.keys() != {"kind", "origin", "path"}:
            raise ValueError("Invalid resource summary branch fields")
        branch = _parse_branch(fields["kind"], fields["origin"], fields["path"])
        path_bytes += len(branch.path.encode("utf-8"))
        if branch in seen or path_bytes > _PATH_BYTES:
            raise ValueError("Duplicate or overlong resource summary branches")
        seen.add(branch)
        branches.append(branch)
    return tuple(branches)


def parse_resource_summary_request(command: dict, *, allow_private: bool = False) -> ResourceSummarySelection:
    optional = RESOURCE_SUMMARY_OPTIONAL_FIELDS | ({"_passphrase"} if allow_private else set())
    if (command.keys() - optional != RESOURCE_SUMMARY_REQUEST_FIELDS or command["action"] != "resourceSummary"
            or type(command["scopeOnly"]) is not bool):
        raise ValueError("Invalid resource summary request")
    primary = _parse_branch(command["kind"], command["origin"], command["path"])
    return ResourceSummarySelection(primary.kind, primary.origin, primary.path, command["scopeOnly"],
                                    _additional_branches(command, primary))


def _display_path(path: str, limit: int) -> str:
    safe = visible_text(path, multiline=False)
    if len(encoded := safe.encode("utf-8")) <= limit:
        return safe
    return encoded[:limit - 3].decode("utf-8", errors="ignore") + "…"


def _parameter_names(group: dict) -> tuple[set[str], bool]:
    names = {row["name"] for row in group["rows"] if 1 <= len(row["name"]) <= _PARAMETER_NAME_CHARS}
    incomplete = (group["state"] not in ("parsed", "not_form") or group["truncated"]
                  or any(row["name"] not in names or row["decode"] == "invalid" for row in group["rows"]))
    return names, incomplete


def _request_summary(
    project: "Project", exchange_id: int, request_groups: Callable[["HttpExchangePreview"], tuple[dict, dict]],
) -> tuple[set[str], set[str], bool, bool]:
    try:
        exchange = project.get_exchange_preview(exchange_id, include_response=False)
    except (DataError, TypeError, RecursionError):
        exchange = None
    if exchange is None:
        return set(), set(), False, True
    query, form = request_groups(exchange)
    query_names, query_incomplete = _parameter_names(query)
    form_names, form_incomplete = _parameter_names(form)
    request = exchange.request
    if form["state"] == "not_form" and (request.body or request.body_bytes != 0):
        form_incomplete = True
    try:
        provenance = project.har_provenance(exchange_id)
        request_incomplete = provenance is not None and provenance.request_incomplete
    except ProjectFormatError:
        request_incomplete = True
    if request_incomplete:
        return query_names, set(), bool(query["rows"]), True
    return query_names, form_names, bool(query["rows"] or form["rows"]), query_incomplete or form_incomplete


_ResourceKey = tuple[str, str]


def _witness(exchange_id: int, location: _ResourceKey, *, multi: bool) -> dict:
    origin, path = location
    limit = _DISPLAY_PATH_BYTES - len(origin) if multi else _DISPLAY_PATH_BYTES
    row = {"id": str(exchange_id), "path": _display_path(path, limit)}
    if multi:
        row["origin"] = origin
    return row


def _sample_urls(paths: dict[_ResourceKey, tuple[str, int]]) -> list[tuple[_ResourceKey, tuple[str, int]]]:
    ordered = sorted(paths.items(), key=lambda item: -item[1][1])
    if len(ordered) <= _URL_ROWS:
        return ordered
    # Keep one accessible witness for each category, even if newer rows all belong to one category.
    representatives: dict[str, _ResourceKey] = {}
    for path, (state, _) in ordered:
        representatives.setdefault(state, path)
    sample = set(representatives.values())
    for path, _ in ordered:
        if len(sample) == _URL_ROWS:
            break
        sample.add(path)
    return [row for row in ordered if row[0] in sample]


def summarize_resources(
    project: "Project", selection: ResourceSummarySelection,
    request_groups: Callable[["HttpExchangePreview"], tuple[dict, dict]],
) -> dict:
    document = project.scope_document() if selection.scope_only else ""
    scope = compile_project_scope(json.loads(document)) if document else ProjectScope()
    multi = bool(selection.additional_branches)
    branches = selection.branches
    matches = incomplete = scanned = 0
    before = None
    paths: dict[_ResourceKey, tuple[str, int]] = {}
    parameters: dict[tuple[str, str], dict[_ResourceKey, int]] = {}
    # Read the same bounded resource pages used by Site map, even for sparse branch/scope filters.
    for _ in range(RESOURCE_SUMMARY_SCAN_LIMIT // HTTP_RESOURCE_PAGE_SIZE):
        page = project.http_resource_page(before_id=before)
        scanned += len(page.observations) + page.omitted_count
        before = page.next_before_id
        for observation in page.observations:
            origin, path = observation.origin.label, observation.path
            if not any(branch.contains(origin, path) for branch in branches):
                continue
            if selection.scope_only and not scope.contains(origin + path):
                continue
            matches += 1
            exchange_id = observation.exchange_id
            query, form, has_parameters, missing = _request_summary(project, exchange_id, request_groups)
            incomplete += missing
            state = "with" if has_parameters else "unknown" if missing else "without"
            location = origin, path
            if location not in paths or _URL_STATES.index(state) > _URL_STATES.index(paths[location][0]):
                paths[location] = (state, exchange_id)
            for source, names in zip(_SOURCE_NAMES, (query, form), strict=True):
                for name in names:
                    parameters.setdefault((name, source), {}).setdefault(location, exchange_id)
        if before is None:
            break
    url_rows = _sample_urls(paths)
    parameter_rows = sorted(parameters.items(), key=lambda item: (-len(item[1]), item[0]))[:_PARAMETER_ROWS]
    counts = Counter(state for state, _ in paths.values())
    return {
        "ok": True, "scanned": scanned, "matched": matches, "incomplete": incomplete, "limited": before is not None,
        "urlsWithParameters": counts["with"], "urlsWithoutParameters": counts["without"], "urlsUnknown": counts["unknown"],
        "urls": [{**_witness(exchange_id, location, multi=multi), "state": state}
                 for location, (state, exchange_id) in url_rows],
        "parameters": [
            {"name": name, "source": source, "count": len(witnesses),
             "witnesses": [_witness(exchange_id, location, multi=multi)
                           for location, exchange_id in list(witnesses.items())[:_PARAMETER_WITNESSES]]}
            for (name, source), witnesses in parameter_rows
        ],
        "parametersOmitted": len(parameters) - len(parameter_rows), "urlsOmitted": len(paths) - len(url_rows),
    }


def _valid_count(value: object, maximum: int, *, minimum: int = 0) -> bool:
    return type(value) is int and minimum <= value <= maximum


def _valid_witness(row: object, origins: frozenset[str], *, resource: bool = False) -> bool:
    fields = {"id", "path", "state"} if resource else {"id", "path"}
    if origins:
        fields.add("origin")
    if not isinstance(row, dict) or row.keys() != fields:
        return False
    origin = row.get("origin", "")
    if origins and (not isinstance(origin, str) or origin not in origins):
        return False
    path_limit = _DISPLAY_PATH_BYTES - len(origin.encode("utf-8"))
    exchange_id, path = row["id"], row["path"]
    return (isinstance(exchange_id, str) and 1 <= len(exchange_id) <= 19 and exchange_id.isascii()
            and exchange_id.isdecimal() and exchange_id[0] != "0" and int(exchange_id) <= SQLITE_INT_MAX
            and isinstance(path, str) and len(path) <= path_limit and path.startswith("/")
            and path.isprintable() and not _UNSAFE_PATH.search(path) and len(path.encode("utf-8")) <= path_limit
            and (not resource or row["state"] in _URL_STATES))


def valid_resource_summary_reply(reply: dict, selection: ResourceSummarySelection | None = None) -> bool:
    if reply.keys() != _RESULT_FIELDS or reply["ok"] is not True:
        return False
    scanned, matched = reply["scanned"], reply["matched"]
    if (not _valid_count(scanned, RESOURCE_SUMMARY_SCAN_LIMIT) or not _valid_count(matched, scanned)
            or not _valid_count(reply["incomplete"], matched) or type(reply["limited"]) is not bool
            or (reply["limited"] and scanned != RESOURCE_SUMMARY_SCAN_LIMIT)):
        return False
    counts = [reply[key] for key in ("urlsWithoutParameters", "urlsUnknown", "urlsWithParameters")]
    if not all(_valid_count(count, matched) for count in counts) or sum(counts) > matched:
        return False
    urls, parameters = reply["urls"], reply["parameters"]
    if (not isinstance(urls, list) or len(urls) != min(_URL_ROWS, sum(counts))
            or not _valid_count(reply["urlsOmitted"], matched) or reply["urlsOmitted"] != sum(counts) - len(urls)
            or not isinstance(parameters, list) or len(parameters) > _PARAMETER_ROWS
            or not _valid_count(reply["parametersOmitted"], matched * 64)
            or (reply["parametersOmitted"] and len(parameters) != _PARAMETER_ROWS)):
        return False
    origins = frozenset(branch.origin for branch in selection.branches) if selection and selection.additional_branches else frozenset()
    if (any(not _valid_witness(row, origins, resource=True) for row in urls)
            or len({row["id"] for row in urls}) != len(urls)
            or any(sum(row["state"] == state for row in urls) > count for state, count in zip(_URL_STATES, counts, strict=True))):
        return False
    seen = set()
    for parameter in parameters:
        if not isinstance(parameter, dict) or parameter.keys() != {"name", "source", "count", "witnesses"}:
            return False
        name, source, count, witnesses = (parameter[key] for key in ("name", "source", "count", "witnesses"))
        if (not isinstance(name, str) or not 1 <= len(name) <= _PARAMETER_NAME_CHARS or not name.isprintable()
                or source not in _SOURCE_NAMES or (name, source) in seen or not _valid_count(count, counts[2], minimum=1)
                or not isinstance(witnesses, list) or len(witnesses) != min(count, _PARAMETER_WITNESSES)
                or any(not _valid_witness(witness, origins) for witness in witnesses)
                or len({witness["id"] for witness in witnesses}) != len(witnesses)):
            return False
        seen.add((name, source))
    return True
