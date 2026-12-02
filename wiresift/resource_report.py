"""Export an offline resource summary without recorded message contents."""

from hashlib import sha256
from html import escape
import json
import re

from .message_preview import visible_text
from .resource_summary import (
    RESOURCE_SUMMARY_OPTIONAL_FIELDS, RESOURCE_SUMMARY_REQUEST_FIELDS, ResourceSummarySelection,
    parse_resource_summary_request,
)


RESOURCE_REPORT_PREVIEW_FIELDS = {*RESOURCE_SUMMARY_REQUEST_FIELDS, "format"}
RESOURCE_REPORT_SAVE_FIELDS = {*RESOURCE_REPORT_PREVIEW_FIELDS, "digest", "receipt"}
RESOURCE_REPORT_DOCUMENT_BYTES = 256 * 1024
_DIGEST = re.compile(r"[0-9a-f]{64}")
_COUNTS = (
    ("scanned", "Exchanges sampled"), ("matched", "Exchanges in selection"),
    ("incomplete", "Exchanges with incomplete data"), ("limited", "Scan limit reached"),
    ("urlsWithParameters", "URLs with parameters"), ("urlsWithoutParameters", "URLs without parameters"),
    ("urlsUnknown", "URLs with incomplete data"), ("parametersTotal", "Parameter names"),
    ("urlsOmitted", "URLs omitted from details"), ("parametersOmitted", "Parameter names omitted from details"),
)
_URL_STATES = {"with": "With parameters", "without": "Without parameters", "unknown": "Incomplete data"}
_SOURCES = {"query": "URL query", "form": "Form body"}


def parse_resource_report_request(
    command: dict, *, allow_private: bool = False,
) -> tuple[ResourceSummarySelection, str]:
    action = command.get("action")
    optional = RESOURCE_SUMMARY_OPTIONAL_FIELDS | ({"_passphrase"} if allow_private else set())
    if action == "resourceReportPreview":
        required = RESOURCE_REPORT_PREVIEW_FIELDS
    elif action == "resourceReportSave":
        required = RESOURCE_REPORT_SAVE_FIELDS | ({"_destination"} if allow_private else set())
        for field in ("digest", "receipt"):
            value = command.get(field)
            if not isinstance(value, str) or _DIGEST.fullmatch(value) is None:
                raise ValueError("Invalid resource report approval")
    else:
        raise ValueError("Invalid resource report action")
    if command.keys() - optional != required or command["format"] not in ("html", "json"):
        raise ValueError("Invalid resource report request")
    summary_command = {field: command[field] for field in command.keys()
                       & (RESOURCE_SUMMARY_REQUEST_FIELDS | RESOURCE_SUMMARY_OPTIONAL_FIELDS)}
    summary_command["action"] = "resourceSummary"
    return parse_resource_summary_request(summary_command), command["format"]


def _text(value: object) -> str:
    if type(value) is bool:
        return "Yes" if value else "No"
    return escape(visible_text(str(value), multiline=False), quote=False)


def _location(row: dict) -> str:
    return row.get("origin", "") + row["path"]


def _html_selection(selection: dict) -> str:
    if "branches" in selection:
        branches = "".join(
            f"<li>{_text(branch['kind'])} <code>{_text(branch['origin'] + (branch['path'] or '/'))}</code></li>"
            for branch in selection["branches"]
        )
        return f"<dt>Selected branches</dt><dd><ul>{branches}</ul></dd>"
    return f"""<dt>Origin</dt><dd><code>{_text(selection['origin'])}</code></dd>
<dt>Kind</dt><dd>{_text(selection['kind'])}</dd>
<dt>Selected path</dt><dd><code>{_text(selection['path'] or '/')}</code></dd>"""


def _html_document(report: dict) -> str:
    selection = report["selection"]
    counts = "\n".join(f"<dt>{label}</dt><dd>{_text(report['summary'][key])}</dd>" for key, label in _COUNTS)
    urls = "\n".join(
        f"<tr><td><code>{_text(_location(row))}</code></td><td>{_URL_STATES[row['state']]}</td></tr>"
        for row in report["urls"]
    )
    parameters = []
    for row in report["parameters"]:
        samples = "".join(f"<li><code>{_text(_location(path) if isinstance(path, dict) else path)}</code></li>"
                          for path in row["samplePaths"])
        parameters.append(
            f"<tr><td><code>{_text(row['name'])}</code></td><td>{_SOURCES[row['source']]}</td>"
            f"<td>{row['count']}</td><td><ul>{samples}</ul></td></tr>"
        )
    parameter_rows = "\n".join(parameters)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>WireSift resource analysis</title>
<style>
body {{ font: 16px/1.5 system-ui, sans-serif; max-width: 76rem; margin: auto; padding: 2rem 1rem; color: #242033; background: #fff; }}
h1, h2 {{ color: #37235a; }}
dl {{ display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: .3rem 1rem; }}
dt {{ font-weight: 600; }} dd {{ margin: 0; }}
table {{ border-collapse: collapse; width: 100%; }}
th, td {{ border: 1px solid #d9d2e7; padding: .5rem; text-align: left; vertical-align: top; }}
th {{ background: #f0ebf9; }} ul {{ margin: 0; padding-left: 1.25rem; }}
dd, td {{ overflow-wrap: anywhere; }}
</style>
</head>
<body>
<main>
<h1>WireSift resource analysis</h1>
<h2>Selection</h2>
<dl>
{_html_selection(selection)}
<dt>Project scope only</dt><dd>{_text(selection['scopeOnly'])}</dd>
</dl>
<h2>Summary</h2>
<dl>
{counts}
</dl>
<h2>Observed URLs</h2>
<table>
<thead><tr><th scope="col">Path</th><th scope="col">State</th></tr></thead>
<tbody>
{urls}
</tbody>
</table>
<h2>Parameter names</h2>
<table>
<thead><tr><th scope="col">Name</th><th scope="col">Source</th><th scope="col">Observed paths</th><th scope="col">Sample paths</th></tr></thead>
<tbody>
{parameter_rows}
</tbody>
</table>
</main>
</body>
</html>
"""


def resource_report_receipt(stamp: str, selection: dict, export_format: str, digest: str) -> str:
    scope = "1" if selection["scopeOnly"] else "0"
    if "additionalBranches" in selection:
        branches = [selection, *selection["additionalBranches"]]
        branch_fields = (branch[field] for branch in branches for field in ("kind", "origin", "path"))
        fields = ("wiresift-resource-report-v2", stamp, scope, str(len(branches)), *branch_fields, export_format, digest)
    else:
        fields = ("wiresift-resource-report-v1", stamp, selection["kind"], selection["origin"],
                  selection["path"], scope, export_format, digest)
    return sha256("\n".join(fields).encode("utf-8")).hexdigest()


def resource_report_preview(selection: ResourceSummarySelection, export_format: str, summary: dict, *, stamp: str) -> dict:
    multi = bool(selection.additional_branches)
    request_selection = {**selection.descriptor(), "scopeOnly": selection.scope_only}
    report_selection = request_selection
    if multi:
        request_selection["additionalBranches"] = [branch.descriptor() for branch in selection.additional_branches]
        report_selection = {"scopeOnly": selection.scope_only, "branches": [branch.descriptor() for branch in selection.branches]}
    location_fields = ("origin", "path") if multi else ("path",)
    urls = [{key: row[key] for key in (*location_fields, "state")} for row in summary["urls"]]
    parameters = [
        {"name": row["name"], "source": row["source"], "count": row["count"],
         "samplePaths": [{key: witness[key] for key in location_fields} if multi else witness["path"]
                         for witness in row["witnesses"]]}
        for row in summary["parameters"]
    ]
    report = {
        "version": 2 if multi else 1,
        "selection": report_selection,
        "summary": {
            **{key: summary[key] for key, _ in _COUNTS if key != "parametersTotal"},
            "parametersTotal": len(parameters) + summary["parametersOmitted"],
        },
        "urls": urls,
        "parameters": parameters,
    }
    all_urls = len(urls)
    all_parameters = len(parameters)
    while True:
        coverage = report["summary"]
        coverage["urlsOmitted"] = summary["urlsOmitted"] + all_urls - len(report["urls"])
        coverage["parametersOmitted"] = summary["parametersOmitted"] + all_parameters - len(report["parameters"])
        document = _html_document(report) if export_format == "html" else json.dumps(report, ensure_ascii=False, indent=2) + "\n"
        data = document.encode("utf-8")
        # Leave space for the JSON bridge envelope, even when quoting doubles almost every byte.
        if len(data) <= RESOURCE_REPORT_DOCUMENT_BYTES - 1024:
            digest = sha256(data).hexdigest()
            return {"ok": True, "format": export_format, "document": document, "digest": digest,
                    "receipt": resource_report_receipt(stamp, request_selection, export_format, digest)}
        if not report["urls"] and not report["parameters"]:
            raise ValueError("Resource report selection exceeds the document size limit")
        report["urls"] = report["urls"][:len(report["urls"]) // 2]
        report["parameters"] = report["parameters"][:len(report["parameters"]) // 2]
