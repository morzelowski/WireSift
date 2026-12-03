"""Run the bundled desktop workspace in GTK and WebKitGTK on Linux."""

from base64 import b64decode
from binascii import Error as Base64Error
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, suppress
from dataclasses import dataclass, field
import errno
from hashlib import sha256
import json
import os
from pathlib import Path
import selectors
import subprocess
import sys
from tempfile import TemporaryDirectory, mkdtemp
from threading import Lock
from time import monotonic

from .ca_store import ca_status
from .capture import HttpListenerConfig
from .desktop_capture import _capture_listeners
from .diagnostics import MAX_EVENTS, DiagnosticDetail, DiagnosticRecord, Event
from .html_preferences import load_preferences, preference_directory, save_preference, valid_preference
from .linux_browser import DesktopBrowser, browser_proxy
from .linux_capture import HISTORY_COMMAND_LIMIT, LIVE_READ_ACTIONS, CaptureClient
from .linux_project_dialogs import copy_passphrase_dialog, passphrase_dialog, project_dialog, valid_passphrase
from .listener_settings import (
    LISTENER_SETTINGS_BYTES, InvalidListenerSettings, encode_listener_settings, listener_network_settings,
)
from .message_search import SEARCH_REQUEST_FIELDS, parse_search_request, valid_search_reply
from .project import (
    ENCRYPTED_PROJECT_SUFFIX, HISTORY_FILTER_LIMIT, HISTORY_FILTER_NAME_LIMIT, HISTORY_FILTER_QUERY_LIMIT,
    Project, WORKBENCH_SNAPSHOT_LIMIT, valid_annotation_note,
)
from .resource_report import (
    RESOURCE_REPORT_DOCUMENT_BYTES, RESOURCE_REPORT_PREVIEW_FIELDS, RESOURCE_REPORT_SAVE_FIELDS,
    parse_resource_report_request, resource_report_receipt,
)
from .resource_summary import (
    RESOURCE_SUMMARY_FRAME_BYTES, RESOURCE_SUMMARY_OPTIONAL_FIELDS, RESOURCE_SUMMARY_REQUEST_FIELDS, parse_resource_summary_request,
    valid_resource_summary_reply,
)

_PAGE_URI = "wiresift://desktop/index.html"
_ASSETS = {
    "index.html": "text/html",
    "styles.css": "text/css",
    "app.js": "text/javascript",
    "locales.js": "text/javascript",
    "comparison.js": "text/javascript",
    "decoder.js": "text/javascript",
    "traffic-statistics.js": "text/javascript",
    "variations.js": "text/javascript",
}
_POLICY = (
    "default-src 'none'; script-src wiresift:; style-src 'unsafe-inline' wiresift:; "
    "base-uri 'none'; form-action 'none'; frame-src 'none'; child-src 'none'; frame-ancestors 'none'; "
    "connect-src 'none'; worker-src 'none'; object-src 'none'; img-src 'none'"
)
_TEMPORARY_PROJECT = "createTemporary"
_TEMPORARY_FILENAME = "Temporary project.wiresift"
_PROJECT_ACTIONS = {"open", "create", _TEMPORARY_PROJECT}
_ENCRYPTED_COPY = "projectEncryptedCopy"
_RUNNING_CAPTURE_CONTROLS = {"captureStatus", "captureStop"}
_CAPTURE_ACTIONS = {"captureStart", *_RUNNING_CAPTURE_CONTROLS}
_BROWSER_ERRORS = {
    "browser_unavailable", "browser_requires_capture", "browser_listener_in_use", "browser_launch_failed",
    "browser_ca_unavailable", "browser_ca_invalid",
}
_CAPTURE_ERRORS = {
    "capture_unavailable", "capture_start_failed", "capture_stop_failed", "capture_unconfirmed",
    "project_busy", "project_changed", "unlock_failed", "encryption_unavailable", "invalid_request",
}
_CAPTURE_READ_ERRORS = {
    "busy", "invalid_request", "not_found", "project_read_failed", "project_changed", "invalid_scope", "scope_load_failed",
    "workbench_load_failed", "listener_settings_load_failed", "diagnostics_unavailable",
}
_REPLAY_FIELDS = {"origin", "method", "path", "contentType", "bodyBase64"}
_LARGE_WORKSPACE_ACTIONS = {"workbenchLoad", "workbenchSave", "organizerLoad", "organizerSave"}
_SCOPE_ACTIONS = {"scopeLoad", "scopeSave"}
_LISTENER_SETTINGS_ACTIONS = {"listenerSettingsLoad", "listenerSettingsSave"}
_CA_ACTIONS = {"caStatus", "caEnsure", "caExport"}
_EVIDENCE_ACTIONS = {"evidencePreview", "evidenceSave"}
_REVIEW_REPORT_ACTIONS = {"reviewReportPreview", "reviewReportSave"}
_RESOURCE_REPORT_ACTIONS = {"resourceReportPreview", "resourceReportSave"}
_RESOURCE_ANALYSIS_ACTIONS = {"resourceSummary", *_RESOURCE_REPORT_ACTIONS}
_REPORT_EXPORTS = {"evidenceSave", "reviewReportSave", "resourceReportSave"}
_REVIEW_REPORT_FIELDS = {"action", "scopeOnly", "rule", "exchangeId"}
_PASSIVE_RULES = {
    "cookie_secure_missing": 8192, "cookie_samesite_none_insecure": 8192, "hsts_missing": 1, "nosniff_missing": 1,
}
_HAR_ACTIONS = {"harPreview", "harImport"}
_HISTORY_FILTER_WRITES = {"historyFilterSave", "historyFilterDelete"}
_HISTORY_FILTER_ACTIONS = {"historyFilters", *_HISTORY_FILTER_WRITES}
_PROJECT_WRITES = {
    "annotate", "workbenchSave", "scopeSave", "listenerSettingsSave", "organizerSave", "harImport", *_HISTORY_FILTER_WRITES,
}
_SELECTION_UNCONFIRMED = {
    "project_changed", "annotation_save_unconfirmed", "workbench_save_unconfirmed", "scope_save_unconfirmed",
    "listener_settings_save_unconfirmed", "organizer_save_unconfirmed", "har_import_unconfirmed",
    "history_filter_save_unconfirmed",
}
_REQUEST_KEYS = {
    "open": {"action", "locale"}, "create": {"action", "locale"}, _TEMPORARY_PROJECT: {"action", "locale"},
    _ENCRYPTED_COPY: {"action", "locale"},
    "diagnostics": {"action"}, "setLocale": {"action", "locale"},
    "setPreference": {"action", "key", "value"},
    "history": {"action", "query", "before", "after", "through", "scopeOnly", "statusClass", "bookmarkedOnly", "source"},
    "historyFilters": {"action"},
    "historyFilterSave": {"action", "name", "query", "statusClass", "bookmarkedOnly"},
    "historyFilterDelete": {"action", "id"},
    "resources": {"action", "before", "scopeOnly"},
    "resourceSummary": RESOURCE_SUMMARY_REQUEST_FIELDS | RESOURCE_SUMMARY_OPTIONAL_FIELDS,
    "resourceReportPreview": RESOURCE_REPORT_PREVIEW_FIELDS | RESOURCE_SUMMARY_OPTIONAL_FIELDS,
    "resourceReportSave": {*RESOURCE_REPORT_SAVE_FIELDS, *RESOURCE_SUMMARY_OPTIONAL_FIELDS, "locale"},
    "searchMessages": {*SEARCH_REQUEST_FIELDS, "before"},
    "message": {"action", "id"}, "messageHead": {"action", "id", "side"},
    "messageChunk": {"action", "id", "side", "offset", "limit"},
    "annotate": {"action", "id", "note", "bookmarked"},
    "replay": {"action", "id", "attempt", "headers", *_REPLAY_FIELDS},
    "cancelReplay": {"action", "attempt"},
    "workbenchLoad": {"action"}, "workbenchSave": {"action", "snapshot"},
    "scopeLoad": {"action"}, "scopeSave": {"action", "scope"},
    "listenerSettingsLoad": {"action"}, "listenerSettingsSave": {"action", "settings"},
    "caStatus": {"action"}, "caEnsure": {"action"}, "caExport": {"action"},
    "organizerLoad": {"action"}, "organizerSave": {"action", "organizer"},
    "evidencePreview": {"action", "id", "format"},
    "evidenceSave": {"action", "id", "format", "digest", "locale"},
    "harPreview": {"action", "locale"}, "harImport": {"action", "digest", "entries"},
    "apiCompare": {"action", "origin", "prefix", "choose", "locale"},
    "passiveReview": {"action", "scopeOnly"},
    "reviewReportPreview": _REVIEW_REPORT_FIELDS,
    "reviewReportSave": {*_REVIEW_REPORT_FIELDS, "digest", "locale"},
    "captureStart": {"action", "bindHost", "port", "additionalListeners"},
    "captureStatus": {"action"}, "captureStop": {"action"},
    "browserOpen": {"action", "listenerIndex"},
}
_ERRORS = {
    "unsupported_project", "invalid_request", "project_read_failed", "not_found", "project_busy", "project_changed",
    "unlock_failed", "encryption_unavailable", "project_create_failed", "project_created_unavailable", "project_exists",
    "project_copy_failed", "project_copy_durability", "project_copy_unconfirmed",
    "annotation_save_failed", "annotation_save_unconfirmed",
    "replay_invalid_destination", "replay_failed", "replay_timeout", "replay_cancelled",
    "replay_tls_untrusted", "replay_tls_failed", "replay_upstream_failed",
    "workbench_load_failed", "workbench_save_failed", "workbench_save_unconfirmed",
    "scope_load_failed", "scope_save_failed", "scope_save_unconfirmed", "invalid_scope",
    "listener_settings_load_failed", "listener_settings_save_failed", "listener_settings_save_unconfirmed",
    "invalid_listener_settings",
    "organizer_load_failed", "organizer_save_failed", "organizer_save_unconfirmed", "invalid_organizer",
    "evidence_preview_failed", "evidence_save_failed", "evidence_exists", "evidence_changed", "evidence_save_unconfirmed",
    "har_invalid", "har_limit", "har_source_changed", "har_import_failed", "har_import_unconfirmed",
    "api_invalid", "api_limit", "api_source_changed", "api_compare_failed", "api_origin_invalid",
    "passive_review_failed", "review_report_failed", "message_search_failed", "resource_summary_failed", "resource_report_failed",
    "history_filters_failed", "history_filter_name_conflict", "history_filter_limit",
    "history_filter_save_failed", "history_filter_save_unconfirmed",
    "ca_unavailable", "ca_invalid", "ca_missing", "ca_export_failed", "ca_exists", "ca_export_unconfirmed",
    "diagnostics_unavailable",
}
_COMMAND_LIMIT = 8192
_ANNOTATION_LIMIT = 32768
_REPLAY_LIMIT = 32768
_REPLAY_LIVE_LIMIT = 48 * 1024
_REPLY_LIMIT = 512 * 1024
_COPY_TIMEOUT = 300
_REVIEW_DOCUMENT_LIMIT = 256 * 1024
_WORKSPACE_SNAPSHOT_LIMIT = 4 * 1024 * 1024
_WORKSPACE_FRAME_LIMIT = 9 * 1024 * 1024
_SCOPE_SNAPSHOT_LIMIT = 96 * 1024
_SCOPE_FRAME_LIMIT = 256 * 1024
_HISTORY_FILTER_FRAME_LIMIT = 1024 * 1024
_EVIDENCE_DOCUMENT_LIMIT = 16 * 1024
_HAR_ENTRY_LIMIT = 200
_API_ROW_LIMIT = 384
_API_SUFFIXES = (".json", ".yaml", ".yml")
_STDIN_HELPER = (
    "import runpy, sys; sys.path[:0] = sys.argv[1:3]; del sys.argv[1:3]; "
    "runpy.run_module(sys.argv.pop(1), run_name='__main__')"
)
_LABELS = {
    "en": ("Open project", "Open", "New project", "Create", "Cancel", "Unlock encrypted project", "Passphrase", "Unlock"),
    "pl": ("Otwórz projekt", "Otwórz", "Nowy projekt", "Utwórz", "Anuluj", "Odblokuj zaszyfrowany projekt", "Hasło", "Odblokuj"),
    "de": ("Projekt öffnen", "Öffnen", "Neues Projekt", "Erstellen", "Abbrechen",
           "Verschlüsseltes Projekt entsperren", "Passphrase", "Entsperren"),
    "fr": ("Ouvrir un projet", "Ouvrir", "Nouveau projet", "Créer", "Annuler",
           "Déverrouiller le projet chiffré", "Phrase secrète", "Déverrouiller"),
    "pt-BR": ("Abrir projeto", "Abrir", "Novo projeto", "Criar", "Cancelar",
              "Desbloquear projeto criptografado", "Senha", "Desbloquear"),
}
_CA_DIALOG_TITLE = {
    "en": "Export CA certificate", "pl": "Eksportuj certyfikat CA", "de": "CA-Zertifikat exportieren",
    "fr": "Exporter le certificat de l’autorité", "pt-BR": "Exportar certificado da CA",
}
_DISCARD_TEMPORARY_TEXT = {
    "en": ("Discard the temporary project?",
           "Quitting deletes the temporary project and its recorded data. To keep it, cancel and save an encrypted copy.",
           "Discard and quit"),
    "pl": ("Usunąć projekt tymczasowy?",
           "Zamknięcie aplikacji usunie projekt tymczasowy i jego dane. Aby je zachować, anuluj i zapisz zaszyfrowaną kopię.",
           "Usuń i zamknij"),
    "de": ("Temporäres Projekt verwerfen?",
           "Beim Beenden werden das temporäre Projekt und seine Daten gelöscht. Brechen Sie ab und speichern Sie eine "
           "verschlüsselte Kopie, um die Daten zu behalten.",
           "Verwerfen und beenden"),
    "fr": ("Supprimer le projet temporaire ?",
           "Quitter efface le projet temporaire et ses données. Pour les conserver, annulez et enregistrez une copie chiffrée.",
           "Supprimer et quitter"),
    "pt-BR": ("Descartar o projeto temporário?",
              "Sair exclui o projeto temporário e seus dados. Para mantê-los, cancele e salve uma cópia criptografada.",
              "Descartar e sair"),
}
_DISCARD_TEMPORARY_STATUS = {
    "en": ("Finishing project operations…", "The temporary project could not be fully removed.", "Quit"),
    "pl": ("Kończenie operacji projektu…", "Nie udało się całkowicie usunąć projektu tymczasowego.", "Zamknij"),
    "de": ("Projektvorgänge werden abgeschlossen…", "Das temporäre Projekt konnte nicht vollständig gelöscht werden.",
           "Beenden"),
    "fr": ("Finalisation des opérations du projet…", "Le projet temporaire n’a pas pu être entièrement supprimé.", "Quitter"),
    "pt-BR": ("Concluindo as operações do projeto…", "O projeto temporário não pôde ser completamente removido.", "Sair"),
}
_EVIDENCE_DIALOG_TEXT = {
    "en": ("Save redacted evidence", "Save"),
    "pl": ("Zapisz zredagowany dowód", "Zapisz"),
    "de": ("Redigierte Belege speichern", "Speichern"),
    "fr": ("Enregistrer les éléments expurgés", "Enregistrer"),
    "pt-BR": ("Salvar evidência com supressões", "Salvar"),
}
_COPY_DIALOG_TEXT = {
    "en": ("Save encrypted copy", "Set the copy’s passphrase", "New passphrase", "Confirm new passphrase",
           "Enter the same passphrase in both fields (up to 1,024 UTF-8 bytes)."),
    "pl": ("Zapisz zaszyfrowaną kopię", "Ustaw hasło kopii", "Nowe hasło", "Potwierdź nowe hasło",
           "Wpisz to samo hasło w obu polach (do 1024 bajtów UTF-8)."),
    "de": ("Verschlüsselte Kopie speichern", "Passphrase für die Kopie festlegen", "Neue Passphrase",
           "Neue Passphrase bestätigen", "Geben Sie in beide Felder dieselbe Passphrase ein (bis zu 1024 UTF-8-Bytes)."),
    "fr": ("Enregistrer une copie chiffrée", "Définir la phrase secrète de la copie", "Nouvelle phrase secrète",
           "Confirmer la nouvelle phrase secrète", "Saisissez la même phrase dans les deux champs (1 024 octets UTF-8 au maximum)."),
    "pt-BR": ("Salvar uma cópia criptografada", "Definir a senha da cópia", "Nova senha", "Confirmar a nova senha",
              "Digite a mesma senha nos dois campos (até 1.024 bytes UTF-8)."),
}
_REVIEW_REPORT_DIALOG_TITLE = {
    "en": "Save passive review report",
    "pl": "Zapisz raport przeglądu pasywnego",
    "de": "Bericht zur passiven Prüfung speichern",
    "fr": "Enregistrer le rapport d’analyse passive",
    "pt-BR": "Salvar relatório da análise passiva",
}
_RESOURCE_REPORT_DIALOG_TITLE = {
    "en": "Save resource analysis report",
    "pl": "Zapisz raport analizy zasobów",
    "de": "Bericht zur Ressourcenanalyse speichern",
    "fr": "Enregistrer le rapport d’analyse des ressources",
    "pt-BR": "Salvar relatório da análise de recursos",
}
_HAR_DIALOG_TEXT = {
    "en": "Choose a HAR file",
    "pl": "Wybierz plik HAR",
    "de": "HAR-Datei auswählen",
    "fr": "Sélectionner un fichier HAR",
    "pt-BR": "Selecionar um arquivo HAR",
}
_API_DIALOG_TEXT = {
    "en": "Choose an OpenAPI definition",
    "pl": "Wybierz definicję OpenAPI",
    "de": "OpenAPI-Definition auswählen",
    "fr": "Sélectionner une définition OpenAPI",
    "pt-BR": "Selecionar uma definição OpenAPI",
}


@dataclass(frozen=True)
class _Selection:
    path: Path
    stamp: str | None = None
    passphrase: str | None = field(default=None, repr=False)


@dataclass(frozen=True)
class _HarApproval:
    selection: _Selection
    source: Path = field(repr=False)
    digest: str
    entries: frozenset[int]


@dataclass(frozen=True)
class _ApiApproval:
    selection: _Selection
    source: Path = field(repr=False)
    digest: str


@dataclass(frozen=True)
class _Request:
    fields: dict
    context: object
    reply: object

    @property
    def action(self) -> str:
        return self.fields["action"]


class _ReplayJob:
    def __init__(self, attempt: str) -> None:
        self.attempt = attempt
        self._lock = Lock()
        self._process: subprocess.Popen | None = None
        self._cancelled = False
        self._finished = False

    def cancel(self) -> bool:
        with self._lock:
            if self._finished or self._cancelled:
                return False
            if self._process is not None:
                if self._process.poll() is not None:
                    return False
                try:
                    self._process.kill()
                except OSError:
                    return False
            self._cancelled = True
            return True

    def execute(self, arguments: tuple[str, ...], data: bytes) -> bytes:
        with self._lock:
            if self._cancelled:
                return b""
            process = subprocess.Popen(arguments, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                       stderr=subprocess.DEVNULL)
            self._process = process
        with process:
            try:
                stdout, _ = process.communicate(data, timeout=8)
            except subprocess.TimeoutExpired:
                process.kill()
                raise
        if process.returncode:
            raise subprocess.CalledProcessError(process.returncode, arguments)
        return stdout

    def run(self, selection: _Selection, fields: dict, capture: CaptureClient | None = None) -> dict:
        try:
            if capture is None:
                result = _run_project(selection, fields, self)
            else:
                prepared, keep = _run_capture(capture, selection, {"action": "replayPrepare", "id": fields["id"]})
                if not keep:
                    result = _failure("capture_unconfirmed")
                elif not prepared["ok"]:
                    result = prepared
                else:
                    result = _run_project(selection, fields, self, live_settings=prepared["settings"])
        finally:
            with self._lock:
                self._finished = True
                self._process = None
                cancelled = self._cancelled
        return _failure("replay_cancelled") if cancelled else result


def _gtk_bindings():
    import gi

    gi.require_version("Gtk", "3.0")
    gi.require_version("WebKit2", "4.1")
    gi.require_version("JavaScriptCore", "4.1")
    gi.require_version("Soup", "3.0")
    from gi.repository import Gio, GLib, Gtk, JavaScriptCore, Soup, WebKit2

    return Gio, GLib, Gtk, JavaScriptCore, Soup, WebKit2


def _valid_identifier(value) -> bool:
    return (
        isinstance(value, str) and 1 <= len(value) <= 19 and value.isascii() and value.isdecimal()
        and value[0] != "0" and int(value) <= 2**63 - 1
    )


def _fits_utf8(value: object, limit: int) -> bool:
    if not isinstance(value, str) or len(value) > limit:
        return False
    try:
        return len(value.encode("utf-8")) <= limit
    except UnicodeEncodeError:
        return False


def _is_digest(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(char in "0123456789abcdef" for char in value)


def _is_har_index(value: object) -> bool:
    return type(value) is int and 1 <= value <= _HAR_ENTRY_LIMIT


def _valid_history_text(value: object, limit: int) -> bool:
    return isinstance(value, str) and len(value) <= limit and "\0" not in value and _fits_utf8(value, 4 * limit)


def _valid_status_class(value: object) -> bool:
    return value is None or (type(value) is int and 1 <= value <= 5)


def _unique_request_fields(pairs: list[tuple[str, object]]) -> dict:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("Duplicate request field")
    return fields


def _parse_request(raw: str | None) -> dict | None:
    try:
        if not isinstance(raw, str) or len(raw) > _WORKSPACE_FRAME_LIMIT:
            return None
        fields = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    if not isinstance(fields, dict) or not isinstance(action := fields.get("action"), str):
        return None
    allowed = _REQUEST_KEYS.get(action)
    if allowed is None or fields.keys() - allowed or (action == "setLocale" and fields.keys() != allowed):
        return None
    if "locale" in fields and (not isinstance(fields["locale"], str) or fields["locale"] not in _LABELS):
        return None
    if action in _LARGE_WORKSPACE_ACTIONS or action == "scopeSave":
        limit = _SCOPE_FRAME_LIMIT if action == "scopeSave" else _WORKSPACE_FRAME_LIMIT
        if fields.keys() != allowed or not _fits_utf8(raw, limit):
            return None
        if action == "workbenchSave" and not _fits_utf8(fields["snapshot"], _WORKSPACE_SNAPSHOT_LIMIT):
            return None
        if action == "scopeSave" and not _fits_utf8(fields["scope"], _SCOPE_SNAPSHOT_LIMIT):
            return None
        if action == "organizerSave" and not _fits_utf8(fields["organizer"], _WORKSPACE_SNAPSHOT_LIMIT):
            return None
    elif len(raw) > max(_ANNOTATION_LIMIT, _REPLAY_LIMIT):
        return None
    elif action == "setPreference":
        if (fields.keys() != allowed or not _fits_utf8(raw, _COMMAND_LIMIT)
                or len(json.loads(raw, object_pairs_hook=list)) != len(allowed)
                or not valid_preference(fields["key"], fields["value"])):
            return None
    elif action == "scopeLoad":
        if fields.keys() != allowed:
            return None
    elif action in _LISTENER_SETTINGS_ACTIONS:
        if (fields.keys() != allowed or not _fits_utf8(raw, _ANNOTATION_LIMIT if action == "listenerSettingsSave" else _COMMAND_LIMIT)
                or len(json.loads(raw, object_pairs_hook=list)) != len(allowed)
                or (action == "listenerSettingsSave" and not _fits_utf8(fields["settings"], LISTENER_SETTINGS_BYTES))):
            return None
    elif action in _EVIDENCE_ACTIONS:
        if (fields.keys() - {"locale"} != allowed - {"locale"}
                or not _valid_identifier(fields.get("id")) or fields.get("format") not in ("har", "json")
                or (action == "evidenceSave" and not _is_digest(fields.get("digest")))):
            return None
    elif action in _REVIEW_REPORT_ACTIONS:
        if (fields.keys() - {"locale"} != allowed - {"locale"} or type(fields["scopeOnly"]) is not bool
                or (fields["rule"] is not None
                    and (not isinstance(fields["rule"], str) or fields["rule"] not in _PASSIVE_RULES))
                or (fields["exchangeId"] is not None
                    and (fields["rule"] is None or not _valid_identifier(fields["exchangeId"])))
                or (action in _REPORT_EXPORTS and not _is_digest(fields.get("digest")))):
            return None
    elif action == "harImport":
        entries = fields.get("entries")
        if (fields.keys() != allowed or not _is_digest(fields.get("digest"))
                or not isinstance(entries, list) or not 1 <= len(entries) <= _HAR_ENTRY_LIMIT
                or not all(_is_har_index(index) for index in entries) or len(set(entries)) != len(entries)):
            return None
    elif action == "historyFilterSave":
        name = fields.get("name")
        if (fields.keys() != allowed or not _valid_history_text(name, HISTORY_FILTER_NAME_LIMIT) or not name.strip()
                or not _valid_history_text(fields["query"], HISTORY_FILTER_QUERY_LIMIT)
                or not _valid_status_class(fields["statusClass"]) or type(fields["bookmarkedOnly"]) is not bool):
            return None
    elif action == "historyFilterDelete":
        if not _valid_identifier(fields.get("id")):
            return None
    elif action == "apiCompare":
        if (fields.keys() - {"locale"} != allowed - {"locale"}
                or not _fits_utf8(fields.get("origin"), 1024) or not _fits_utf8(fields.get("prefix"), 1024)
                or type(fields.get("choose")) is not bool):
            return None
    elif action == "passiveReview":
        if fields.keys() != allowed or type(fields["scopeOnly"]) is not bool:
            return None
    elif action == "searchMessages":
        try:
            if not _fits_utf8(raw, _COMMAND_LIMIT) or len(json.loads(raw, object_pairs_hook=list)) != len(fields):
                return None
            parse_search_request(fields)
        except ValueError:
            return None
    elif action in _RESOURCE_ANALYSIS_ACTIONS:
        try:
            if not _fits_utf8(raw, RESOURCE_SUMMARY_FRAME_BYTES):
                return None
            json.loads(raw, object_pairs_hook=_unique_request_fields)
            if action == "resourceSummary":
                parse_resource_summary_request(fields)
            else:
                parse_resource_report_request({key: value for key, value in fields.items() if key != "locale"})
        except (ValueError, RecursionError):
            return None
    elif action == "cancelReplay":
        if fields.keys() != allowed or not _valid_identifier(fields.get("attempt")):
            return None
    elif action == "captureStart":
        try:
            _capture_listeners(fields)
        except ValueError:
            return None
    elif action in _RUNNING_CAPTURE_CONTROLS:
        if fields.keys() != allowed:
            return None
    elif action == "browserOpen":
        if (fields.keys() != allowed or type(fields["listenerIndex"]) is not int
                or not 0 <= fields["listenerIndex"] < 8 or len(json.loads(raw, object_pairs_hook=list)) != len(allowed)):
            return None
    elif action in _CA_ACTIONS:
        if fields.keys() != allowed or len(json.loads(raw, object_pairs_hook=list)) != len(allowed):
            return None
    elif action in ("history", "resources"):
        before = fields.get("before")
        query = fields.get("query", "")
        if before is not None and not _valid_identifier(before):
            return None
        if action == "history":
            after, through = fields.get("after"), fields.get("through")
            if ((after is not None and not _valid_identifier(after))
                    or (through is not None and not _valid_identifier(through))
                    or (before is not None and after is not None)):
                return None
        if "scopeOnly" in fields and type(fields["scopeOnly"]) is not bool:
            return None
        if not _valid_history_text(query, HISTORY_FILTER_QUERY_LIMIT):
            return None
        if (not _valid_status_class(fields.get("statusClass"))
                or ("bookmarkedOnly" in fields and type(fields["bookmarkedOnly"]) is not bool)):
            return None
        if "source" in fields and fields["source"] not in ("recorded", "har"):
            return None
    elif action in ("message", "messageHead", "messageChunk", "annotate", "replay"):
        if not _valid_identifier(fields.get("id")):
            return None
        if action in ("messageHead", "messageChunk") and (fields.keys() != allowed
                or fields.get("side") not in ("request", "response")):
            return None
        if action == "messageChunk" and (type(fields.get("offset")) is not int
                or not 0 <= fields["offset"] <= 2**53 - 1
                or type(fields.get("limit")) is not int or not 1 <= fields["limit"] <= 32 * 1024):
            return None
        if action == "annotate" and (
            not valid_annotation_note(fields.get("note")) or type(fields.get("bookmarked")) is not bool
        ):
            return None
        if action == "replay" and (
            any(not isinstance(fields.get(name), str) for name in _REPLAY_FIELDS)
            or ("attempt" in fields and not _valid_identifier(fields["attempt"]))
            or ("headers" in fields and (
                not isinstance(fields["headers"], list) or len(fields["headers"]) > 64
                or any(not isinstance(pair, list) or len(pair) != 2
                       or not isinstance(pair[0], str) or not isinstance(pair[1], str)
                       or len(pair[0]) > 256 or len(pair[1]) > 8192 for pair in fields["headers"])
            ))
        ):
            return None
    return fields


def _failure(error: str) -> dict:
    return {"ok": False, "error": error}


def _default_error(action: str) -> str:
    return {
        "diagnostics": "diagnostics_unavailable",
        "create": "project_create_failed", _TEMPORARY_PROJECT: "project_create_failed",
        "annotate": "annotation_save_unconfirmed", "replay": "replay_failed",
        _ENCRYPTED_COPY: "project_copy_unconfirmed",
        "workbenchLoad": "workbench_load_failed", "workbenchSave": "workbench_save_unconfirmed",
        "scopeLoad": "scope_load_failed", "scopeSave": "scope_save_unconfirmed",
        "listenerSettingsLoad": "listener_settings_load_failed", "listenerSettingsSave": "listener_settings_save_unconfirmed",
        "caStatus": "ca_unavailable", "caEnsure": "ca_invalid", "caExport": "ca_export_unconfirmed",
        "organizerLoad": "organizer_load_failed", "organizerSave": "organizer_save_unconfirmed",
        "evidencePreview": "evidence_preview_failed", "evidenceSave": "evidence_save_unconfirmed",
        "harPreview": "har_invalid", "harImport": "har_import_unconfirmed",
        "apiCompare": "api_compare_failed",
        "passiveReview": "passive_review_failed", "reviewReportPreview": "review_report_failed",
        "searchMessages": "message_search_failed",
        "resourceSummary": "resource_summary_failed", "resourceReportPreview": "resource_report_failed",
        "reviewReportSave": "evidence_save_unconfirmed", "resourceReportSave": "evidence_save_unconfirmed",
        "historyFilters": "history_filters_failed", "historyFilterSave": "history_filter_save_unconfirmed",
        "historyFilterDelete": "history_filter_save_unconfirmed",
    }.get(action, "project_read_failed")


def _helper_arguments(module: str, *arguments: str) -> tuple[str, ...]:
    root = Path(__file__).resolve().parents[1]
    companion = root.with_name("wiresift") if root == Path("/usr/lib/wiresift-html") else root
    return (sys.executable, "-I", "-c", _STDIN_HELPER, str(root), str(companion), module, *arguments)


def _exchange_project(arguments: tuple[str, ...], data: bytes, reply_limit: int, *, timeout: float = 8,
                      terminate_grace: float = 0) -> bytearray:
    """Drain the larger private frame without letting stdout exceed its bound."""
    deadline = monotonic() + timeout
    stdout = bytearray()
    pending = memoryview(data)
    with subprocess.Popen(arguments, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, bufsize=0) as process, selectors.DefaultSelector() as selector:
        try:
            for pipe, event in ((process.stdin, selectors.EVENT_WRITE), (process.stdout, selectors.EVENT_READ)):
                os.set_blocking(pipe.fileno(), False)
                selector.register(pipe, event)
            while selector.get_map():
                remaining = deadline - monotonic()
                if remaining <= 0 or not (ready := selector.select(remaining)):
                    raise TimeoutError("Project helper did not finish in time")
                for key, event in ready:
                    try:
                        if event == selectors.EVENT_WRITE:
                            pending = pending[os.write(key.fd, pending):]
                            if not pending:
                                selector.unregister(key.fileobj)
                                process.stdin.close()
                        else:
                            chunk = os.read(key.fd, min(65536, reply_limit + 1 - len(stdout)))
                            if not chunk:
                                selector.unregister(key.fileobj)
                            else:
                                stdout.extend(chunk)
                                if len(stdout) > reply_limit:
                                    raise ValueError("Project helper reply exceeded its limit")
                    except BlockingIOError:
                        continue
            if process.wait(timeout=max(0.0, deadline - monotonic())):
                raise OSError("Project helper did not complete successfully")
        finally:
            if process.poll() is None:
                if terminate_grace:
                    with suppress(ProcessLookupError):
                        process.terminate()
                    with suppress(subprocess.TimeoutExpired):
                        process.wait(timeout=terminate_grace)
                if process.poll() is None:
                    with suppress(ProcessLookupError):
                        process.kill()
    return stdout


def _valid_diagnostics_reply(result: object) -> bool:
    if (not isinstance(result, dict) or result.keys() != {"ok", "events"} or result["ok"] is not True
            or not isinstance(events := result["events"], list) or len(events) > MAX_EVENTS):
        return False
    try:
        for row in events:
            if not isinstance(row, dict) or row.keys() - {"detail"} != {
                "timeUtc", "event", "module", "severity", "session", "count"
            } or not _valid_identifier(row["count"]):
                return False
            detail = row.get("detail")
            if detail is not None:
                if not isinstance(detail, dict) or detail.keys() != {"code", "stage", "host", "reason"}:
                    return False
                detail = DiagnosticDetail(**detail)
            record = DiagnosticRecord(row["timeUtc"], Event(row["event"]), row["session"], int(row["count"]), detail)
            if row["module"] != record.module or row["severity"] != record.severity:
                return False
    except (KeyError, TypeError, ValueError):
        return False
    return True


def _run_project(
    selection: _Selection, fields: dict, replay: _ReplayJob | None = None, *, destination: Path | None = None,
    source: Path | None = None, source_digest: str | None = None, copy_passphrase: str | None = None,
    live_settings: str | None = None,
) -> dict:
    """Use the shared project backend with a bounded process deadline and private stdin."""
    action = fields["action"]
    encrypted_copy = action == _ENCRYPTED_COPY
    large_workspace = action in _LARGE_WORKSPACE_ACTIONS
    if selection.stamp is None and (large_workspace or action == "diagnostics" or action in _HISTORY_FILTER_ACTIONS
                                    or action == "replay" or action in _SCOPE_ACTIONS
                                    or action in _LISTENER_SETTINGS_ACTIONS
                                    or action in _CA_ACTIONS
                                    or action in _EVIDENCE_ACTIONS or action in _HAR_ACTIONS
                                    or action in _REVIEW_REPORT_ACTIONS or action in _RESOURCE_ANALYSIS_ACTIONS
                                    or action in ("apiCompare", "passiveReview", "searchMessages", _ENCRYPTED_COPY)):
        return _failure("no_project")
    mode = {
        "create": "create", "annotate": "annotate", "replay": "replay", "workbenchSave": "workbench-save",
        "scopeSave": "scope-save", "listenerSettingsSave": "listener-settings-save",
        "caEnsure": "ca-ensure", "caExport": "ca-export",
        "organizerSave": "organizer-save", "evidenceSave": "evidence-save",
        "reviewReportSave": "evidence-save", "resourceReportSave": "evidence-save",
        _ENCRYPTED_COPY: "encrypted-copy",
        "harImport": "har-import",
    }.get(action, "history-filter" if action in _HISTORY_FILTER_WRITES else "read")
    payload = {key: value for key, value in fields.items() if key not in ("locale", "attempt", "choose")}
    if action in _REPORT_EXPORTS:
        if destination is None:
            return _failure("evidence_save_failed")
        payload["_destination"] = str(destination)
    if action == "caExport":
        if destination is None or not destination.is_absolute() or destination.suffix.casefold() != ".pem":
            return _failure("ca_export_failed")
        payload["_destination"] = str(destination)
    if encrypted_copy:
        if (destination is None or not destination.is_absolute() or destination.suffix.casefold() != ENCRYPTED_PROJECT_SUFFIX
                or not isinstance(copy_passphrase, str) or not valid_passphrase(copy_passphrase)):
            return _failure("project_copy_failed")
        payload.update(_destination=str(destination), _copyPassphrase=copy_passphrase)
    if action in _HAR_ACTIONS or action == "apiCompare":
        if source is None:
            return _failure("api_source_changed" if action == "apiCompare" else "har_source_changed")
        payload["_source"] = str(source)
        if action == "apiCompare" and not fields["choose"]:
            if not _is_digest(source_digest):
                return _failure("api_source_changed")
            payload["_digest"] = source_digest
    if live_settings is not None:
        if action != "replay" or not _fits_utf8(live_settings, LISTENER_SETTINGS_BYTES):
            return _failure("invalid_request")
        payload["_liveSettings"] = live_settings
        mode = "replay-live"
    elif selection.passphrase is not None:
        payload["_passphrase"] = selection.passphrase
    stamp = (selection.stamp,) if selection.stamp is not None else ()
    arguments = _helper_arguments("wiresift.desktop_project", f"--desktop-project-{mode}", str(selection.path), *stamp)
    error = _default_error(action)
    try:
        data = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        limit = _WORKSPACE_FRAME_LIMIT if large_workspace else {
            "annotate": _ANNOTATION_LIMIT, "replay": _REPLAY_LIVE_LIMIT if live_settings is not None else _REPLAY_LIMIT,
            "scopeSave": _SCOPE_FRAME_LIMIT, "evidenceSave": _ANNOTATION_LIMIT, "reviewReportSave": _ANNOTATION_LIMIT,
            "listenerSettingsSave": _ANNOTATION_LIMIT,
            _ENCRYPTED_COPY: _ANNOTATION_LIMIT,
            "harPreview": _ANNOTATION_LIMIT, "harImport": _ANNOTATION_LIMIT, "apiCompare": _ANNOTATION_LIMIT,
            "history": HISTORY_COMMAND_LIMIT,
            **dict.fromkeys(_RESOURCE_ANALYSIS_ACTIONS, RESOURCE_SUMMARY_FRAME_BYTES),
            "historyFilterSave": _ANNOTATION_LIMIT,
        }.get(action, _COMMAND_LIMIT)
        if len(data) > limit:
            return _failure("invalid_request")
        reply_limit = _WORKSPACE_FRAME_LIMIT if large_workspace else (
            _HISTORY_FILTER_FRAME_LIMIT if action == "historyFilters"
            else _ANNOTATION_LIMIT if action in _LISTENER_SETTINGS_ACTIONS else _REPLY_LIMIT
        )
        if encrypted_copy:
            stdout = _exchange_project(arguments, data, reply_limit, timeout=_COPY_TIMEOUT, terminate_grace=2)
        elif (large_workspace or action in _HISTORY_FILTER_ACTIONS or action in _REVIEW_REPORT_ACTIONS
              or action in _RESOURCE_ANALYSIS_ACTIONS or action in ("passiveReview", "searchMessages", "diagnostics")):
            stdout = _exchange_project(arguments, data, reply_limit)
        elif replay is not None:
            stdout = replay.execute(arguments, data)
        else:
            stdout = subprocess.run(arguments, input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                    check=True, timeout=8).stdout
        if len(stdout) > reply_limit:
            return _failure(error)
        reply = json.loads(stdout)
        if isinstance(reply, dict) and type(reply.get("ok")) is bool:
            return reply
    except subprocess.TimeoutExpired:
        if action == "replay":
            return _failure("replay_timeout")
    except FileNotFoundError:
        if encrypted_copy:
            return _failure("project_copy_failed")
        if action in _REPORT_EXPORTS:
            return _failure("evidence_save_failed")
        if action == "harImport":
            return _failure("har_import_failed")
        if action in _HISTORY_FILTER_WRITES:
            return _failure("history_filter_save_failed")
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
        pass
    return _failure(error)


def _stopped_capture() -> dict:
    return {"state": "stopped", "address": "", "saved": 0, "skipped": 0, "failed": 0,
            "writerFailed": False, "diagnosticDrops": 0}


def _matches_listener(address: object, listener: HttpListenerConfig) -> bool:
    if not isinstance(address, str):
        return False
    authority, separator, port = address.rpartition(":")
    expected_authority = f"[{listener.bind_host}]" if ":" in listener.bind_host else listener.bind_host
    if (not separator or authority != expected_authority or not 1 <= len(port) <= 5
            or not port.isascii() or not port.isdecimal()):
        return False
    number = int(port)
    return 1 <= number <= 65535 and str(number) == port and (listener.port == 0 or listener.port == number)


def _verify_capture(
    result: dict, action: str, listeners: tuple[HttpListenerConfig, ...], bound_addresses: tuple[str, ...],
) -> dict:
    if not result["ok"]:
        code = result.get("error")
        allowed = _CAPTURE_ERRORS if action == "captureStart" else {"capture_stop_failed", "project_changed"}
        if (action == "captureStart" and code == "capture_start_failed"
                and result.keys() == {"ok", "error", "_projectStamp"}
                and isinstance(stamp := result["_projectStamp"], str) and 1 <= len(stamp) <= 160):
            return {"ok": False, "error": code, "_projectStamp": stamp}
        if result.keys() != {"ok", "error"}:
            return _failure("capture_unconfirmed")
        return _failure(code if isinstance(code, str) and code in allowed else "capture_unconfirmed")
    capture = result.get("capture")
    keys = {"state", "address", "saved", "skipped", "failed", "writerFailed", "diagnosticDrops"}
    if len(listeners) > 1:
        keys.add("addresses")
    if not listeners or not isinstance(capture, dict) or capture.keys() != keys:
        return _failure("capture_unconfirmed")
    state, address = capture["state"], capture["address"]
    if state not in ("running", "stopped") or type(capture["writerFailed"]) is not bool:
        return _failure("capture_unconfirmed")
    addresses = capture.get("addresses", [address])
    if (not isinstance(addresses, list) or len(addresses) != len(listeners) or addresses[0] != address
            or not all(_matches_listener(endpoint, listener) for endpoint, listener in zip(addresses, listeners, strict=True))
            or len(set(addresses)) != len(listeners) or (bound_addresses and tuple(addresses) != bound_addresses)):
        return _failure("capture_unconfirmed")
    if any(type(capture[key]) is not int or not 0 <= capture[key] <= 2**53 - 1
           for key in ("saved", "skipped", "failed", "diagnosticDrops")):
        return _failure("capture_unconfirmed")
    if (action == "captureStart" and state != "running") or (action == "captureStop" and state != "stopped"):
        return _failure("capture_unconfirmed")
    if state == "stopped":
        stamp = result.get("_projectStamp")
        if not isinstance(stamp, str) or not 1 <= len(stamp) <= 160:
            return _failure("capture_unconfirmed")
        return {"ok": True, "capture": capture, "_projectStamp": stamp}
    return {"ok": True, "capture": capture}


def _valid_history_reply(result: dict, source: str | None) -> bool:
    rows = result.get("rows")
    return (
        result.keys() == {"ok", "project", "rows", "nextBefore"}
        and isinstance(result["project"], str) and bool(result["project"])
        and isinstance(rows, list) and all(
            isinstance(row, dict) and row.get("source") in ("recorded", "har")
            and (source is None or row["source"] == source) for row in rows
        )
        and (result["nextBefore"] is None or _valid_identifier(result["nextBefore"]))
    )


def _verify_capture_read(result: dict, fields: dict) -> dict:
    if not result["ok"]:
        code = result.get("error")
        return _failure(code if isinstance(code, str) and code in _CAPTURE_READ_ERRORS else "capture_unconfirmed")
    if fields["action"] == "diagnostics":
        if not _valid_diagnostics_reply(result):
            return _failure("diagnostics_unavailable")
    elif fields["action"] == "history":
        if not _valid_history_reply(result, fields.get("source")):
            return _failure("capture_unconfirmed")
    elif fields["action"] == "workbenchLoad":
        snapshot = result.get("snapshot")
        if (result.keys() != {"ok", "snapshot"} or not isinstance(snapshot, str)
                or len(snapshot.encode("utf-8")) > WORKBENCH_SNAPSHOT_LIMIT):
            return _failure("capture_unconfirmed")
    elif fields["action"] == "replayPrepare":
        settings = result.get("settings")
        if (result.keys() != {"ok", "id", "settings"} or result.get("id") != fields.get("id")
                or not isinstance(settings, str)):
            return _failure("capture_unconfirmed")
        try:
            listener_network_settings(settings)
        except InvalidListenerSettings:
            return _failure("listener_settings_load_failed")
    elif fields["action"] == "resources":
        rows, omitted = result.get("rows"), result.get("omittedCount")
        if (result.keys() != {"ok", "project", "rows", "nextBefore", "omittedCount"}
                or not isinstance(result["project"], str) or not result["project"]
                or not isinstance(rows, list) or type(omitted) is not int or omitted < 0 or len(rows) + omitted > 200
                or (result["nextBefore"] is not None and not _valid_identifier(result["nextBefore"]))
                or any(not isinstance(row, dict) for row in rows)):
            return _failure("capture_unconfirmed")
    elif fields["action"] == "messageHead":
        headers = result.get("headers")
        if (result.keys() != {"ok", "id", "side", "firstLine", "headers", "headComplete"}
                or result.get("id") != fields["id"] or result.get("side") != fields["side"]
                or not isinstance(result.get("firstLine"), str) or type(result.get("headComplete")) is not bool
                or not isinstance(headers, list) or any(
                    not isinstance(row, dict) or row.keys() != {"name", "value"}
                    or not isinstance(row["name"], str) or not isinstance(row["value"], str)
                    for row in headers)):
            return _failure("capture_unconfirmed")
    elif fields["action"] == "messageChunk":
        encoded = result.get("bodyBase64")
        if (result.keys() != {"ok", "id", "side", "offset", "nextOffset", "availableBytes", "totalBytes", "complete", "bodyBase64"}
                or result.get("id") != fields["id"] or result.get("side") != fields["side"]
                or result.get("offset") != fields["offset"]
                or type(result.get("nextOffset")) is not int or type(result.get("availableBytes")) is not int
                or type(result.get("totalBytes")) is not int or type(result.get("complete")) is not bool
                or not fields["offset"] <= result["nextOffset"] <= result["availableBytes"] <= result["totalBytes"] <= 2**53 - 1
                or result["nextOffset"] - fields["offset"] > fields["limit"] or not isinstance(encoded, str)):
            return _failure("capture_unconfirmed")
        try:
            if len(b64decode(encoded, validate=True)) != result["nextOffset"] - fields["offset"]:
                return _failure("capture_unconfirmed")
        except (ValueError, Base64Error):
            return _failure("capture_unconfirmed")
    elif (result.keys() - {"details"} != {"ok", "id", "method", "url", "status", "request", "response", "annotation"}
            or result["id"] != fields["id"] or not isinstance(result["request"], dict)
            or not isinstance(result["response"], dict) or ("details" in result and not isinstance(result["details"], dict))):
        return _failure("capture_unconfirmed")
    return result


def _valid_saved_history_filter(value: object) -> bool:
    if not isinstance(value, dict) or value.keys() != {"id", "name", "query", "statusClass", "bookmarkedOnly"}:
        return False
    return (
        _valid_identifier(value["id"])
        and _valid_history_text(value["name"], HISTORY_FILTER_NAME_LIMIT) and bool(value["name"].strip())
        and _valid_history_text(value["query"], HISTORY_FILTER_QUERY_LIMIT)
        and _valid_status_class(value["statusClass"]) and type(value["bookmarkedOnly"]) is bool
    )


def _verify_history_filter_reply(result: dict, fields: dict) -> dict:
    action = fields["action"]
    if action == "historyFilters":
        filters = result.get("filters")
        if (result.keys() == {"ok", "filters"} and isinstance(filters, list) and len(filters) <= HISTORY_FILTER_LIMIT
                and all(_valid_saved_history_filter(preset) for preset in filters)
                and len({preset["id"] for preset in filters}) == len(filters)):
            return result
    elif action == "historyFilterSave":
        preset = result.get("filter")
        if (result.keys() == {"ok", "filter"} and _valid_saved_history_filter(preset)
                and preset["statusClass"] == fields["statusClass"] and preset["bookmarkedOnly"] == fields["bookmarkedOnly"]):
            return result
    elif result.keys() == {"ok", "id"} and result["id"] == fields["id"]:
        return result
    return _failure(_default_error(action))


def _verify_passive_review(result: dict) -> dict:
    failed = _failure("passive_review_failed")
    if result.keys() != {"ok", "version", "scanned", "skipped", "limited", "findings"}:
        return failed
    version, scanned, skipped, limited, findings = (result[key] for key in (
        "version", "scanned", "skipped", "limited", "findings",
    ))
    if (type(version) is not int or version != 1 or type(scanned) is not int or type(skipped) is not int
            or not 0 <= scanned <= 200 or not 0 <= skipped <= 200 - scanned or type(limited) is not bool
            or not isinstance(findings, list) or len(findings) > 4 * scanned):
        return failed
    exchanges = set()
    seen = set()
    for row in findings:
        if not isinstance(row, dict) or row.keys() != {"exchangeId", "rule", "occurrences", "source"}:
            return failed
        exchange, rule, count, source = (row[key] for key in ("exchangeId", "rule", "occurrences", "source"))
        if (not _valid_identifier(exchange) or not isinstance(rule, str) or source not in ("recorded", "har")
                or type(count) is not int or not 1 <= count <= _PASSIVE_RULES.get(rule, 0) or (exchange, rule) in seen):
            return failed
        exchanges.add(exchange)
        seen.add((exchange, rule))
    return result if len(exchanges) <= scanned else failed


def _verify_review_report(result: dict, fields: dict) -> dict:
    action = fields["action"]
    failed = _failure(_default_error(action))
    digest = result.get("digest")
    if not _is_digest(digest):
        return failed
    if action in _REPORT_EXPORTS:
        return result if result.keys() == {"ok", "digest"} and digest == fields["digest"] else failed
    if result.keys() != {"ok", "document", "digest", "count"}:
        return failed
    document, count = result["document"], result["count"]
    if (type(count) is not int or not 0 <= count <= 800 or not _fits_utf8(document, _REVIEW_DOCUMENT_LIMIT)
            or not document.endswith("\n") or sha256(document.encode("utf-8")).hexdigest() != digest):
        return failed
    # The schema uses nine fixed string tokens plus seven per finding. No escapes or duplicate keys are legal.
    if "\\" in document or document.count('"') != 18 + 14 * count:
        return failed
    try:
        report = json.loads(document)
    except (ValueError, RecursionError):
        return failed
    if (not isinstance(report, dict) or report.keys() != {"format", "version", "scopeOnly", "coverage", "findings"}
            or report["format"] != "wiresift-passive-review" or report["scopeOnly"] is not fields["scopeOnly"]):
        return failed
    coverage, findings = report["coverage"], report["findings"]
    if not isinstance(coverage, dict) or coverage.keys() != {"scanned", "skipped", "limited"}:
        return failed
    summary = {"ok": True, "version": report["version"], **coverage, "findings": findings}
    if not _verify_passive_review(summary)["ok"] or count != len(findings):
        return failed
    rule, exchange = fields["rule"], fields["exchangeId"]
    if ((rule is not None and any(row["rule"] != rule for row in findings))
            or (exchange is not None and (count != 1 or findings[0]["exchangeId"] != exchange))):
        return failed
    return result


def _verify_resource_report(result: dict, fields: dict, stamp: str | None) -> dict:
    action = fields["action"]
    failed = _failure(_default_error(action))
    digest = result.get("digest")
    if stamp is None or not _is_digest(digest) or result.get("format") != fields["format"]:
        return failed
    if action == "resourceReportSave":
        return result if result.keys() == {"ok", "format", "digest"} and digest == fields["digest"] else failed
    if result.keys() != {"ok", "format", "document", "digest", "receipt"}:
        return failed
    document = result["document"]
    if (not _fits_utf8(document, RESOURCE_REPORT_DOCUMENT_BYTES) or "\0" in document or not document.endswith("\n")
            or sha256(document.encode("utf-8")).hexdigest() != digest
            or result["receipt"] != resource_report_receipt(stamp, fields, fields["format"], digest)):
        return failed
    return result


def _verify_evidence(result: dict, fields: dict) -> dict:
    action = fields["action"]
    digest = result.get("digest")
    if (result.get("id") != fields["id"] or result.get("format") != fields["format"] or not _is_digest(digest)):
        return _failure(_default_error(action))
    payload = {"ok": True, "id": fields["id"], "format": fields["format"], "digest": digest}
    if action == "evidenceSave":
        return payload if digest == fields["digest"] else _failure(_default_error(action))
    document = result.get("document")
    if (not document or not _fits_utf8(document, _EVIDENCE_DOCUMENT_LIMIT)
            or sha256(document.encode("utf-8")).hexdigest() != digest):
        return _failure(_default_error(action))
    return dict(payload, document=document)


def _verify_har_preview(result: dict) -> dict:
    digest, name, rows, omitted = (result.get(key) for key in ("digest", "name", "rows", "omittedCount"))
    if (not _is_digest(digest) or not _fits_utf8(name, 720) or not name or "/" in name or "\\" in name
            or not isinstance(rows, list) or len(rows) > _HAR_ENTRY_LIMIT
            or type(omitted) is not int or not 0 <= omitted <= 2**31 - 1):
        return _failure("har_invalid")
    keys = ("index", "method", "url", "status", "requestIncomplete", "responseIncomplete")
    accepted = []
    seen = set()
    for row in rows:
        if not isinstance(row, dict):
            return _failure("har_invalid")
        index, method, url, status, request_incomplete, response_incomplete = (row.get(key) for key in keys)
        if (not _is_har_index(index) or index in seen or not method or not _fits_utf8(method, 80) or not method.isascii()
                or not url or not _fits_utf8(url, 2051) or type(status) is not int or not 100 <= status <= 599
                or type(request_incomplete) is not bool or type(response_incomplete) is not bool):
            return _failure("har_invalid")
        seen.add(index)
        accepted.append({key: row[key] for key in keys})
    return {"ok": True, "digest": digest, "name": name, "rows": accepted, "omittedCount": omitted}


def _verify_har_import(result: dict, entries: list[int]) -> dict:
    imported, duplicates = result.get("imported"), result.get("duplicates")
    if (type(imported) is not int or type(duplicates) is not int or imported < 0 or duplicates < 0
            or imported + duplicates != len(entries)):
        return _failure("har_import_unconfirmed")
    return {"ok": True, "imported": imported, "duplicates": duplicates}


def _verify_api_compare(result: dict, expected_digest: str | None) -> dict:
    basics = ("digest", "name", "version", "origin", "prefix", "observedOmitted", "capped", "operationsOmitted")
    digest, name, version, origin, prefix, observed_omitted, capped, operations_omitted = (
        result.get(key) for key in basics
    )
    rows = result.get("rows")
    if (not _is_digest(digest) or not _fits_utf8(name, 720) or not name or "/" in name or "\\" in name
            or not _fits_utf8(version, 32) or not version or not version.isascii()
            or not _fits_utf8(origin, 512) or not origin.isascii()
            or (origin and not origin.startswith(("http://", "https://")))
            or not _fits_utf8(prefix, 512) or (prefix and not prefix.startswith("/"))
            or not isinstance(rows, list) or len(rows) > _API_ROW_LIMIT or type(capped) is not bool
            or type(observed_omitted) is not int or not 0 <= observed_omitted <= 2**31 - 1
            or type(operations_omitted) is not int or not 0 <= operations_omitted <= 2**31 - 1):
        return _failure("api_compare_failed")
    if expected_digest is not None and digest != expected_digest:
        return _failure("api_source_changed")
    accepted = []
    for row in rows:
        if not isinstance(row, dict):
            return _failure("api_compare_failed")
        method, path, state, count = (row.get(key) for key in ("method", "path", "state", "count"))
        row_id = row.get("id")
        if (not _fits_utf8(method, 80) or not method or not method.isascii()
                or not _fits_utf8(path, 1024) or not path.startswith("/")
                or state not in ("matched", "declared", "observed", "ambiguous") or type(count) is not int
                or not 0 <= count <= 1000 or "id" not in row
                or (state == "declared" and (count != 0 or row_id is not None))
                or (state != "declared" and (count <= 0 or not _valid_identifier(row_id)))):
            return _failure("api_compare_failed")
        accepted.append({"method": method, "path": path, "state": state, "count": count, "id": row_id})
    return {"ok": True, **{key: result[key] for key in basics}, "rows": accepted}


def _run_capture(client: CaptureClient, selection: _Selection, fields: dict) -> tuple[dict, bool]:
    action = fields["action"]
    payload = dict(fields)
    if action == "captureStart":
        try:
            with closing(Project(selection.path, create=False, read_only=True, password=selection.passphrase)) as project:
                client.inspect_tls = listener_network_settings(project.listener_settings()).tls_inspection
        except (OSError, ValueError):
            return _failure("capture_start_failed"), False
        payload.update(_projectPath=str(selection.path), _projectStamp=selection.stamp)
        if selection.passphrase is not None:
            payload["_passphrase"] = selection.passphrase
    read_action = action in LIVE_READ_ACTIONS
    try:
        reply = client.exchange(payload)
        if read_action:
            result = _verify_capture_read(reply, fields)
        else:
            result = _verify_capture(reply, action, client.listeners, client.bound_addresses)
            if result.get("capture", {}).get("state") == "running":
                capture = result["capture"]
                client.bound_addresses = tuple(capture.get("addresses", [capture["address"]]))
    except (OSError, ValueError, RecursionError):
        result = _failure("capture_unconfirmed")
    error = result.get("error")
    keep = (
        error == "capture_stop_failed" or result.get("capture", {}).get("state") == "running"
        or (read_action and error not in {"project_changed", "capture_unconfirmed"})
    )
    if keep and client.alive:
        return result, True
    orderly = client.close()
    if keep or not orderly:
        result = _failure("capture_unconfirmed")
    return result, client.alive


def _cleanup_capture(client: CaptureClient) -> tuple[dict, bool]:
    client.close()
    return _failure("capture_unconfirmed"), client.alive


def _capabilities(preferences: dict[str, str], browser_available: bool = False) -> str:
    return f"""
if (window === window.top && location.href === {json.dumps(_PAGE_URI)}) {{
    Object.defineProperty(window, "wiresiftCapabilities", {{ value: Object.freeze({{capture: true}}) }});
    Object.defineProperty(window, "wiresiftBrowserAvailable", {{ value: {json.dumps(browser_available)} }});
    Object.defineProperty(window, "wiresiftPreferences", {{ value: Object.freeze({json.dumps(preferences)}) }});
}}
"""


class DesktopWindow:
    """Own one isolated WebKit view and the project scope granted by its native chooser."""

    def __init__(self) -> None:
        self.Gio, self.GLib, self.Gtk, self.JavaScriptCore, self.Soup, self.WebKit = _gtk_bindings()
        if not self.Gtk.init_check(None)[0]:
            raise RuntimeError("The GTK desktop display is unavailable.")
        self._selected = None
        self._temporary_directory: Path | None = None
        self._temporary_ready = False
        self._discarding_temporary = False
        self._discard_dialog = None
        self._last_dialog_locale: str | None = None
        self._ui_locale: str | None = None
        self._preference_directory = preference_directory()
        self._har_approval: _HarApproval | None = None
        self._api_approval: _ApiApproval | None = None
        self._pending = None
        self._replay: _ReplayJob | None = None
        self._dialog = None
        self._capture: CaptureClient | None = None
        self._browser = DesktopBrowser()
        self._settled_capture = _stopped_capture()
        self._closed = False
        self._navigation_allowed = False
        self._document_ready = False
        self._shown = False
        self.startup_failed = False
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="wiresift-html")
        assets = Path(__file__).with_name("desktop_html").resolve(strict=True)
        self._assets = {}
        for filename, mime in _ASSETS.items():
            path = (assets / filename).resolve(strict=True)
            if path.parent != assets or path.stat().st_size > _REPLY_LIMIT:
                raise RuntimeError("A bundled desktop asset is invalid.")
            self._assets[f"wiresift://desktop/{filename}"] = (path.read_bytes(), mime)

        self._context = self.WebKit.WebContext.new_ephemeral()
        security = self._context.get_security_manager()
        security.register_uri_scheme_as_secure("wiresift")
        security.register_uri_scheme_as_cors_enabled("wiresift")
        self._context.register_uri_scheme("wiresift", self._serve_asset)
        self._manager = self.WebKit.UserContentManager()
        self._manager.add_script(self.WebKit.UserScript.new(
            _capabilities(load_preferences(self._preference_directory), self._browser.available),
            self.WebKit.UserContentInjectedFrames.TOP_FRAME,
            self.WebKit.UserScriptInjectionTime.START, [_PAGE_URI], None,
        ))
        self._bridge_handler = self._manager.connect("script-message-with-reply-received::wiresift", self._receive)
        if not self._manager.register_script_message_handler_with_reply("wiresift", None):
            raise RuntimeError("The desktop bridge could not be registered.")
        self.web_view = self.WebKit.WebView(web_context=self._context, user_content_manager=self._manager)
        settings = self.web_view.get_settings()
        settings.set_enable_developer_extras(False)
        settings.set_javascript_can_open_windows_automatically(False)
        settings.set_javascript_can_access_clipboard(False)
        self.web_view.connect("decide-policy", self._navigation_policy)
        self.web_view.connect("load-changed", self._load_changed)
        self.web_view.connect("load-failed", self._load_failed)
        self.web_view.connect("web-process-terminated", self._web_process_terminated)
        self.web_view.connect("permission-request", self._deny_permission)
        self.web_view.connect("context-menu", lambda *_args: True)
        self.window = self.Gtk.Window(title="WireSift")
        self.window.set_default_size(1200, 780)
        self.window.set_size_request(720, 480)
        self.window.add(self.web_view)
        self.window.connect("delete-event", self._confirm_window_close)
        self.window.connect("destroy", self._closed_window)
        self._filter_cache = TemporaryDirectory(prefix="wiresift-html-policy-")
        self._filter_store = self.WebKit.UserContentFilterStore.new(self._filter_cache.name)
        self._filter_cancellable = self.Gio.Cancellable.new()

    def show(self) -> None:
        if self._closed or self._shown:
            return
        self._shown = True
        self.window.show_all()
        rules = [{"trigger": {"url-filter": ".*"}, "action": {"type": "block"}}]
        for uri in self._assets:
            pattern = "^" + uri.replace(".", "\\.") + "$"
            rules.append({
                "trigger": {"url-filter": pattern, "url-filter-is-case-sensitive": True},
                "action": {"type": "ignore-previous-rules"},
            })
        source = self.GLib.Bytes.new(json.dumps(rules).encode("utf-8"))
        self._filter_store.save("bundled-only", source, self._filter_cancellable, self._policy_ready, None)

    def _policy_ready(self, store, result, _data) -> None:
        if self._closed:
            return
        try:
            self._manager.add_filter(store.save_finish(result))
        except self.GLib.Error:
            self.startup_failed = True
            self.window.destroy()
            return
        self._navigation_allowed = True
        self.web_view.load_uri(_PAGE_URI)

    def _serve_asset(self, request, *_args) -> None:
        asset = self._assets.get(request.get_uri())
        if self._closed or request.get_web_view() != self.web_view or request.get_http_method() != "GET" or asset is None:
            request.finish_error(self.GLib.Error.new_literal(self.Gio.io_error_quark(), "Unavailable", self.Gio.IOErrorEnum.NOT_FOUND))
            return
        data, mime = asset
        stream = self.Gio.MemoryInputStream.new_from_bytes(self.GLib.Bytes.new(data))
        response = self.WebKit.URISchemeResponse.new(stream, len(data))
        response.set_content_type(mime)
        response.set_status(200, None)
        headers = self.Soup.MessageHeaders.new(self.Soup.MessageHeadersType.RESPONSE)
        headers.append("Content-Type", f"{mime}; charset=UTF-8")
        headers.append("Content-Security-Policy", _POLICY)
        headers.append("X-Content-Type-Options", "nosniff")
        response.set_http_headers(headers)
        request.finish_with_response(response)

    def _navigation_policy(self, _view, decision, kind) -> bool:
        policy = self.WebKit.PolicyDecisionType
        if kind == policy.RESPONSE and decision.get_request().get_uri() in self._assets:
            decision.use()
        elif kind == policy.NAVIGATION_ACTION and self._navigation_allowed:
            uri = decision.get_navigation_action().get_request().get_uri()
            self._navigation_allowed = False
            if uri == _PAGE_URI:
                decision.use()
            else:
                decision.ignore()
        else:
            decision.ignore()
        return True

    def _load_changed(self, view, event) -> None:
        if event == self.WebKit.LoadEvent.COMMITTED:
            self._document_ready = view.get_uri() == _PAGE_URI

    def _load_failed(self, _view, _event, uri, _error) -> bool:
        if not self._document_ready and uri == _PAGE_URI:
            self.startup_failed = True
            self.window.destroy()
        return True

    def _web_process_terminated(self, _view, _reason) -> None:
        if not self._closed and not self._discarding_temporary:
            self.startup_failed = True
            self.window.destroy()

    @staticmethod
    def _deny_permission(_view, request) -> bool:
        request.deny()
        return True

    def _confirm_window_close(self, _window, _event) -> bool:
        if self._temporary_directory is None:
            return False
        if self._discard_dialog is not None:
            self._discard_dialog.present()
            return True
        locale = self._ui_locale or self._dialog_locale()
        title, description, discard = _DISCARD_TEMPORARY_TEXT[locale]
        dialog = self.Gtk.MessageDialog(
            transient_for=self.window, modal=True, message_type=self.Gtk.MessageType.WARNING, text=title,
        )
        dialog.format_secondary_text(description)
        dialog.add_button(_LABELS[locale][4], self.Gtk.ResponseType.CANCEL)
        dialog.add_button(discard, self.Gtk.ResponseType.ACCEPT)
        dialog.set_default_response(self.Gtk.ResponseType.CANCEL)
        dialog.connect("response", self._confirmed_window_close)
        self._discard_dialog = dialog
        dialog.show()
        return True

    def _confirmed_window_close(self, dialog, response) -> None:
        if self._discarding_temporary:
            return
        if response != self.Gtk.ResponseType.ACCEPT:
            self._discard_dialog = None
            dialog.destroy()
            return

        self._discarding_temporary = True
        self._browser.close()
        locale = self._ui_locale or self._dialog_locale()
        dialog.set_property("text", _DISCARD_TEMPORARY_STATUS[locale][0])
        dialog.set_property("secondary-text", None)
        dialog.set_response_sensitive(self.Gtk.ResponseType.CANCEL, False)
        dialog.set_response_sensitive(self.Gtk.ResponseType.ACCEPT, False)
        capture, self._capture = self._capture, None
        if capture is not None:
            capture.request_close()
        if self._replay is not None:
            self._replay.cancel()

        # The single worker drains approved writes before it stops capture and discards the project.
        future = self._executor.submit(self._discard_temporary_project, self._temporary_directory, capture)
        future.add_done_callback(lambda finished: self.GLib.idle_add(self._discard_ready, finished, locale))

    @classmethod
    def _discard_temporary_project(cls, directory: Path, capture: CaptureClient | None) -> bool:
        if capture is not None:
            capture.close()
        return cls._remove_temporary_directory(directory, capture)

    @staticmethod
    def _remove_temporary_directory(directory: Path, capture: CaptureClient | None = None) -> bool:
        if capture is not None and capture.alive:
            return False
        for suffix in ("", "-wal", "-shm", "-journal"):
            try:
                (directory / (_TEMPORARY_FILENAME + suffix)).unlink(missing_ok=True)
            except OSError:
                return False
        try:
            directory.rmdir()
        except OSError as error:
            return error.errno in (errno.ENOENT, errno.ENOTEMPTY, errno.EEXIST)
        return True

    def _discard_ready(self, future, locale: str) -> bool:
        if self._closed:
            return False
        try:
            removed = future.result()
        except (OSError, ValueError, subprocess.SubprocessError):
            removed = False
        self._discard_dialog.destroy()
        self._discard_dialog = None
        if removed:
            self.window.destroy()
            return False
        _, title, quit_label = _DISCARD_TEMPORARY_STATUS[locale]
        dialog = self.Gtk.MessageDialog(
            transient_for=self.window, modal=True, message_type=self.Gtk.MessageType.WARNING, text=title,
        )
        dialog.add_button(quit_label, self.Gtk.ResponseType.CLOSE)
        dialog.set_default_response(self.Gtk.ResponseType.CLOSE)
        dialog.connect("response", lambda _dialog, _response: self.window.destroy())
        self._discard_dialog = dialog
        dialog.show()
        return False

    def _closed_window(self, _window) -> None:
        self._closed = True
        self._browser.close()
        pending_write = self._pending is not None and (
            self._pending.action in _PROJECT_WRITES
            or ((self._pending.action in _REPORT_EXPORTS or self._pending.action == _ENCRYPTED_COPY) and self._dialog is None)
        )
        self._pending = None
        self._set_selection(None)
        replay, self._replay = self._replay, None
        if replay is not None:
            replay.cancel()
        self._manager.unregister_script_message_handler("wiresift")
        self._manager.disconnect(self._bridge_handler)
        if self._dialog is not None:
            self._dialog.destroy()
            self._dialog = None
        if self._discard_dialog is not None:
            self._discard_dialog.destroy()
            self._discard_dialog = None
        self._filter_cancellable.cancel()
        self._filter_cache.cleanup()
        capture, self._capture = self._capture, None
        if capture is not None:
            capture.request_close()
            self._executor.submit(capture.close)
        directory, self._temporary_directory = self._temporary_directory, None
        remove_unopened = directory is not None and not self._temporary_ready and not self._discarding_temporary
        if remove_unopened:
            self._executor.submit(self._remove_temporary_directory, directory, capture)
        self._executor.shutdown(wait=False, cancel_futures=not (
            capture is not None or pending_write or remove_unopened or self._discarding_temporary
        ))
        if self.Gtk.main_level():
            self.Gtk.main_quit()

    def _send_reply(self, context, reply, result: dict) -> None:
        payload = json.dumps(
            result, ensure_ascii=not ({"snapshot", "scope", "organizer", "filters"} & result.keys()), separators=(",", ":"),
        )
        value = self.JavaScriptCore.Value.new_from_json(context, payload)
        reply.return_value(value)

    def _receive(self, _manager, value, reply) -> bool:
        if self._closed:
            return True
        context = value.get_context()
        if not self._document_ready or self.web_view.get_uri() != _PAGE_URI or not value.is_object():
            self._send_reply(context, reply, _failure("invalid_request"))
            return True
        try:
            fields = _parse_request(value.to_json(0))
        except (TypeError, self.GLib.Error):
            fields = None
        if self._pending is None and self._capture is not None and self._selected is None and not self._capture.alive:
            self._capture = None
        if fields is None:
            self._send_reply(context, reply, _failure("invalid_request"))
        elif fields["action"] == "setLocale":
            self._ui_locale = fields["locale"]
            self._send_reply(context, reply, {"ok": True})
        elif fields["action"] == "setPreference":
            try:
                save_preference(self._preference_directory, fields["key"], fields["value"])
            except OSError:
                self._send_reply(context, reply, _failure("preference_save_failed"))
            else:
                self._send_reply(context, reply, {"ok": True})
        elif self._discarding_temporary:
            self._send_reply(context, reply, _failure("busy"))
        elif fields["action"] == "cancelReplay":
            replay = self._replay
            found = replay is not None and replay.attempt == fields["attempt"] and replay.cancel()
            self._send_reply(context, reply, {"ok": True} if found else _failure("not_found"))
        elif fields["action"] == "browserOpen":
            capture = self._capture
            if not self._browser.available:
                self._send_reply(context, reply, _failure("browser_unavailable"))
            elif (self._pending is not None or self._selected is None or capture is None
                  or not capture.alive or not capture.bound_addresses):
                self._send_reply(context, reply, _failure("browser_requires_capture"))
            else:
                self._pending = _Request(fields, context, reply.ref())
                self._start_capture_worker(self._selected)
        elif self._pending is not None:
            self._send_reply(context, reply, _failure("busy"))
        elif fields["action"] == "replay" and self._capture is not None:
            if self._selected is None or self._selected.stamp is None:
                self._send_reply(context, reply, _failure("capture_unconfirmed"))
            else:
                self._pending = _Request(fields, context, reply.ref())
                self._start_live_replay_worker(self._selected, self._capture)
        elif (self._capture is not None and fields["action"] not in _RUNNING_CAPTURE_CONTROLS
              and (self._selected is None or fields["action"] not in LIVE_READ_ACTIONS)):
            self._send_reply(context, reply, _failure("capture_unconfirmed" if self._selected is None else "project_busy"))
        elif fields["action"] not in _PROJECT_ACTIONS and self._selected is None and self._capture is None:
            self._send_reply(context, reply, _failure("no_project"))
        else:
            self._pending = _Request(fields, context, reply.ref())
            if "locale" in fields:
                self._last_dialog_locale = fields["locale"]
            if self._pending.action == _TEMPORARY_PROJECT:
                self._choose_temporary_project()
            elif self._pending.action in _PROJECT_ACTIONS:
                self._choose_project()
            elif self._pending.action == _ENCRYPTED_COPY:
                self._choose_encrypted_copy()
            elif self._pending.action in _REPORT_EXPORTS:
                self._choose_evidence_destination()
            elif self._pending.action == "caExport":
                self._choose_ca_destination()
            elif self._pending.action == "harPreview":
                self._choose_har_source()
            elif self._pending.action == "harImport":
                self._start_har_import()
            elif self._pending.action == "apiCompare":
                self._start_api_compare()
            elif self._pending.action in _CAPTURE_ACTIONS or self._capture is not None:
                self._start_capture_worker(self._selected)
            else:
                self._start_worker(self._selected)
        return True

    def _dialog_locale(self) -> str:
        if self._pending is not None and (requested := self._pending.fields.get("locale")) is not None:
            return requested
        if locale := self._ui_locale or self._last_dialog_locale:
            return locale
        for tag in self.GLib.get_language_names():
            language = tag.lower().split("_", 1)[0].split("-", 1)[0]
            key = "pt-BR" if language == "pt" else language
            if key in _LABELS:
                return key
        return "en"

    def _dialog_labels(self):
        return _LABELS[self._dialog_locale()]

    def _choose_temporary_project(self) -> None:
        if self._temporary_directory is None:
            try:
                self._temporary_directory = Path(mkdtemp(prefix="wiresift-temporary-"))
            except OSError:
                self._complete(_failure("project_create_failed"))
                return
        self._start_worker(_Selection(self._temporary_directory / _TEMPORARY_FILENAME))

    def _choose_project(self) -> None:
        opening = self._pending.action == "open"
        open_title, open_label, new_title, create_label, cancel, *_rest = self._dialog_labels()
        dialog = project_dialog(
            self.Gtk, self.window, open_title if opening else new_title, open_label if opening else create_label,
            cancel, opening=opening,
        )
        dialog.connect("response", self._chosen_project)
        self._dialog = dialog
        dialog.show()

    def _chosen_project(self, dialog, response) -> None:
        accepted = response == self.Gtk.ResponseType.ACCEPT
        filename = dialog.get_filename() if accepted else None
        self._dialog = None
        dialog.destroy()
        if self._closed:
            return
        if not accepted:
            self._complete({"ok": True, "cancelled": True})
            return
        path = Path(filename) if filename else Path()
        suffix = path.suffix.casefold()
        if self._pending.action == "create" and path.is_absolute() and not suffix:
            path = path.with_suffix(".wiresift")
            suffix = ".wiresift"
        if not path.is_absolute() or (
            suffix != ".wiresift" and not (self._pending.action == "open" and suffix == ENCRYPTED_PROJECT_SUFFIX)
        ):
            self._complete(_failure("unsupported_project"))
        elif suffix == ENCRYPTED_PROJECT_SUFFIX:
            self._prompt_passphrase(path)
        else:
            self._start_worker(_Selection(path))

    def _choose_evidence_destination(self) -> None:
        if self._selected is None or self._selected.stamp is None:
            self._complete(_failure("no_project"))
            return
        resource_report = self._pending.action == "resourceReportSave"
        if resource_report:
            fields = self._pending.fields
            receipt = resource_report_receipt(self._selected.stamp, fields, fields["format"], fields["digest"])
            if fields["receipt"] != receipt:
                self._complete(_failure("evidence_changed"))
                return
        locale = self._dialog_locale()
        title, save = _EVIDENCE_DIALOG_TEXT[locale]
        cancel = _LABELS[locale][4]
        review_report = self._pending.action == "reviewReportSave"
        suffix = ".json" if review_report else "." + self._pending.fields["format"]
        filename = "WireSift-evidence" + suffix
        if review_report:
            title = _REVIEW_REPORT_DIALOG_TITLE[locale]
            filename = "wiresift-passive-review.json"
        elif resource_report:
            title = _RESOURCE_REPORT_DIALOG_TITLE[locale]
            filename = "wiresift-resource-analysis" + suffix
        dialog = self.Gtk.FileChooserDialog(
            title=title, transient_for=self.window, modal=True, action=self.Gtk.FileChooserAction.SAVE,
        )
        dialog.set_name("evidence-save-chooser")
        dialog.set_local_only(True)
        dialog.set_do_overwrite_confirmation(False)
        dialog.set_current_name(filename)
        file_filter = self.Gtk.FileFilter()
        file_filter.set_name(suffix[1:].upper())
        file_filter.add_pattern("*" + suffix)
        dialog.add_filter(file_filter)
        dialog.add_button(cancel, self.Gtk.ResponseType.CANCEL)
        dialog.add_button(save, self.Gtk.ResponseType.ACCEPT)
        dialog.set_default_response(self.Gtk.ResponseType.ACCEPT)
        dialog.connect("response", self._chosen_evidence_destination, self._selected, suffix)
        self._dialog = dialog
        dialog.show()

    def _choose_ca_destination(self) -> None:
        selection = self._selected
        if selection is None or selection.stamp is None:
            self._complete(_failure("no_project"))
            return
        locale = self._dialog_locale()
        dialog = self.Gtk.FileChooserDialog(
            title=_CA_DIALOG_TITLE[locale], transient_for=self.window, modal=True,
            action=self.Gtk.FileChooserAction.SAVE,
        )
        dialog.set_name("ca-save-chooser")
        dialog.set_local_only(True)
        dialog.set_do_overwrite_confirmation(False)
        dialog.set_current_name("wiresift-ca.pem")
        file_filter = self.Gtk.FileFilter()
        file_filter.set_name("PEM")
        file_filter.add_pattern("*.pem")
        dialog.add_filter(file_filter)
        dialog.add_button(_LABELS[locale][4], self.Gtk.ResponseType.CANCEL)
        dialog.add_button(_EVIDENCE_DIALOG_TEXT[locale][1], self.Gtk.ResponseType.ACCEPT)
        dialog.set_default_response(self.Gtk.ResponseType.ACCEPT)
        dialog.connect("response", self._chosen_ca_destination, selection)
        self._dialog = dialog
        dialog.show()

    def _chosen_ca_destination(self, dialog, response, selection: _Selection) -> None:
        path = self._take_save_destination(dialog, response, selection, ".pem", "ca_export_failed")
        if path is not None:
            self._start_worker(selection, destination=path)

    def _chosen_evidence_destination(self, dialog, response, selection: _Selection, suffix: str) -> None:
        path = self._take_save_destination(dialog, response, selection, suffix, "evidence_save_failed")
        if path is not None:
            self._start_worker(selection, destination=path)

    def _take_save_destination(self, dialog, response, selection: _Selection, suffix: str, error: str) -> Path | None:
        accepted = response == self.Gtk.ResponseType.ACCEPT
        filename = dialog.get_filename() if accepted else None
        self._dialog = None
        dialog.destroy()
        if self._closed:
            return None
        if not accepted:
            self._complete({"ok": True, "cancelled": True})
            return None
        if self._selected is not selection:
            self._complete(_failure("project_changed"))
            return None
        path = Path(filename) if filename else Path()
        if path.is_absolute() and not path.suffix:
            path = path.with_suffix(suffix)
        if not path.is_absolute() or path.suffix.casefold() != suffix:
            self._complete(_failure(error))
            return None
        return path

    def _choose_encrypted_copy(self) -> None:
        selection = self._selected
        if selection is None or selection.stamp is None:
            self._complete(_failure("no_project"))
            return
        locale = self._dialog_locale()
        title = _COPY_DIALOG_TEXT[locale][0]
        save = _EVIDENCE_DIALOG_TEXT[locale][1]
        cancel = _LABELS[locale][4]
        dialog = project_dialog(self.Gtk, self.window, title, save, cancel, opening=False, encrypted_copy=True)
        dialog.connect("response", self._chosen_encrypted_copy, selection, locale)
        self._dialog = dialog
        dialog.show()

    def _chosen_encrypted_copy(self, dialog, response, selection: _Selection, locale: str) -> None:
        destination = self._take_save_destination(
            dialog, response, selection, ENCRYPTED_PROJECT_SUFFIX, "project_copy_failed",
        )
        if destination is None:
            return
        _title, title, label, confirmation, mismatch = _COPY_DIALOG_TEXT[locale]
        save = _EVIDENCE_DIALOG_TEXT[locale][1]
        cancel = _LABELS[locale][4]
        secret_dialog, entry, repeat = copy_passphrase_dialog(
            self.Gtk, self.window, title, label, confirmation, mismatch, save, cancel,
        )
        secret_dialog.connect("response", self._confirmed_copy_passphrase, entry, repeat, selection, destination)
        self._dialog = secret_dialog
        secret_dialog.show_all()
        entry.grab_focus()

    def _confirmed_copy_passphrase(self, dialog, response, entry, repeat, selection: _Selection, destination: Path) -> None:
        accepted = response == self.Gtk.ResponseType.ACCEPT
        passphrase = entry.get_text() if accepted else ""
        confirmed = accepted and valid_passphrase(passphrase) and passphrase == repeat.get_text()
        entry.set_text("")
        repeat.set_text("")
        self._dialog = None
        dialog.destroy()
        if self._closed:
            return
        if not accepted:
            self._complete({"ok": True, "cancelled": True})
        elif self._selected is not selection:
            self._complete(_failure("project_changed"))
        elif not confirmed:
            self._complete(_failure("project_copy_failed"))
        else:
            self._start_worker(selection, destination=destination, copy_passphrase=passphrase)

    def _choose_har_source(self) -> None:
        self._har_approval = None
        selection = self._selected
        if selection is None or selection.stamp is None:
            self._complete(_failure("no_project"))
            return
        locale = self._dialog_locale()
        self._choose_input_source(
            _HAR_DIALOG_TEXT[locale], "har-open-chooser", "HAR", ("*.[hH][aA][rR]",), self._chosen_har_source, selection,
        )

    def _choose_input_source(self, title, name, filter_label, patterns, callback, selection) -> None:
        locale = self._dialog_locale()
        open_label, cancel_label = _LABELS[locale][1], _LABELS[locale][4]
        dialog = self.Gtk.FileChooserDialog(
            title=title, transient_for=self.window, modal=True,
            action=self.Gtk.FileChooserAction.OPEN,
        )
        dialog.set_name(name)
        dialog.set_local_only(True)
        file_filter = self.Gtk.FileFilter()
        file_filter.set_name(filter_label)
        for pattern in patterns:
            file_filter.add_pattern(pattern)
        dialog.add_filter(file_filter)
        dialog.add_button(cancel_label, self.Gtk.ResponseType.CANCEL)
        dialog.add_button(open_label, self.Gtk.ResponseType.ACCEPT)
        dialog.set_default_response(self.Gtk.ResponseType.ACCEPT)
        dialog.connect("response", callback, selection)
        self._dialog = dialog
        dialog.show()

    def _chosen_har_source(self, dialog, response, selection: _Selection) -> None:
        accepted = response == self.Gtk.ResponseType.ACCEPT
        filename = dialog.get_filename() if accepted else None
        self._dialog = None
        dialog.destroy()
        if self._closed:
            return
        if not accepted:
            self._complete({"ok": True, "cancelled": True})
            return
        if self._selected is not selection:
            self._complete(_failure("project_changed"))
            return
        path = Path(filename) if filename else Path()
        if not path.is_absolute() or path.suffix.casefold() != ".har":
            self._complete(_failure("har_invalid"))
        else:
            self._start_worker(selection, source=path)

    def _start_har_import(self) -> None:
        fields = self._pending.fields
        approval = self._har_approval
        if (approval is None or approval.selection is not self._selected or fields["digest"] != approval.digest
                or not approval.entries.issuperset(fields["entries"])):
            self._complete(_failure("har_source_changed"))
            return
        self._start_worker(approval.selection, source=approval.source)

    def _start_api_compare(self) -> None:
        selection = self._selected
        if selection is None or selection.stamp is None:
            self._complete(_failure("no_project"))
            return
        if self._pending.fields["choose"]:
            locale = self._dialog_locale()
            self._choose_input_source(
                _API_DIALOG_TEXT[locale], "api-open-chooser", "OpenAPI",
                ("*.[jJ][sS][oO][nN]", "*.[yY][aA][mM][lL]", "*.[yY][mM][lL]"),
                self._chosen_api_source, selection,
            )
            return
        approval = self._api_approval
        if approval is None or approval.selection is not selection:
            self._complete(_failure("api_source_changed"))
            return
        self._start_worker(selection, source=approval.source, source_digest=approval.digest)

    def _chosen_api_source(self, dialog, response, selection: _Selection) -> None:
        accepted = response == self.Gtk.ResponseType.ACCEPT
        filename = dialog.get_filename() if accepted else None
        self._dialog = None
        dialog.destroy()
        if self._closed:
            return
        if not accepted:
            self._complete({"ok": True, "cancelled": True})
            return
        if self._selected is not selection:
            self._complete(_failure("project_changed"))
            return
        path = Path(filename) if filename else Path()
        if not path.is_absolute() or path.suffix.casefold() not in _API_SUFFIXES:
            self._complete(_failure("api_invalid"))
        else:
            self._start_worker(selection, source=path)

    def _prompt_passphrase(self, path: Path) -> None:
        _open_title, _open_label, _new_title, _create_label, cancel, title, label, unlock = self._dialog_labels()
        dialog, entry = passphrase_dialog(self.Gtk, self.window, title, label, unlock, cancel)
        dialog.connect("response", self._entered_passphrase, entry, path)
        self._dialog = dialog
        dialog.show_all()
        entry.grab_focus()

    def _entered_passphrase(self, dialog, response, entry, path: Path) -> None:
        accepted = response == self.Gtk.ResponseType.ACCEPT
        passphrase = entry.get_text() if accepted else ""
        entry.set_text("")
        self._dialog = None
        dialog.destroy()
        if self._closed:
            return
        if not accepted:
            self._complete({"ok": True, "cancelled": True})
        elif not valid_passphrase(passphrase):
            self._complete(_failure("unlock_failed"))
        else:
            self._start_worker(_Selection(path, passphrase=passphrase))

    def _start_worker(
        self, selection: _Selection | None, *, destination: Path | None = None, source: Path | None = None,
        source_digest: str | None = None, copy_passphrase: str | None = None,
    ) -> None:
        request = self._pending

        def queue_reply(finished):
            if not self._closed:
                self.GLib.idle_add(self._operation_ready, request, selection, finished, source, source_digest)

        attempt = request.fields.get("attempt")
        if request.action == _TEMPORARY_PROJECT:
            fields = {"action": "open" if self._temporary_ready else "create"}
            future = self._executor.submit(_run_project, selection, fields)
        elif selection is None:
            self._complete(_failure("no_project"))
            return
        elif attempt is None or selection.stamp is None:
            future = self._executor.submit(
                _run_project, selection, request.fields, destination=destination, source=source, source_digest=source_digest,
                copy_passphrase=copy_passphrase,
            )
        else:
            self._replay = _ReplayJob(attempt)
            future = self._executor.submit(self._replay.run, selection, request.fields)
        future.add_done_callback(queue_reply)

    def _start_capture_worker(self, selection: _Selection | None) -> None:
        request = self._pending
        if request.action == "captureStop":
            self._browser.stop()
        if request.action == "captureStart":
            if selection is None or selection.stamp is None:
                self._complete(_failure("project_changed"))
                return
            self._har_approval = None
            self._api_approval = None
            self._capture = CaptureClient(
                _helper_arguments("wiresift.desktop_capture"), listeners=_capture_listeners(request.fields),
            )
        client = self._capture
        if client is None:
            self._complete({"ok": True, "capture": self._settled_capture})
            return

        def queue_reply(finished):
            if not self._closed:
                self.GLib.idle_add(self._capture_ready, request, selection, client, finished)

        if selection is None:
            future = self._executor.submit(_cleanup_capture, client)
        elif request.action == "browserOpen":
            future = self._executor.submit(self._open_browser, client, selection, request.fields["listenerIndex"])
        else:
            future = self._executor.submit(_run_capture, client, selection, request.fields)
        future.add_done_callback(queue_reply)

    def _start_live_replay_worker(self, selection: _Selection, client: CaptureClient) -> None:
        request = self._pending
        self._replay = _ReplayJob(request.fields.get("attempt", ""))

        def queue_reply(finished):
            if not self._closed:
                self.GLib.idle_add(self._live_replay_ready, request, selection, client, finished)

        future = self._executor.submit(self._replay.run, selection, request.fields, client)
        future.add_done_callback(queue_reply)

    def _live_replay_ready(self, request: _Request, selection: _Selection, client: CaptureClient, future) -> bool:
        if self._closed or self._pending is not request or self._capture is not client:
            return False
        if not client.alive:
            self._capture = None
            self._browser.stop()
            self._set_selection(None)
            self._complete(_failure("capture_unconfirmed"))
            return False
        return self._operation_ready(request, selection, future)

    def _open_browser(self, client: CaptureClient, selection: _Selection, listener_index: int) -> tuple[dict, bool]:
        result, keep = _run_capture(client, selection, {"action": "captureStatus"})
        if not result["ok"]:
            return result, keep
        if not keep or listener_index >= len(client.bound_addresses):
            return _failure("browser_requires_capture"), keep
        ca = None
        if client.inspect_tls:
            try:
                ca = ca_status()
            except (ImportError, OSError, ValueError):
                return _failure("browser_ca_invalid"), keep
            if ca is None:
                return _failure("browser_ca_invalid"), keep
        error = self._browser.open(browser_proxy(client.bound_addresses[listener_index]), ca=ca)
        return ({"ok": True} if error is None else _failure(error)), keep

    def _capture_ready(self, request: _Request, selection: _Selection | None, client: CaptureClient, future) -> bool:
        if self._closed or self._pending is not request or self._capture is not client:
            return False
        try:
            result, keep = future.result()
        except Exception:
            result, keep = _failure("capture_unconfirmed"), True
            self._executor.submit(client.close)
        self._capture = client if keep else None
        if not keep:
            self._browser.stop()
        if result.get("error") in {"project_changed", "capture_unconfirmed"}:
            self._set_selection(None)
        stamp = result.pop("_projectStamp", None)
        if stamp is not None and selection is not None:
            self._set_selection(_Selection(selection.path, stamp, selection.passphrase))
            if "capture" in result:
                self._settled_capture = result["capture"]
        if request.action == "browserOpen" and not result["ok"] and result.get("error") not in _BROWSER_ERRORS:
            result = _failure("browser_requires_capture")
        self._complete(result)
        return False

    def _set_selection(self, selection: _Selection | None) -> None:
        if (self._selected is not None and (selection is None or self._selected.path != selection.path)):
            self._browser.stop()
        self._selected = selection
        self._har_approval = None
        self._api_approval = None

    def _operation_ready(
        self, request: _Request, selection: _Selection | None, future, source: Path | None = None,
        source_digest: str | None = None,
    ) -> bool:
        if self._closed or self._discarding_temporary or self._pending is not request:
            return False
        try:
            result = future.result()
        except Exception:
            result = _failure(_default_error(request.action))
        action = request.action
        if selection is None:
            self._complete(_failure("no_project"))
            return False
        fallback = _default_error(action)
        if action == _TEMPORARY_PROJECT:
            self._complete(self._finish_temporary_project(selection, result))
            return False
        if (action == "searchMessages" or action in _RESOURCE_ANALYSIS_ACTIONS) and not result["ok"] and result.keys() != {"ok", "error"}:
            self._complete(_failure(fallback))
            return False
        if not result["ok"]:
            error = result.get("error")
            if not isinstance(error, str) or error not in _ERRORS:
                error = fallback
            if action not in _PROJECT_ACTIONS and error in _SELECTION_UNCONFIRMED:
                self._set_selection(None)
            elif action == "harImport" and error in {"har_source_changed", "har_invalid", "har_limit", "not_found"}:
                self._har_approval = None
            elif action == "apiCompare" and error == "api_source_changed" and source_digest is not None:
                self._api_approval = None
            self._complete(_failure(error))
            return False
        if action == "diagnostics":
            self._complete(result if _valid_diagnostics_reply(result) else _failure(fallback))
            return False
        if action in _REVIEW_REPORT_ACTIONS:
            self._complete(_verify_review_report(result, request.fields))
            return False
        if action in _RESOURCE_REPORT_ACTIONS:
            self._complete(_verify_resource_report(result, request.fields, selection.stamp))
            return False
        if action == "searchMessages":
            search = parse_search_request(request.fields)
            self._complete(result if valid_search_reply(result, search) else _failure(fallback))
            return False
        if action == "resourceSummary":
            branch_selection = parse_resource_summary_request(request.fields)
            self._complete(result if valid_resource_summary_reply(result, branch_selection) else _failure(fallback))
            return False
        if action == _ENCRYPTED_COPY:
            self._complete({"ok": True} if result == {"ok": True} else _failure(fallback))
            return False
        if action in _LISTENER_SETTINGS_ACTIONS:
            writing = action == "listenerSettingsSave"
            expected = {"ok", "settings", "_projectStamp"} if writing else {"ok", "settings"}
            document = result.get("settings")
            try:
                if result.keys() != expected or (writing and document != request.fields["settings"]):
                    raise InvalidListenerSettings("Unexpected listener settings reply")
                encode_listener_settings(document)
            except InvalidListenerSettings:
                if writing:
                    self._set_selection(None)
                self._complete(_failure(fallback))
                return False
        if action in _CA_ACTIONS:
            present = result.get("present")
            fingerprint = result.get("sha256")
            valid = (
                result.get("ok") is True
                and (
                    action == "caStatus" and type(present) is bool
                    and (result.keys() == {"ok", "present"} if not present else
                         result.keys() == {"ok", "present", "sha256"} and _is_digest(fingerprint))
                    or action == "caEnsure" and present is True
                    and result.keys() == {"ok", "present", "sha256"} and _is_digest(fingerprint)
                    or action == "caExport" and result.keys() == {"ok", "sha256"} and _is_digest(fingerprint)
                )
            )
            self._complete(result if valid else _failure(fallback))
            return False
        stamp = result.pop("_projectStamp", None)
        result.pop("_passphrase", None)
        if action == "history" and not _valid_history_reply(result, request.fields.get("source")):
            result = _failure(fallback)
        elif action in _EVIDENCE_ACTIONS:
            result = _verify_evidence(result, request.fields)
        elif action == "harPreview":
            result = _verify_har_preview(result)
            if result["ok"] and source is not None:
                self._har_approval = _HarApproval(
                    selection, source, result["digest"], frozenset(row["index"] for row in result["rows"]),
                )
        elif action == "harImport":
            result = _verify_har_import(result, request.fields["entries"])
            if not result["ok"]:
                self._set_selection(None)
                self._complete(result)
                return False
        elif action == "apiCompare":
            result = _verify_api_compare(result, source_digest)
            if result["ok"] and source is not None:
                self._api_approval = _ApiApproval(selection, source, result["digest"])
            elif result.get("error") == "api_source_changed" and source_digest is not None:
                self._api_approval = None
        elif action == "passiveReview":
            result = _verify_passive_review(result)
        elif action in _HISTORY_FILTER_ACTIONS:
            result = _verify_history_filter_reply(result, request.fields)
            if not result["ok"] and action in _HISTORY_FILTER_WRITES:
                self._set_selection(None)
                self._complete(result)
                return False
        if action == "workbenchLoad":
            snapshot = result.get("snapshot")
            result = {"ok": True, "snapshot": snapshot} if _fits_utf8(snapshot, _WORKSPACE_SNAPSHOT_LIMIT) else _failure(fallback)
        if action in _SCOPE_ACTIONS or action in ("organizerLoad", "organizerSave"):
            field, limit = ("scope", _SCOPE_SNAPSHOT_LIMIT) if action in _SCOPE_ACTIONS else ("organizer", _WORKSPACE_SNAPSHOT_LIMIT)
            snapshot = result.get(field)
            if not _fits_utf8(snapshot, limit) or (action == "organizerSave" and not snapshot):
                if action in _PROJECT_WRITES:
                    self._set_selection(None)
                self._complete(_failure(fallback))
                return False
            result = {"ok": True, field: snapshot}
        if action in _PROJECT_ACTIONS or action in _PROJECT_WRITES:
            if not isinstance(stamp, str) or not 1 <= len(stamp) <= 160 or (
                action == "annotate" and (result.get("id") != request.fields["id"] or not isinstance(result.get("annotation"), dict))
            ):
                if action in _PROJECT_WRITES:
                    self._set_selection(None)
                self._complete(_failure(fallback))
                return False
            self._set_selection(_Selection(selection.path, stamp, selection.passphrase))
            if action in _PROJECT_ACTIONS:
                self._settled_capture = _stopped_capture()
            elif action == "workbenchSave":
                result = {"ok": True}
        self._complete(result)
        return False

    def _finish_temporary_project(self, selection: _Selection, result: dict) -> dict:
        stamp = result.pop("_projectStamp", None)
        if (result["ok"] and isinstance(stamp, str) and 1 <= len(stamp) <= 160
                and _valid_history_reply(result, None) and result["project"] == _TEMPORARY_FILENAME):
            self._temporary_ready = True
            self._set_selection(_Selection(selection.path, stamp))
            self._settled_capture = _stopped_capture()
            return {**result, "temporary": True}
        if not self._temporary_ready and self._temporary_directory is not None:
            directory, self._temporary_directory = self._temporary_directory, None
            self._remove_temporary_directory(directory)
        error = result.get("error")
        return _failure(error if isinstance(error, str) and error in _ERRORS else _default_error(_TEMPORARY_PROJECT))

    def _complete(self, result: dict) -> None:
        request, self._pending = self._pending, None
        self._replay = None
        if not self._closed and request is not None:
            self._send_reply(request.context, request.reply, result)


def main() -> None:
    if sys.argv[1:] == ["--mcp-stdio"]:
        from .linux_mcp import run_stdio

        raise SystemExit(run_stdio())
    try:
        desktop = DesktopWindow()
        desktop.show()
        desktop.Gtk.main()
    except (ImportError, OSError, RuntimeError, ValueError):
        raise SystemExit("WireSift requires GTK 3 and WebKitGTK 4.1 with a graphical session.") from None
    if desktop.startup_failed:
        raise SystemExit("WireSift could not load its bundled desktop workspace.")


if __name__ == "__main__":
    main()
