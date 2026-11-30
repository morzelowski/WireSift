"""WireSift interface messages and the persisted language preference."""

from __future__ import annotations

import json
import locale
import os
import sys
import tempfile
from pathlib import Path

from .catalogs import de, fr, pt_br

LANGUAGES = {"en": "English", "pl": "Polski", "de": "Deutsch", "fr": "Français", "pt-BR": "Português (Brasil)"}
DATE_FORMATS = {
    "en": "%Y-%m-%d %H:%M:%S",
    "pl": "%d.%m.%Y %H:%M:%S",
    "de": "%d.%m.%Y %H:%M:%S",
    "fr": "%d/%m/%Y %H:%M:%S",
    "pt-BR": "%d/%m/%Y %H:%M:%S",
}
MESSAGES = {
    "en": {
        "project": "Project",
        "new": "New Project…",
        "open": "Open Project…",
        "close": "Close Window",
        "language": "Language",
        "project_none": "Choose a project to save captured traffic.",
        "project_type": "WireSift projects",
        "all_files": "All files",
        "project_new": "Create a WireSift project",
        "project_open": "Open a WireSift project",
        "origin": "Local HTTP or HTTPS origin",
        "start": "Start Capture",
        "stop": "Stop Capture",
        "history": "HTTP history",
        "http_tab": "HTTP",
        "relay_tab": "TCP Relay",
        "relay_history": "Relay connections",
        "relay_empty": "Recorded relay connections will appear here.",
        "relay_inspector_empty": "Select a connection to inspect both directions.",
        "relay_client_address": "Client",
        "relay_destination_address": "Destination",
        "relay_outcome": "Outcome",
        "relay_target": "Local TCP destination",
        "relay_search": "Search endpoints or outcome",
        "relay_client": "Client → destination",
        "relay_upstream": "Destination → client",
        "relay_port_error": "Enter a loopback TCP endpoint, for example 127.0.0.1:8001 or [::1]:8001.",
        "relay_complete": "Complete",
        "relay_cancelled": "Stopped",
        "relay_timeout": "Timed out",
        "relay_connect_error": "Could not connect",
        "relay_io_error": "Transfer failed",
        "relay_fin": "FIN observed",
        "relay_no_fin": "FIN unobserved",
        "relay_body": "{shown} of {total} bytes · {fin}",
        "relay_running": "TCP relay listening on {address}",
        "relay_capture_error": "Some relay connections failed. Select a row to inspect the outcome.",
        "history_empty": "Captured exchanges will appear here.",
        "history_no_match": "No exchanges match the search.",
        "search": "Search method, URL, or status",
        "time": "Local time",
        "method": "Method",
        "url": "URL",
        "status": "Status",
        "duration": "Duration",
        "duration_value": "{value} ms",
        "newer": "Newer",
        "older": "Older",
        "request": "Request",
        "response": "Response",
        "inspector_empty": "Select an exchange to inspect its messages.",
        "stopped": "Capture stopped",
        "stopping": "Finishing capture and saving exchanges…",
        "running": "Listening on {address}",
        "counts": "Saved {saved}   ·   Connection drops {admission}   ·   Save queue drops {queued}   ·   Failed {failed}",
        "inspect_size": "{shown} of {total} bytes shown",
        "inspect_empty": "No body",
        "project_exists": "Choose a new filename. This file already exists.",
        "project_invalid": "Choose a WireSift project in a supported format.",
        "project_error": "The project could not be opened. Check the path and file permissions.",
        "history_error": "The project could not be read. Check file access and available disk space.",
        "origin_error": "Enter a local origin, for example http://127.0.0.1:8000 or https://localhost:8443.",
        "tls_default_trust": "HTTPS origin · Runtime trusted roots",
        "tls_custom_trust": "HTTPS origin · Runtime roots plus {name}",
        "tls_choose_ca": "Choose CA certificate…",
        "tls_reset_ca": "Use runtime roots only",
        "tls_ca_files": "PEM certificates",
        "tls_ca_error": "The CA certificate could not be loaded. Choose a readable PEM file with the origin's CA certificate.",
        "tls_verify_error": "TLS to the origin failed. Check the origin certificate, the trusted CA and the hostname in the HTTPS URL.",
        "tls_running": "Loopback HTTP listener {address}  ·  Origin TLS verification required",
        "tls_details": "TLS details…",
        "tls_verified_origin": "Verified origin TLS",
        "tls_protocol": "TLS version",
        "tls_cipher": "Negotiated cipher",
        "tls_fingerprint": "Certificate SHA-256",
        "tls_expiry": "Valid until (UTC)",
        "tls_unknown": "Unavailable",
        "tls_count": "Origin TLS failures {count}",
        "proxy_error": "The proxy could not start. Check whether the loopback address is available.",
        "writer_error": "Some exchanges could not be saved. Check project access and available disk space.",
        "capture_error": "Some connections failed. Check that the local HTTP origin is running.",
        "support": "Support",
        "diagnostics": "Diagnostics…",
        "diag_severity": "Severity",
        "diag_all": "All",
        "diag_info": "Information",
        "diag_warning": "Warning",
        "diag_error": "Error",
        "diag_refresh": "Refresh",
        "diag_export": "Export visible rows…",
        "diag_time": "Time (UTC)",
        "diag_module": "Module",
        "diag_event": "Event",
        "diag_session": "Session ID",
        "diag_count": "Count",
        "diag_empty": "No diagnostics in this view.",
        "diag_preview": "The report contains the visible diagnostics and their event codes.",
        "diag_unavailable": "Diagnostics storage is unavailable. Check access to the application data directory.",
        "diag_export_error": "Could not save the diagnostic report.",
        "diag_exported": "Diagnostic report saved.",
        "diag_event_proxy_started": "HTTP capture started",
        "diag_event_proxy_bind_failed": "HTTP listener failed to start",
        "diag_event_proxy_config_invalid": "Invalid HTTP or TLS configuration",
        "diag_event_proxy_network_failed": "HTTP connection failed",
        "diag_event_tls_verification_failed": "TLS to the origin failed",
        "diag_event_writer_failed": "Project writer failed",
        "diag_event_relay_started": "TCP relay started",
        "diag_event_relay_bind_failed": "TCP relay listener failed to start",
        "diag_event_relay_config_invalid": "Invalid TCP relay configuration",
        "diag_event_relay_network_failed": "TCP relay connection failed",
        "diag_event_listener_dropped": "Listener dropped connections",
        "diag_event_queue_dropped": "Save queue dropped records",
        "diag_event_capture_stopped": "Capture stopped",
        "client_launch": "Launch client…",
        "client_program": "Program",
        "client_browser": "New Chromium window",
        "client_browse": "Browse…",
        "client_choose_exe": "Choose an executable",
        "client_arguments": "Arguments, one per line",
        "client_launch_action": "Launch",
        "client_route": "Route: {route}",
        "client_program_help": "Choose a program that accepts HTTP proxy environment settings.",
        "client_browser_help": "Choose Chrome, Chromium, Edge or Brave. WireSift uses a separate temporary profile.",
        "client_ready": "Launch a compatible program or browser with this local HTTP route.",
        "client_launched": "Client started: {name}. Look for its exchange in history.",
        "client_capture_required": "Start local HTTP capture before launching a client.",
        "client_launch_error": "Could not launch the client. Check the executable and its permissions.",
        "language_error": "The language changed for this session. The preference could not be saved.",
        "annotation": "Note and Bookmark…",
        "note": "Note",
        "bookmark": "Bookmark",
        "bookmark_filter": "Bookmarks only",
        "bookmarks_empty": "There are no bookmarked exchanges.",
        "save": "Save",
        "cancel": "Cancel",
        "note_limit": "Enter up to {maximum} characters.",
        "note_failed": "The note could not be saved. Check project access and available disk space.",
    },
    "pl": {
        "project": "Projekt",
        "new": "Nowy projekt…",
        "open": "Otwórz projekt…",
        "close": "Zamknij okno",
        "language": "Język",
        "project_none": "Wybierz projekt, w którym zapiszesz przechwycony ruch.",
        "project_type": "Projekty WireSift",
        "all_files": "Wszystkie pliki",
        "project_new": "Utwórz projekt WireSift",
        "project_open": "Otwórz projekt WireSift",
        "origin": "Lokalny adres serwera HTTP lub HTTPS",
        "start": "Rozpocznij przechwytywanie",
        "stop": "Zatrzymaj przechwytywanie",
        "history": "Historia HTTP",
        "http_tab": "HTTP",
        "relay_tab": "Przekaźnik TCP",
        "relay_history": "Połączenia przekaźnika",
        "relay_empty": "Tu pojawią się zarejestrowane połączenia TCP.",
        "relay_inspector_empty": "Wybierz połączenie, aby obejrzeć oba kierunki.",
        "relay_client_address": "Klient",
        "relay_destination_address": "Cel",
        "relay_outcome": "Wynik",
        "relay_target": "Lokalny adres docelowy TCP",
        "relay_search": "Szukaj adresu lub wyniku",
        "relay_client": "Klient → cel",
        "relay_upstream": "Cel → klient",
        "relay_port_error": "Podaj adres pętli zwrotnej i port, np. 127.0.0.1:8001 lub [::1]:8001.",
        "relay_complete": "Zakończone",
        "relay_cancelled": "Zatrzymane",
        "relay_timeout": "Przekroczono limit czasu",
        "relay_connect_error": "Błąd połączenia",
        "relay_io_error": "Błąd transmisji",
        "relay_fin": "Zaobserwowano FIN",
        "relay_no_fin": "Bez zaobserwowanego FIN",
        "relay_body": "{shown} z {total} bajtów · {fin}",
        "relay_running": "Przekaźnik TCP nasłuchuje na {address}",
        "relay_capture_error": "Część połączeń TCP się nie powiodła. Wybierz wpis, aby sprawdzić wynik.",
        "history_empty": "Tu pojawią się przechwycone żądania i odpowiedzi.",
        "history_no_match": "Brak wyników pasujących do zapytania.",
        "search": "Szukaj według metody, URL lub statusu",
        "time": "Czas lokalny",
        "method": "Metoda",
        "url": "URL",
        "status": "Status",
        "duration": "Czas trwania",
        "duration_value": "{value} ms",
        "newer": "Nowsze",
        "older": "Starsze",
        "request": "Żądanie",
        "response": "Odpowiedź",
        "inspector_empty": "Wybierz wpis, aby obejrzeć żądanie i odpowiedź.",
        "stopped": "Przechwytywanie zatrzymane",
        "stopping": "Kończenie przechwytywania i zapisywanie wpisów…",
        "running": "Nasłuchiwanie na {address}",
        "counts": "Zapisane {saved}   ·   Odrzucone połączenia {admission}   ·   Pominięte zapisy {queued}   ·   Błędy {failed}",
        "inspect_size": "Podgląd {shown} z {total} bajtów",
        "inspect_empty": "Brak treści",
        "project_exists": "Wybierz nową nazwę. Plik o tej nazwie już istnieje.",
        "project_invalid": "Wybierz projekt WireSift w obsługiwanym formacie.",
        "project_error": "Nie udało się otworzyć projektu. Sprawdź ścieżkę i uprawnienia do pliku.",
        "history_error": "Nie udało się odczytać projektu. Sprawdź dostęp do pliku i wolne miejsce na dysku.",
        "origin_error": "Podaj lokalny adres, np. http://127.0.0.1:8000 lub https://localhost:8443.",
        "tls_default_trust": "Serwer HTTPS · Zaufane certyfikaty środowiska",
        "tls_custom_trust": "Serwer HTTPS · Certyfikaty środowiska i {name}",
        "tls_choose_ca": "Wybierz certyfikat CA…",
        "tls_reset_ca": "Użyj tylko certyfikatów środowiska",
        "tls_ca_files": "Certyfikaty PEM",
        "tls_ca_error": "Nie udało się wczytać certyfikatu CA. Wybierz dostępny plik PEM z certyfikatem CA serwera.",
        "tls_verify_error": "Połączenie TLS z serwerem nie powiodło się. Sprawdź jego certyfikat, zaufany urząd CA i nazwę w adresie HTTPS.",
        "tls_running": "Lokalny nasłuch HTTP {address}  ·  Wymagana weryfikacja TLS serwera",
        "tls_details": "Szczegóły TLS…",
        "tls_verified_origin": "Zweryfikowane połączenie TLS",
        "tls_protocol": "Wersja TLS",
        "tls_cipher": "Uzgodniony szyfr",
        "tls_fingerprint": "SHA-256 certyfikatu",
        "tls_expiry": "Ważny do (UTC)",
        "tls_unknown": "Niedostępne",
        "tls_count": "Błędy TLS serwera {count}",
        "proxy_error": "Nie udało się uruchomić proxy. Sprawdź dostępność adresu pętli zwrotnej.",
        "writer_error": "Nie udało się zapisać części wpisów. Sprawdź dostęp do projektu i miejsce na dysku.",
        "capture_error": "Część połączeń się nie powiodła. Sprawdź, czy działa lokalny serwer HTTP.",
        "support": "Pomoc techniczna",
        "diagnostics": "Diagnostyka…",
        "diag_severity": "Poziom",
        "diag_all": "Wszystkie",
        "diag_info": "Informacja",
        "diag_warning": "Ostrzeżenie",
        "diag_error": "Błąd",
        "diag_refresh": "Odśwież",
        "diag_export": "Eksportuj widoczne wpisy…",
        "diag_time": "Czas (UTC)",
        "diag_module": "Moduł",
        "diag_event": "Zdarzenie",
        "diag_session": "ID sesji",
        "diag_count": "Liczba",
        "diag_empty": "Brak wpisów diagnostycznych w tym widoku.",
        "diag_preview": "Raport zawiera widoczne wpisy diagnostyczne i kody zdarzeń.",
        "diag_unavailable": "Magazyn diagnostyczny jest niedostępny. Sprawdź dostęp do katalogu danych aplikacji.",
        "diag_export_error": "Nie udało się zapisać raportu diagnostycznego.",
        "diag_exported": "Zapisano raport diagnostyczny.",
        "diag_event_proxy_started": "Rozpoczęto przechwytywanie HTTP",
        "diag_event_proxy_bind_failed": "Nie udało się uruchomić nasłuchu HTTP",
        "diag_event_proxy_config_invalid": "Nieprawidłowa konfiguracja HTTP lub TLS",
        "diag_event_proxy_network_failed": "Błąd połączenia HTTP",
        "diag_event_tls_verification_failed": "Błąd TLS do serwera",
        "diag_event_writer_failed": "Błąd zapisu projektu",
        "diag_event_relay_started": "Uruchomiono przekaźnik TCP",
        "diag_event_relay_bind_failed": "Nie udało się uruchomić nasłuchu przekaźnika TCP",
        "diag_event_relay_config_invalid": "Nieprawidłowa konfiguracja przekaźnika TCP",
        "diag_event_relay_network_failed": "Błąd połączenia przekaźnika TCP",
        "diag_event_listener_dropped": "Nasłuch odrzucił połączenia",
        "diag_event_queue_dropped": "Kolejka zapisu pominęła wpisy",
        "diag_event_capture_stopped": "Zatrzymano przechwytywanie",
        "client_launch": "Uruchom klienta…",
        "client_program": "Program",
        "client_browser": "Nowe okno Chromium",
        "client_browse": "Przeglądaj…",
        "client_choose_exe": "Wybierz plik wykonywalny",
        "client_arguments": "Argumenty, po jednym w wierszu",
        "client_launch_action": "Uruchom",
        "client_route": "Trasa: {route}",
        "client_program_help": "Wybierz program obsługujący proxy HTTP ustawione w środowisku.",
        "client_browser_help": "Wybierz Chrome, Chromium, Edge lub Brave. WireSift użyje osobnego profilu tymczasowego.",
        "client_ready": "Uruchom zgodny program lub przeglądarkę z tą lokalną trasą HTTP.",
        "client_launched": "Uruchomiono klienta: {name}. Odszukaj jego wymianę w historii.",
        "client_capture_required": "Rozpocznij przechwytywanie lokalnego HTTP przed uruchomieniem klienta.",
        "client_launch_error": "Nie udało się uruchomić klienta. Sprawdź plik wykonywalny i uprawnienia.",
        "language_error": "Język zmieniono na czas tej sesji. Nie udało się zapisać preferencji.",
        "annotation": "Notatka i zakładka…",
        "note": "Notatka",
        "bookmark": "Zakładka",
        "bookmark_filter": "Tylko zakładki",
        "bookmarks_empty": "Nie ma wpisów oznaczonych zakładką.",
        "save": "Zapisz",
        "cancel": "Anuluj",
        "note_limit": "Wpisz maksymalnie {maximum} znaków.",
        "note_failed": "Nie udało się zapisać notatki. Sprawdź dostęp do projektu i miejsce na dysku.",
    },
    "de": de.MESSAGES,
    "fr": fr.MESSAGES,
    "pt-BR": pt_br.MESSAGES,
}


def configuration_path() -> Path:
    if sys.platform == "win32" and (appdata := os.environ.get("LOCALAPPDATA")):
        return Path(appdata) / "WireSift" / "preferences.json"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "WireSift" / "preferences.json"
    config = os.environ.get("XDG_CONFIG_HOME")
    directory = Path(config) if config and Path(config).is_absolute() else Path.home() / ".config"
    return directory / "wiresift" / "preferences.json"


def load_language() -> str:
    try:
        data = json.loads(configuration_path().read_text(encoding="utf-8"))
        if isinstance(data, dict):
            language = data.get("language")
            if isinstance(language, str) and language in LANGUAGES:
                return language
    except (OSError, ValueError):
        pass
    system_locale = locale.getlocale()[0] or ""
    if sys.platform == "linux":
        system_locale = (
            os.environ.get("LC_ALL") or os.environ.get("LC_MESSAGES") or os.environ.get("LANG") or system_locale
        )
    normalized = system_locale.split(".", 1)[0].split("@", 1)[0].replace("-", "_").lower()
    if normalized == "pt_br":
        return "pt-BR"
    language = normalized.split("_", 1)[0]
    return language if language in LANGUAGES else "en"


def save_language(language: str) -> None:
    path = configuration_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    stream = tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False)
    temporary = Path(stream.name)
    try:
        with stream:
            json.dump({"language": language}, stream, ensure_ascii=False)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def number(language: str, value: int | float, decimals: int = 0) -> str:
    rendered = f"{value:,.{decimals}f}"
    grouping = {"en": ",", "pl": "\u00a0", "de": ".", "fr": "\u202f", "pt-BR": "."}
    decimal = "." if language == "en" else ","
    return rendered.translate(str.maketrans({",": grouping[language], ".": decimal}))
