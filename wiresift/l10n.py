"""WireSift interface messages and the persisted language preference."""

from __future__ import annotations

import json
import locale
import os
import sys
import tempfile
from pathlib import Path

LANGUAGES = {"en": "English", "pl": "Polski"}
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
        "origin": "Local HTTP origin",
        "start": "Start Capture",
        "stop": "Stop Capture",
        "history": "HTTP history",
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
        "counts": "Saved {saved}   ·   Skipped {skipped}   ·   Failed {failed}",
        "inspect_size": "{shown} of {total} bytes shown",
        "inspect_empty": "No body",
        "project_exists": "Choose a new filename. This file already exists.",
        "project_invalid": "Choose a WireSift project in a supported format.",
        "project_error": "The project could not be opened. Check the path and file permissions.",
        "history_error": "The project could not be read. Check file access and available disk space.",
        "origin_error": "Enter a local HTTP origin, for example http://127.0.0.1:8000.",
        "proxy_error": "The proxy could not start. Check whether the loopback address is available.",
        "writer_error": "Some exchanges could not be saved. Check project access and available disk space.",
        "capture_error": "Some connections failed. Check that the local HTTP origin is running.",
        "language_error": "The language changed for this session. The preference could not be saved.",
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
        "origin": "Lokalny adres serwera HTTP",
        "start": "Rozpocznij przechwytywanie",
        "stop": "Zatrzymaj przechwytywanie",
        "history": "Historia HTTP",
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
        "counts": "Zapisane {saved}   ·   Pominięte {skipped}   ·   Błędne {failed}",
        "inspect_size": "Podgląd {shown} z {total} bajtów",
        "inspect_empty": "Brak treści",
        "project_exists": "Wybierz nową nazwę. Plik o tej nazwie już istnieje.",
        "project_invalid": "Wybierz projekt WireSift w obsługiwanym formacie.",
        "project_error": "Nie udało się otworzyć projektu. Sprawdź ścieżkę i uprawnienia do pliku.",
        "history_error": "Nie udało się odczytać projektu. Sprawdź dostęp do pliku i wolne miejsce na dysku.",
        "origin_error": "Podaj lokalny adres serwera HTTP, np. http://127.0.0.1:8000.",
        "proxy_error": "Nie udało się uruchomić proxy. Sprawdź dostępność adresu pętli zwrotnej.",
        "writer_error": "Nie udało się zapisać części wpisów. Sprawdź dostęp do projektu i miejsce na dysku.",
        "capture_error": "Część połączeń się nie powiodła. Sprawdź, czy działa lokalny serwer HTTP.",
        "language_error": "Język zmieniono na czas tej sesji. Nie udało się zapisać preferencji.",
    },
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
    language = system_locale.replace("-", "_").split("_", 1)[0].lower()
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
    if language == "pl":
        return rendered.translate(str.maketrans({",": "\u00a0", ".": ","}))
    return rendered
