"""WireSift interface messages and persisted desktop preferences."""

from __future__ import annotations

import errno
import json
import locale
import os
import sys
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from functools import partial
from pathlib import Path

from .catalogs import de, fr, pt_br
from .preview_geometry import WindowPlacement

LANGUAGES = {"en": "English", "pl": "Polski", "de": "Deutsch", "fr": "Français", "pt-BR": "Português (Brasil)"}
THEMES = ("light", "dark", "graphite")
DEFAULT_THEME = "dark"
TRAFFIC_SPLIT_SCALE = 1000
TRAFFIC_LAYOUT_DEFAULTS = {
    "http_details": 735,
    "http_history": 430,
    "target_map": 250,
    "http_preview": 500,
    "tcp_history": 580,
    "tcp_preview": 500,
}
_TRAFFIC_LAYOUT_KEY = "traffic_v1"
_DETACHED_PREVIEWS_KEY = "detached_v1"
_PREVIEW_KEYS = ("request", "response", "relay_client", "relay_upstream")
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
        "view": "View",
        "find_history": "Find in History",
        "language": "Language",
        "appearance": "Appearance",
        "reset_traffic_layout": "Reset Traffic Layout",
        "preview_menu": "Open Preview in Separate Window",
        "preview_detach": "Detach",
        "preview_show": "Show",
        "preview_dock": "Dock Back",
        "preview_detached": "In a separate window",
        "preview_window": "WireSift — {name}",
        "traffic_layout_error": "The traffic layout changed for this session. It could not be saved.",
        "theme_light": "Light Violet",
        "theme_dark": "Dark Violet",
        "theme_graphite": "Graphite",
        "project_none": "Choose a project to save captured traffic.",
        "project_type": "WireSift projects",
        "all_files": "All files",
        "encrypted_new": "New Encrypted Project…",
        "encrypted_copy": "Create Encrypted Copy…",
        "encrypted_copy_passphrase": "Set a passphrase for the encrypted copy",
        "encrypted_copy_running": "Copying the project as it was when the copy started. Capture can continue.",
        "encrypted_copy_cancelling": "Cancelling the encrypted copy…",
        "encrypted_copy_cancelled": "Encrypted copy cancelled.",
        "encrypted_copy_done": "Encrypted copy saved.",
        "encrypted_copy_durability": "The copy was created and verified. The filesystem could not confirm durable storage.",
        "encrypted_copy_error": "Could not create the encrypted copy. Check file access and available disk space.",
        "encrypted_type": "Encrypted WireSift projects",
        "encrypted_project_label": "{name} · Encrypted project",
        "encrypted_set_password": "Set a project passphrase",
        "encrypted_unlock": "Unlock encrypted project",
        "encrypted_password": "Passphrase",
        "encrypted_confirm": "Confirm passphrase",
        "encrypted_keep_password": "Keep a private copy of your passphrase. You need it to reopen this project.",
        "encrypted_missing_password": "Enter a passphrase.",
        "encrypted_password_mismatch": "Enter the same passphrase in both fields.",
        "encrypted_unlock_action": "Unlock",
        "encrypted_unavailable": "This build does not provide the supported encrypted project runtime.",
        "encrypted_unlock_failed": "Could not unlock this project. Check the passphrase and the project file.",
        "project_new": "Create a WireSift project",
        "project_open": "Open a WireSift project",
        "mcp_approval_title": "Approve MCP access",
        "mcp_approval_scope": "Share redacted HTTP history from one project. Access is read-only and ends when you stop sharing or the client disconnects.",
        "mcp_client_reported": "Client name provided by the client",
        "mcp_client_unknown": "Unnamed client",
        "mcp_choose_project": "Choose Project…",
        "mcp_deny": "Deny",
        "mcp_allow": "Allow Read-Only Access",
        "mcp_sharing_title": "MCP project sharing",
        "mcp_sharing_status": "The client can read redacted HTTP history.",
        "mcp_shared_project": "Shared project: {name}",
        "mcp_stop_sharing": "Stop Sharing",
        "origin": "Local HTTP or HTTPS origin",
        "settings": "Settings",
        "proxy_settings": "Proxy Settings",
        "proxy_settings_section": "Proxy",
        "proxy_settings_help": "Set the listen IP and port. The request selects a local HTTP service. Use a fixed destination to limit the listener to one service.",
        "proxy_settings_done": "Done",
        "proxy_listener": "Listener",
        "proxy_listener_primary": "Primary",
        "proxy_listener_additional": "Additional",
        "proxy_listener_configured_port": "Configured port",
        "proxy_listener_bind_host": "Listen IP",
        "proxy_listener_protocol": "Protocol",
        "proxy_listener_destination": "Fixed destination",
        "proxy_listener_invalid_bind_host": "Enter a local IPv4 or IPv6 address for the listener.",
        "proxy_listener_route": "Route",
        "proxy_listener_from_request": "Local HTTP from request",
        "proxy_listener_forward_loopback": "Request-based routing needs a loopback listener IP.",
        "proxy_listener_active_address": "Proxy address",
        "proxy_listener_copy_address": "Copy Proxy Address",
        "proxy_listener_address_copied": "Proxy address copied.",
        "proxy_listener_copy_failed": "The proxy address could not be copied.",
        "proxy_listener_automatic": "Automatic (0)",
        "proxy_listener_add": "Add Listener…",
        "proxy_listener_edit": "Edit Listener…",
        "proxy_listener_remove": "Remove Listener",
        "proxy_listener_port": "Listener port (0 for automatic assignment)",
        "proxy_listener_remove_confirm": "Remove the listener forwarding to {origin} ({port})?",
        "proxy_listener_read_only": "Stop capture to edit listener settings.",
        "proxy_listener_invalid_origin": "Enter an HTTP or HTTPS URL for a loopback service.",
        "proxy_listener_invalid_port": "Enter 0 for automatic assignment or a port from 1 to 65535.",
        "proxy_listener_duplicate_port": "Another listener already uses that port.",
        "proxy_listener_limit": "This workspace supports up to {maximum} HTTP listeners.",
        "proxy_listener_save_error": "The listener settings could not be saved.",
        "start": "Start Capture",
        "stop": "Stop Capture",
        "history": "HTTP history",
        "relay_tab": "TCP Relay",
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
        "search": "Search",
        "time": "Local time",
        "method": "Method",
        "url": "URL",
        "history_host": "Host",
        "history_path": "Path",
        "history_size": "Body (B)",
        "status": "Status",
        "status_all": "All",
        "saved_filters_button": "Filters…",
        "saved_filters_title": "Saved HTTP Filters",
        "saved_filters_empty": "This project has no saved filters.",
        "saved_filters_name": "Save current filter as",
        "saved_filters_apply": "Apply",
        "saved_filters_remove": "Remove",
        "saved_filters_remove_confirm": "Remove “{name}” from this project’s saved filters?",
        "saved_filters_any_text": "Any text",
        "saved_filters_name_error": "Enter a name of up to {maximum} characters.",
        "saved_filters_query_error": "Shorten the search to {maximum} characters before saving it.",
        "saved_filters_duplicate": "A saved filter already uses that name. Choose a different name.",
        "saved_filters_changed": "The saved filters changed in another window. Review the refreshed list.",
        "saved_filters_limit": "This project has {maximum} saved filters. Remove one before saving another.",
        "saved_filters_write_error": "The saved filters could not be updated. Check access to the project and available disk space.",
        "duration": "Duration",
        "duration_value": "{value} ms",
        "newer": "Newer",
        "older": "Older",
        "show_new_entries": "Show New Entries",
        "request": "Request",
        "response": "Response",
        "http_details": "HTTP Details",
        "target_workspace": "Target",
        "site_map": "Site map",
        "http_resources_heading": "Resource",
        "http_resources_path": "Path",
        "http_resources_scope": "One page of HTTP history. Paths omit URL user information, queries and fragments.",
        "http_resources_empty": "No recorded resources on this page.",
        "http_resources_omitted": "Records omitted from the map: {count}",
        "http_details_summary": "#{id} · {method} · {status}",
        "http_details_name": "Header",
        "http_details_value": "Value",
        "http_details_direction": "{direction} · {size} B",
        "http_details_header_limit": "Showing the first {count} headers.",
        "inspector_empty": "Select an exchange to inspect its messages.",
        "stopped": "Capture stopped",
        "stopping": "Finishing capture and saving exchanges…",
        "capture_stop_error": "Some listeners are still open. Retry Stop Capture.",
        "proxy_listeners_running": "HTTP listeners · {count} active · Primary {address}",
        "running": "Proxy listening on {address}",
        "counts": "Saved {saved}   ·   Connection drops {admission}   ·   Save queue drops {queued}   ·   Failed {failed}",
        "inspect_size": "{shown} of {total} bytes shown",
        "inspect_empty": "No body",
        "inspect_exchange": "Inspect HTTP Exchange…",
        "compare_title": "Compare HTTP Exchanges",
        "compare_set_baseline": "Set HTTP Comparison Baseline",
        "compare_with_baseline": "Compare with Baseline…",
        "compare_with_id": "Compare with Exchange #{id}…",
        "compare_baseline_id": "Baseline #{id}",
        "compare_selected_id": "Selected #{id}",
        "compare_target": "Method and URL",
        "compare_match": "Match",
        "compare_different": "Different",
        "compare_incomplete": "Incomplete data",
        "message_headers": "Recorded Headers",
        "message_no_headers": "No recorded headers",
        "message_headers_omitted": "Recorded headers exceed the display limit",
        "message_summary_truncated": "Request line shortened for display",
        "message_body": "Body Preview",
        "message_text": "Text",
        "message_hex": "Hex",
        "msg_pretty": "Pretty",
        "msg_raw": "Raw",
        "msg_hex_body": "Recorded body bytes",
        "base64_open": "Base64…",
        "base64_title": "Base64 Transform",
        "base64_source": "Exchange #{id} · {direction} · {project}",
        "base64_original": "Recorded Body",
        "base64_result": "Result",
        "base64_encode": "Encode",
        "base64_decode": "Decode",
        "base64_incomplete": "Transformation requires the complete recorded body.",
        "base64_invalid": "Expected standard Base64 with correct padding and no spaces or line breaks.",
        "message_preview_missing": "No preview available for the {total}-byte body",
        "message_preview_truncated": "{shown} of {total} bytes shown · Preview truncated",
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
        "native_proxy_unavailable": "This build has no Rust HTTP engine. Restart WireSift with the Python engine.",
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
        "evidence_preview": "Preview Exchange Evidence",
        "evidence_scope": "This unencrypted report contains only the JSON shown here. It omits the original URL, headers, bodies and project notes.",
        "evidence_public_note": "Note to share (optional, up to {limit} characters)",
        "evidence_save": "Save Evidence…",
        "evidence_exists": "That file already exists. Choose a new name.",
        "evidence_save_error": "Could not save the report. Choose a new JSON file in a writable folder.",
        "evidence_saved": "Evidence saved.",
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
        "client_launched": "Client started: {name}. Look for its exchange in history.",
        "client_capture_required": "Start local HTTP capture before launching a client.",
        "client_launch_error": "Could not launch the client. Check the executable and its permissions.",
        "packets_window": "Packet captures…",
        "packets_import": "Import capture…",
        "packets_capture_sources": "Capture sources",
        "packets_capture_source": "Capture file",
        "packets_count": "Packets",
        "packets_capture_file_type": "Packet capture files",
        "packets_frame": "Frame",
        "packets_source": "Source",
        "packets_destination": "Destination",
        "packets_direction": "Direction",
        "packets_captured_bytes": "Captured bytes",
        "packets_filter": "Filter packets",
        "packets_find": "Find",
        "packets_find_source": "Find source endpoint",
        "tcp_stream_open": "Reconstruct stream…",
        "tcp_stream_title": "Archived TCP reconstruction",
        "tcp_stream_choose": "Choose the original capture",
        "tcp_stream_scope": "{source} · Section {section} · Interface {interface}",
        "tcp_stream_working": "Verifying the capture and reconstructing the stream…",
        "tcp_stream_busy": "Another reconstruction is still running.",
        "tcp_stream_failed": "Could not finish reconstructing the connection.",
        "tcp_stream_latest": "Latest",
        "tcp_stream_mismatch": "The selected file differs from the imported capture.",
        "tcp_stream_engine_required": "This feature requires the current Rust capture add-on.",
        "tcp_stream_ambiguous": "The selected frame cannot be assigned to one TCP connection.",
        "tcp_stream_limit_error": "The selected pair exceeds the reconstruction limits.",
        "tcp_stream_read_error": "Could not verify or read the selected capture.",
        "tcp_stream_direction_error": "The selected connection has inconsistent or unsupported sequence data.",
        "tcp_stream_frames": "Frames {first}–{last} · {opening}",
        "tcp_stream_complete": "Opening handshake verified",
        "tcp_stream_partial": "Opening incomplete · bounded observations",
        "tcp_stream_reset": "Reset observed in frame {frame}.",
        "tcp_stream_forward": "First direction",
        "tcp_stream_reverse": "Reverse direction",
        "tcp_stream_anchor": "First relative byte at sequence {sequence}",
        "tcp_stream_fin_unobserved": "End of direction unknown.",
        "tcp_stream_fin_declared": "FIN declares offset {offset} in frame {frame}.",
        "tcp_stream_fin_conflicting": "FIN and payload observations disagree.",
        "tcp_stream_limit": "The display is bounded. Observed extent {extent} bytes.",
        "tcp_stream_col_start": "Start",
        "tcp_stream_col_end": "End (exclusive)",
        "tcp_stream_col_state": "Observation",
        "tcp_stream_col_frames": "Source frames",
        "tcp_stream_known": "Observed bytes",
        "tcp_stream_missing": "Unobserved range",
        "tcp_stream_truncated": "Capture truncated",
        "tcp_stream_conflict": "Conflicting bytes",
        "tcp_stream_payload": "Captured bytes (hex)",
        "tcp_stream_no_bytes": "No bytes to display.",
        "tcp_stream_preview_limit": "Showing the first 4,096 bytes of this range.",
        "tcp_stream_jump_frame": "Open frame {frame}",
        "tcp_stream_frame_unavailable": "This frame is unavailable in the current packet view.",
        "timeline_tab": "Timeline",
        "timeline_directions": "{forward}: {first} → {second} · {reverse}: {second} → {first}",
        "timeline_tcp_observation": "TCP · {direction} · {flags} · {bytes} B declared payload",
        "timeline_http_unavailable": "HTTP timing is unavailable for this stream. Link an opening to a saved exchange to compare the sources.",
        "timeline_http_candidate": "Candidate · HTTP #{id} · Selected TCP frame {frame}",
        "timeline_http_accept": "HTTP · Client socket accepted",
        "timeline_http_start": "HTTP · Exchange started",
        "timeline_elapsed": "Measured duration {value} s",
        "timeline_opening_mismatch": "HTTP timing is unavailable because the verified opening differs from the selected candidate.",
        "timeline_separate_order": "Times are grouped by source.",
        "timeline_offsets_from": "Offsets from TCP frame {frame}",
        "timeline_align_clocks": "Both sources use the WireSift host clock",
        "timeline_relative": "Offset (s)",
        "timeline_event": "Observation",
        "timeline_open_frame": "Open Frame",
        "packets_show_pair": "Show TCP pair",
        "packets_clear_pair": "Clear TCP pair",
        "packets_pair_scope": "Import #{source} · Section {section} · Interface {interface}\nA {first} ↔ B {second}",
        "packets_pair_page": "This page · {direction} · Frames {frames} · Captured TCP payload bytes {captured}",
        "packets_pair_forward": "A to B",
        "packets_pair_reverse": "B to A",
        "packets_pair_same_endpoint": "Same endpoint",
        "packets_pair_limit": "This pair can include multiple connections and repeated observations.",
        "packets_no_sources": "Import a PCAP or PCAPNG file to see its packet metadata.",
        "packets_summary": "Packets: {packets} · TCP: {tcp} · Truncated: {truncated}",
        "packets_no_drop_reports": "No per-packet drop counters",
        "packets_drop_reports": "Reported drop deltas: {count} across {reports} packet blocks",
        "packets_skipped_sections": "Skipped unsupported sections: {count}",
        "packets_latest_report": "Last statistics report · Section {section}, interface {interface} · Interface drops {interface_drops} · OS drops {os_drops}",
        "packets_unknown": "Unknown",
        "packets_time_outside_range": "Outside calendar range",
        "packets_inbound": "Inbound",
        "packets_outbound": "Outbound",
        "packets_query_too_long": "Enter up to 256 characters to filter packets.",
        "packets_select_source": "Select a capture source.",
        "packets_no_packets": "No packets in this view.",
        "packets_record": "Frame {frame} · Section {section} · Interface {interface} · Link type {link_type}",
        "packets_lengths": "Captured {captured} bytes · Reported original {wire} bytes · Reported drop delta {drops}",
        "packets_truncated": "The capture shortened this frame.",
        "packets_length_inconsistent": "Captured and reported original lengths disagree.",
        "packets_timestamp_ticks": "Capture timestamp ticks: {ticks}",
        "packets_tcp": "TCP {flags} · Seq {sequence} · Ack {acknowledgment}\nTCP payload bytes · Captured {captured} · Declared {total}",
        "packets_decode_unsupported_link_type": "Link type has no decoder.",
        "packets_decode_non_ip": "Frame carries a non-IP protocol.",
        "packets_decode_non_tcp": "IP packet carries a non-TCP protocol.",
        "packets_decode_truncated_header": "Capture ends inside a packet header.",
        "packets_decode_malformed_header": "Packet header is malformed.",
        "packets_decode_fragmented_ip": "IP fragmentation requires a reassembly view.",
        "packets_decode_unsupported_ipv6_extension": "IPv6 extension chain exceeds this decoder's coverage.",
        "packets_importing": "Importing packet metadata…",
        "packets_imported": "Packet capture imported.",
        "http_tcp_open": "Find Client TCP in Packet Captures…",
        "http_tcp_unavailable": "This exchange has no saved client socket information.",
        "http_tcp_context": "HTTP #{id} · Client {client} → {listener} · Listener accepted {time}",
        "http_tcp_find": "Find Opening SYN",
        "http_tcp_select_capture": "Choose a capture that uses the WireSift host clock.",
        "http_tcp_back": "Back to HTTP",
        "http_tcp_no_opening": "No matching opening near the recorded accept time. Check the capture and its clock.",
        "http_tcp_multiple": "Multiple opening observations match. Choose one to inspect.",
        "http_tcp_bounded": "First {count} openings",
        "http_tcp_open_candidate": "Open Frame",
        "http_tcp_choice": "Frame {frame} · Section {section} · Interface {interface} · {time}",
        "http_tcp_exchange_unavailable": "The original exchange is unavailable in the restored history view.",
        "http_tcp_candidate": "Candidate opening in frame {frame}, based on endpoints and time.",
        "tcp_http_find": "Find HTTP Exchanges…",
        "tcp_http_no_match": "No saved HTTP exchange matches this opening and time. Check that the capture uses the WireSift host clock.",
        "tcp_http_choices": "Candidate HTTP Exchanges",
        "tcp_http_choose": "Several HTTP exchanges match frame {frame}. Choose one to inspect.",
        "tcp_http_bounded": "Showing the first {count} matches.",
        "tcp_http_id": "Exchange ID",
        "tcp_http_accepted": "Listener accepted (UTC)",
        "tcp_http_open": "Open Exchange",
        "tcp_http_context": "HTTP #{id} · Candidate for TCP frame {frame}, based on endpoints and time.",
        "tcp_http_back": "Back to Packets",
        "tcp_http_exchange_missing": "The selected HTTP exchange is unavailable.",
        "packets_import_error": "Could not import this capture. Check file access and capture format.",
        "packets_stop_first": "Stop capture before importing packets.",
        "packets_work_in_progress": "Wait for the packet import to finish.",
        "language_error": "The language changed for this session. The preference could not be saved.",
        "theme_error": "The theme changed for this session. The preference could not be saved.",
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
        "view": "Widok",
        "find_history": "Znajdź w historii",
        "language": "Język",
        "appearance": "Wygląd",
        "reset_traffic_layout": "Przywróć układ paneli ruchu",
        "preview_menu": "Otwórz podgląd w osobnym oknie",
        "preview_detach": "Odepnij",
        "preview_show": "Pokaż",
        "preview_dock": "Zadokuj",
        "preview_detached": "W osobnym oknie",
        "preview_window": "WireSift — {name}",
        "traffic_layout_error": "Układ paneli ruchu zmieniono w tej sesji. Nie udało się go zapisać.",
        "theme_light": "Jasny fiolet",
        "theme_dark": "Ciemny fiolet",
        "theme_graphite": "Grafit",
        "project_none": "Wybierz projekt, w którym zapiszesz przechwycony ruch.",
        "project_type": "Projekty WireSift",
        "all_files": "Wszystkie pliki",
        "encrypted_new": "Nowy szyfrowany projekt…",
        "encrypted_copy": "Utwórz zaszyfrowaną kopię…",
        "encrypted_copy_passphrase": "Ustaw hasło zaszyfrowanej kopii",
        "encrypted_copy_running": "Trwa kopiowanie zapisanego stanu projektu z początku operacji. Przechwytywanie może trwać dalej.",
        "encrypted_copy_cancelling": "Anulowanie tworzenia zaszyfrowanej kopii…",
        "encrypted_copy_cancelled": "Anulowano tworzenie zaszyfrowanej kopii.",
        "encrypted_copy_done": "Zapisano zaszyfrowaną kopię.",
        "encrypted_copy_durability": "Utworzono i zweryfikowano kopię. System plików nie potwierdził trwałego zapisu.",
        "encrypted_copy_error": "Nie udało się utworzyć zaszyfrowanej kopii. Sprawdź dostęp do plików i wolne miejsce na dysku.",
        "encrypted_type": "Szyfrowane projekty WireSift",
        "encrypted_project_label": "{name} · Projekt szyfrowany",
        "encrypted_set_password": "Ustaw hasło projektu",
        "encrypted_unlock": "Odblokuj szyfrowany projekt",
        "encrypted_password": "Hasło",
        "encrypted_confirm": "Potwierdź hasło",
        "encrypted_keep_password": "Zachowaj hasło w bezpiecznym miejscu. Będzie potrzebne do ponownego otwarcia projektu.",
        "encrypted_missing_password": "Wpisz hasło.",
        "encrypted_password_mismatch": "Wpisz to samo hasło w obu polach.",
        "encrypted_unlock_action": "Odblokuj",
        "encrypted_unavailable": "Ta wersja nie zawiera obsługiwanego środowiska do szyfrowania projektów.",
        "encrypted_unlock_failed": "Nie udało się odblokować projektu. Sprawdź hasło i plik projektu.",
        "project_new": "Utwórz projekt WireSift",
        "project_open": "Otwórz projekt WireSift",
        "mcp_approval_title": "Zgoda na dostęp MCP",
        "mcp_approval_scope": "Udostępnij zredagowaną historię HTTP z jednego projektu. Klient może ją tylko odczytywać, dopóki go nie odłączysz lub sam się nie rozłączy.",
        "mcp_client_reported": "Nazwa podana przez klienta",
        "mcp_client_unknown": "Klient bez nazwy",
        "mcp_choose_project": "Wybierz projekt…",
        "mcp_deny": "Odmów",
        "mcp_allow": "Zezwól na odczyt",
        "mcp_sharing_title": "Udostępnianie projektu przez MCP",
        "mcp_sharing_status": "Klient może odczytywać zredagowaną historię HTTP.",
        "mcp_shared_project": "Udostępniony projekt: {name}",
        "mcp_stop_sharing": "Zakończ udostępnianie",
        "origin": "Lokalny adres serwera HTTP lub HTTPS",
        "settings": "Ustawienia",
        "proxy_settings": "Ustawienia proxy",
        "proxy_settings_section": "Proxy",
        "proxy_settings_help": "Ustaw adres IP i port nasłuchu. Żądanie wskazuje lokalną usługę HTTP. Stały cel ogranicza nasłuch do jednej usługi.",
        "proxy_settings_done": "Gotowe",
        "proxy_listener": "Nasłuch",
        "proxy_listener_primary": "Główny",
        "proxy_listener_additional": "Dodatkowy",
        "proxy_listener_configured_port": "Ustawiony port",
        "proxy_listener_bind_host": "Adres IP nasłuchu",
        "proxy_listener_protocol": "Protokół",
        "proxy_listener_destination": "Stały cel",
        "proxy_listener_invalid_bind_host": "Wpisz lokalny adres IPv4 lub IPv6 nasłuchu.",
        "proxy_listener_route": "Trasa",
        "proxy_listener_from_request": "Lokalny HTTP według żądania",
        "proxy_listener_forward_loopback": "Trasa według żądania wymaga adresu pętli zwrotnej.",
        "proxy_listener_active_address": "Adres proxy",
        "proxy_listener_copy_address": "Kopiuj adres proxy",
        "proxy_listener_address_copied": "Skopiowano adres proxy.",
        "proxy_listener_copy_failed": "Nie udało się skopiować adresu proxy.",
        "proxy_listener_automatic": "Automatyczny (0)",
        "proxy_listener_add": "Dodaj nasłuch…",
        "proxy_listener_edit": "Edytuj nasłuch…",
        "proxy_listener_remove": "Usuń nasłuch",
        "proxy_listener_port": "Port nasłuchu (0 oznacza wybór automatyczny)",
        "proxy_listener_remove_confirm": "Usunąć nasłuch przekazujący ruch do {origin} ({port})?",
        "proxy_listener_read_only": "Zatrzymaj przechwytywanie, aby zmienić ustawienia nasłuchu.",
        "proxy_listener_invalid_origin": "Wpisz adres HTTP lub HTTPS lokalnej usługi dostępnej przez pętlę zwrotną.",
        "proxy_listener_invalid_port": "Wpisz 0, aby wybrać port automatycznie, albo numer od 1 do 65535.",
        "proxy_listener_duplicate_port": "Ten port jest już używany przez inny nasłuch.",
        "proxy_listener_limit": "Ten obszar roboczy obsługuje maksymalnie {maximum} nasłuchów HTTP.",
        "proxy_listener_save_error": "Nie udało się zapisać ustawień nasłuchu.",
        "start": "Rozpocznij przechwytywanie",
        "stop": "Zatrzymaj przechwytywanie",
        "history": "Historia HTTP",
        "relay_tab": "Przekaźnik TCP",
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
        "search": "Szukaj",
        "time": "Czas lokalny",
        "method": "Metoda",
        "url": "URL",
        "history_host": "Host",
        "history_path": "Ścieżka",
        "history_size": "Treść (B)",
        "status": "Status",
        "status_all": "Wszystkie",
        "saved_filters_button": "Filtry…",
        "saved_filters_title": "Zapisane filtry HTTP",
        "saved_filters_empty": "Ten projekt nie ma zapisanych filtrów.",
        "saved_filters_name": "Zapisz bieżący filtr jako",
        "saved_filters_apply": "Zastosuj",
        "saved_filters_remove": "Usuń",
        "saved_filters_remove_confirm": "Usunąć „{name}” z zapisanych filtrów tego projektu?",
        "saved_filters_any_text": "Dowolny tekst",
        "saved_filters_name_error": "Wpisz nazwę o długości do {maximum} znaków.",
        "saved_filters_query_error": "Przed zapisaniem skróć wyszukiwany tekst do {maximum} znaków.",
        "saved_filters_duplicate": "Istnieje zapisany filtr o tej nazwie. Wybierz inną nazwę.",
        "saved_filters_changed": "Zapisane filtry zmieniły się w innym oknie. Sprawdź odświeżoną listę.",
        "saved_filters_limit": "Ten projekt ma {maximum} zapisanych filtrów. Usuń jeden, aby zapisać kolejny.",
        "saved_filters_write_error": "Nie udało się zmienić zapisanych filtrów. Sprawdź dostęp do projektu i wolne miejsce na dysku.",
        "duration": "Czas trwania",
        "duration_value": "{value} ms",
        "newer": "Nowsze",
        "older": "Starsze",
        "show_new_entries": "Pokaż nowe wpisy",
        "request": "Żądanie",
        "response": "Odpowiedź",
        "http_details": "Szczegóły HTTP",
        "target_workspace": "Cel",
        "site_map": "Mapa witryny",
        "http_resources_heading": "Zasób",
        "http_resources_path": "Ścieżka",
        "http_resources_scope": "Jedna strona historii HTTP. Ścieżki pomijają dane użytkownika, zapytania i fragmenty z adresów URL.",
        "http_resources_empty": "Na tej stronie nie ma zapisanych zasobów.",
        "http_resources_omitted": "Rekordy pominięte na mapie: {count}",
        "http_details_summary": "#{id} · {method} · {status}",
        "http_details_name": "Nagłówek",
        "http_details_value": "Wartość",
        "http_details_direction": "{direction} · {size} B",
        "http_details_header_limit": "Pierwsze {count} nagłówków.",
        "inspector_empty": "Wybierz wpis, aby obejrzeć żądanie i odpowiedź.",
        "stopped": "Przechwytywanie zatrzymane",
        "stopping": "Kończenie przechwytywania i zapisywanie wpisów…",
        "capture_stop_error": "Niektóre nasłuchy są nadal otwarte. Ponownie wybierz zatrzymanie przechwytywania.",
        "proxy_listeners_running": "Nasłuchy HTTP · Aktywne {count} · Główny {address}",
        "running": "Adres proxy {address}",
        "counts": "Zapisane {saved}   ·   Odrzucone połączenia {admission}   ·   Pominięte zapisy {queued}   ·   Błędy {failed}",
        "inspect_size": "Podgląd {shown} z {total} bajtów",
        "inspect_empty": "Brak treści",
        "inspect_exchange": "Sprawdź wymianę HTTP…",
        "compare_title": "Porównaj wymiany HTTP",
        "compare_set_baseline": "Ustaw wymianę odniesienia",
        "compare_with_baseline": "Porównaj z wymianą odniesienia…",
        "compare_with_id": "Porównaj z wymianą nr {id}…",
        "compare_baseline_id": "Odniesienie nr {id}",
        "compare_selected_id": "Wybrana nr {id}",
        "compare_target": "Metoda i URL",
        "compare_match": "Zgodne",
        "compare_different": "Różne",
        "compare_incomplete": "Niepełne dane",
        "message_headers": "Zapisane nagłówki",
        "message_no_headers": "Brak zapisanych nagłówków",
        "message_headers_omitted": "Zapisane nagłówki przekraczają limit wyświetlania",
        "message_summary_truncated": "Wiersz żądania skrócono do wyświetlenia",
        "message_body": "Podgląd treści",
        "message_text": "Tekst",
        "message_hex": "Hex",
        "msg_pretty": "Format",
        "msg_raw": "Surowy",
        "msg_hex_body": "Zapisane bajty treści",
        "base64_open": "Base64…",
        "base64_title": "Transformacja Base64",
        "base64_source": "Wymiana nr {id} · {direction} · {project}",
        "base64_original": "Zarejestrowana treść",
        "base64_result": "Wynik",
        "base64_encode": "Koduj",
        "base64_decode": "Dekoduj",
        "base64_incomplete": "Transformacja wymaga pełnej zarejestrowanej treści.",
        "base64_invalid": "Wymagany jest standardowy Base64 z poprawnym dopełnieniem, bez spacji i podziału wierszy.",
        "message_preview_missing": "Brak podglądu treści. Rozmiar: {total} B",
        "message_preview_truncated": "Podgląd {shown} z {total} B · Podgląd obcięty",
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
        "native_proxy_unavailable": "Ta kompilacja nie zawiera silnika HTTP w Rust. Uruchom ponownie WireSift z silnikiem Python.",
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
        "evidence_preview": "Podgląd materiału z wymiany",
        "evidence_scope": "Ten nieszyfrowany raport zawiera wyłącznie widoczny tu JSON. Pomija oryginalny adres URL, nagłówki, treści i notatki projektu.",
        "evidence_public_note": "Notatka do udostępnienia (opcjonalna, do {limit} znaków)",
        "evidence_save": "Zapisz materiał…",
        "evidence_exists": "Ten plik już istnieje. Wybierz inną nazwę.",
        "evidence_save_error": "Nie udało się zapisać raportu. Wybierz nowy plik JSON w katalogu z prawem zapisu.",
        "evidence_saved": "Zapisano materiał.",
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
        "client_launched": "Uruchomiono klienta: {name}. Odszukaj jego wymianę w historii.",
        "client_capture_required": "Rozpocznij przechwytywanie lokalnego HTTP przed uruchomieniem klienta.",
        "client_launch_error": "Nie udało się uruchomić klienta. Sprawdź plik wykonywalny i uprawnienia.",
        "packets_window": "Przechwycone pakiety…",
        "packets_import": "Importuj przechwycenie…",
        "packets_capture_sources": "Źródła przechwyceń",
        "packets_capture_source": "Plik przechwycenia",
        "packets_count": "Pakiety",
        "packets_capture_file_type": "Pliki przechwycenia pakietów",
        "packets_frame": "Ramka",
        "packets_source": "Źródło",
        "packets_destination": "Cel",
        "packets_direction": "Kierunek",
        "packets_captured_bytes": "Przechwycone bajty",
        "packets_filter": "Filtruj pakiety",
        "packets_find": "Znajdź",
        "packets_find_source": "Znajdź adres źródłowy",
        "tcp_stream_open": "Odtwórz strumień…",
        "tcp_stream_title": "Rekonstrukcja zarchiwizowanego TCP",
        "tcp_stream_choose": "Wybierz oryginalny plik przechwycenia",
        "tcp_stream_scope": "{source} · Sekcja {section} · Interfejs {interface}",
        "tcp_stream_working": "Sprawdzanie pliku i odtwarzanie strumienia…",
        "tcp_stream_busy": "Inna rekonstrukcja jest jeszcze w toku.",
        "tcp_stream_failed": "Nie udało się dokończyć rekonstrukcji połączenia.",
        "tcp_stream_latest": "Najnowsze",
        "tcp_stream_mismatch": "Wybrany plik różni się od zaimportowanego przechwycenia.",
        "tcp_stream_engine_required": "Ta funkcja wymaga aktualnego dodatku Rust do przechwytywania.",
        "tcp_stream_ambiguous": "Wybranej ramki nie można przypisać do jednego połączenia TCP.",
        "tcp_stream_limit_error": "Wybrana para przekracza limity rekonstrukcji.",
        "tcp_stream_read_error": "Nie udało się sprawdzić ani odczytać wybranego pliku.",
        "tcp_stream_direction_error": "Dane sekwencyjne połączenia są niespójne lub nieobsługiwane.",
        "tcp_stream_frames": "Ramki {first}–{last} · {opening}",
        "tcp_stream_complete": "Potwierdzono uzgadnianie połączenia",
        "tcp_stream_partial": "Niepełne otwarcie · ograniczone obserwacje",
        "tcp_stream_reset": "Ramka {frame} zawiera reset.",
        "tcp_stream_forward": "Pierwszy kierunek",
        "tcp_stream_reverse": "Kierunek odwrotny",
        "tcp_stream_anchor": "Pierwszy względny bajt ma sekwencję {sequence}",
        "tcp_stream_fin_unobserved": "Koniec kierunku jest nieznany.",
        "tcp_stream_fin_declared": "FIN w ramce {frame} deklaruje przesunięcie {offset}.",
        "tcp_stream_fin_conflicting": "Obserwacje FIN i danych są sprzeczne.",
        "tcp_stream_limit": "Widok jest ograniczony. Zaobserwowany zasięg wynosi {extent} bajtów.",
        "tcp_stream_col_start": "Początek",
        "tcp_stream_col_end": "Koniec (bez ostatniego)",
        "tcp_stream_col_state": "Obserwacja",
        "tcp_stream_col_frames": "Ramki źródłowe",
        "tcp_stream_known": "Zaobserwowane bajty",
        "tcp_stream_missing": "Zakres niezaobserwowany",
        "tcp_stream_truncated": "Ucięte przechwycenie",
        "tcp_stream_conflict": "Sprzeczne bajty",
        "tcp_stream_payload": "Przechwycone bajty (hex)",
        "tcp_stream_no_bytes": "Brak bajtów do wyświetlenia.",
        "tcp_stream_preview_limit": "Pokazano pierwsze 4096 bajtów tego zakresu.",
        "tcp_stream_jump_frame": "Otwórz ramkę {frame}",
        "tcp_stream_frame_unavailable": "Ta ramka jest niedostępna w bieżącym widoku pakietów.",
        "timeline_tab": "Oś czasu",
        "timeline_directions": "{forward}: {first} → {second} · {reverse}: {second} → {first}",
        "timeline_tcp_observation": "TCP · {direction} · {flags} · {bytes} B zadeklarowanych danych",
        "timeline_http_unavailable": "Brak czasów HTTP dla tego strumienia. Powiąż otwarcie z zapisaną wymianą, aby porównać źródła.",
        "timeline_http_candidate": "Możliwe powiązanie · HTTP nr {id} · Wybrana ramka TCP nr {frame}",
        "timeline_http_accept": "HTTP · Przyjęcie gniazda klienta",
        "timeline_http_start": "HTTP · Początek wymiany",
        "timeline_elapsed": "Zmierzony czas trwania {value} s",
        "timeline_opening_mismatch": "Czas HTTP jest niedostępny, ponieważ zweryfikowane otwarcie różni się od wybranego kandydata.",
        "timeline_separate_order": "Czasy są pogrupowane według źródła.",
        "timeline_offsets_from": "Przesunięcia od ramki TCP nr {frame}",
        "timeline_align_clocks": "Oba źródła korzystają z zegara hosta WireSift",
        "timeline_relative": "Przesunięcie (s)",
        "timeline_event": "Obserwacja",
        "timeline_open_frame": "Otwórz ramkę",
        "packets_show_pair": "Pokaż parę TCP",
        "packets_clear_pair": "Wyczyść parę TCP",
        "packets_pair_scope": "Import nr {source} · Sekcja {section} · Interfejs {interface}\nA {first} ↔ B {second}",
        "packets_pair_page": "Na tej stronie · {direction} · Ramki {frames} · Bajty zachowanych danych TCP {captured}",
        "packets_pair_forward": "Z A do B",
        "packets_pair_reverse": "Z B do A",
        "packets_pair_same_endpoint": "Ten sam punkt końcowy",
        "packets_pair_limit": "Ta para może obejmować kilka połączeń i powtórzone obserwacje.",
        "packets_no_sources": "Zaimportuj plik PCAP lub PCAPNG, aby zobaczyć metadane pakietów.",
        "packets_summary": "Pakiety: {packets} · TCP: {tcp} · Obcięte: {truncated}",
        "packets_no_drop_reports": "Brak liczników utraty dla pakietów",
        "packets_drop_reports": "Zgłoszone przyrosty utraty: {count} w {reports} blokach pakietów",
        "packets_skipped_sections": "Pominięte nieobsługiwane sekcje: {count}",
        "packets_latest_report": "Ostatnie statystyki · Sekcja {section}, interfejs {interface} · Utrata interfejsu {interface_drops} · Utrata systemu {os_drops}",
        "packets_unknown": "Brak danych",
        "packets_time_outside_range": "Poza zakresem kalendarza",
        "packets_inbound": "Przychodzące",
        "packets_outbound": "Wychodzące",
        "packets_query_too_long": "Wpisz maksymalnie 256 znaków, aby filtrować pakiety.",
        "packets_select_source": "Wybierz źródło przechwycenia.",
        "packets_no_packets": "W tym widoku nie ma pakietów.",
        "packets_record": "Ramka {frame} · Sekcja {section} · Interfejs {interface} · Typ łącza {link_type}",
        "packets_lengths": "Przechwycono {captured} bajtów · Zgłoszona długość {wire} bajtów · Zgłoszony przyrost utraty {drops}",
        "packets_truncated": "Ramka została obcięta podczas przechwytywania.",
        "packets_length_inconsistent": "Długość przechwycona różni się od zgłoszonej długości oryginału.",
        "packets_timestamp_ticks": "Jednostki czasu przechwycenia: {ticks}",
        "packets_tcp": "TCP {flags} · Seq {sequence} · Ack {acknowledgment}\nBajty danych TCP · Przechwycone {captured} · Zadeklarowane {total}",
        "packets_decode_unsupported_link_type": "Brak dekodera dla typu łącza.",
        "packets_decode_non_ip": "Ramka przenosi protokół inny niż IP.",
        "packets_decode_non_tcp": "Pakiet IP przenosi protokół inny niż TCP.",
        "packets_decode_truncated_header": "Przechwycenie kończy się wewnątrz nagłówka pakietu.",
        "packets_decode_malformed_header": "Nagłówek pakietu jest nieprawidłowy.",
        "packets_decode_fragmented_ip": "Fragmentacja IP wymaga widoku rekonstrukcji.",
        "packets_decode_unsupported_ipv6_extension": "Łańcuch rozszerzeń IPv6 wykracza poza możliwości dekodera.",
        "packets_importing": "Importowanie metadanych pakietów…",
        "packets_imported": "Zaimportowano przechwycenie pakietów.",
        "http_tcp_open": "Znajdź połączenie TCP klienta w przechwyceniu…",
        "http_tcp_unavailable": "Ten wpis HTTP nie zawiera zapisanych danych o gnieździe klienta.",
        "http_tcp_context": "HTTP nr {id} · Klient {client} → {listener} · Nasłuch przyjął {time}",
        "http_tcp_find": "Znajdź pakiety SYN",
        "http_tcp_select_capture": "Wybierz przechwycenie korzystające z tego samego zegara co WireSift.",
        "http_tcp_back": "Wróć do HTTP",
        "http_tcp_no_opening": "Brak pasującego początku połączenia w pobliżu zapisanego czasu przyjęcia. Sprawdź przechwycenie i jego zegar.",
        "http_tcp_multiple": "Pasuje kilka obserwacji początku połączenia. Wybierz jedną do sprawdzenia.",
        "http_tcp_bounded": "Pierwsze {count} obserwacji",
        "http_tcp_open_candidate": "Otwórz ramkę",
        "http_tcp_choice": "Ramka {frame} · Sekcja {section} · Interfejs {interface} · {time}",
        "http_tcp_exchange_unavailable": "Pierwotny wpis jest niedostępny w przywróconym widoku historii.",
        "http_tcp_candidate": "Ramka {frame} może być początkiem połączenia. Adresy, porty i czas są zgodne.",
        "tcp_http_find": "Znajdź wymiany HTTP…",
        "tcp_http_no_match": "Brak zapisanej wymiany HTTP pasującej do początku połączenia i czasu. Sprawdź, czy przechwycenie korzysta z zegara komputera z WireSift.",
        "tcp_http_choices": "Możliwe wymiany HTTP",
        "tcp_http_choose": "Do ramki {frame} pasuje kilka wymian HTTP. Wybierz jedną do sprawdzenia.",
        "tcp_http_bounded": "Pierwsze {count} dopasowań.",
        "tcp_http_id": "Identyfikator wymiany",
        "tcp_http_accepted": "Czas przyjęcia połączenia (UTC)",
        "tcp_http_open": "Otwórz wymianę",
        "tcp_http_context": "HTTP nr {id} · Możliwe powiązanie z ramką TCP nr {frame} na podstawie adresów, portów i czasu.",
        "tcp_http_back": "Wróć do pakietów",
        "tcp_http_exchange_missing": "Wybrana wymiana HTTP jest niedostępna.",
        "packets_import_error": "Nie udało się zaimportować przechwycenia. Sprawdź dostęp do pliku i jego format.",
        "packets_stop_first": "Zatrzymaj przechwytywanie przed importem pakietów.",
        "packets_work_in_progress": "Poczekaj na zakończenie importu pakietów.",
        "language_error": "Język zmieniono na czas tej sesji. Nie udało się zapisać preferencji.",
        "theme_error": "Motyw zmieniono na czas tej sesji. Nie udało się zapisać preferencji.",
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


def translate(language: str, key: str, /, **values: str) -> str:
    return MESSAGES[language].get(key, MESSAGES["en"][key]).format(**values)


def configuration_path() -> Path:
    if sys.platform == "win32" and (appdata := os.environ.get("LOCALAPPDATA")):
        return Path(appdata) / "WireSift" / "preferences.json"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "WireSift" / "preferences.json"
    config = os.environ.get("XDG_CONFIG_HOME")
    directory = Path(config) if config and Path(config).is_absolute() else Path.home() / ".config"
    return directory / "wiresift" / "preferences.json"


def _appearance_path() -> Path:
    return configuration_path().with_name("appearance.json")


def _read_preferences(path: Path) -> dict[str, object]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, RecursionError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _load_preference(path: Path, key: str) -> object:
    try:
        return _read_preferences(path).get(key)
    except OSError:
        return None


def load_language() -> str:
    language = _load_preference(configuration_path(), "language")
    if isinstance(language, str) and language in LANGUAGES:
        return language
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


def load_theme() -> str:
    theme = _load_preference(_appearance_path(), "theme")
    return theme if isinstance(theme, str) and theme in THEMES else DEFAULT_THEME


def _write_preferences(path: Path, data: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    stream = tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False)
    temporary = Path(stream.name)
    try:
        with stream:
            try:
                json.dump(data, stream)
            except RecursionError as error:
                raise OSError("Preference data is too deeply nested") from error
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def _save_preference(path: Path, key: str, value: str) -> None:
    data = _read_preferences(path)
    data[key] = value
    _write_preferences(path, data)


def _layout_positions(values: object) -> dict[str, int]:
    if not isinstance(values, dict):
        return {}
    return {
        key: position for key, position in values.items()
        if key in TRAFFIC_LAYOUT_DEFAULTS and type(position) is int and 0 < position < TRAFFIC_SPLIT_SCALE
    }


@dataclass(frozen=True, slots=True)
class DetachedPreviewState:
    revision: str
    placement: WindowPlacement


def _layout_detached(values: object) -> dict[str, DetachedPreviewState]:
    placements = {}
    if not isinstance(values, dict):
        return placements
    for key in _PREVIEW_KEYS:
        entry = values.get(key)
        if not isinstance(entry, dict):
            continue
        revision = entry.get("revision")
        if not isinstance(revision, str) or len(revision) != 32 or any(char not in "0123456789abcdef" for char in revision):
            continue
        width, height = entry.get("width"), entry.get("height")
        if type(width) is not int or type(height) is not int or not (1 <= width <= 32_768 and 1 <= height <= 32_768):
            continue
        x, y = entry.get("x"), entry.get("y")
        if type(x) is not int or type(y) is not int or not (0 <= x <= 65_535 and 0 <= y <= 65_535):
            x = y = None
        placements[key] = DetachedPreviewState(revision, WindowPlacement(width, height, x, y))
    return placements


def load_traffic_workspace() -> tuple[dict[str, int], dict[str, DetachedPreviewState]]:
    path = configuration_path().with_name("traffic-layout.json")
    try:
        data = _read_preferences(path)
    except OSError:
        return {}, {}
    return _layout_positions(data.get(_TRAFFIC_LAYOUT_KEY)), _layout_detached(data.get(_DETACHED_PREVIEWS_KEY))


def load_traffic_layout() -> dict[str, int]:
    return load_traffic_workspace()[0]


@contextmanager
def _locked_layout(path: Path) -> Iterator[None]:
    # Lock a stable sibling because the settings file itself is replaced on every write.
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.with_suffix(".lock").open("a+b") as stream:
        stream.seek(0)
        descriptor = stream.fileno()
        if os.name == "nt":
            import msvcrt

            acquire = partial(msvcrt.locking, descriptor, msvcrt.LK_NBLCK, 1)
            release = partial(msvcrt.locking, descriptor, msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            acquire = partial(fcntl.flock, descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            release = partial(fcntl.flock, descriptor, fcntl.LOCK_UN)
        # Allow another instance to finish its atomic write without an indefinite UI wait.
        for attempt in range(5):
            try:
                acquire()
            except OSError as error:
                if attempt == 4 or error.errno not in (errno.EACCES, errno.EAGAIN):
                    raise
                time.sleep(0.01)
            else:
                break
        try:
            yield
        finally:
            release()


def save_traffic_layout(
    changes: dict[str, int] | None = None, *,
    detached: dict[str, DetachedPreviewState | None] | None = None,
    expected_detached: dict[str, str] | None = None,
) -> None:
    """Update workspace preferences, or clear both parts when resetting the layout."""
    path = configuration_path().with_name("traffic-layout.json")
    with _locked_layout(path):
        data = _read_preferences(path)
        if changes is None and detached is None:
            data[_TRAFFIC_LAYOUT_KEY] = {}
            data[_DETACHED_PREVIEWS_KEY] = {}
        if changes is not None:
            positions = _layout_positions(data.get(_TRAFFIC_LAYOUT_KEY))
            positions.update(_layout_positions(changes))
            data[_TRAFFIC_LAYOUT_KEY] = positions
        if detached is not None:
            previews = _layout_detached(data.get(_DETACHED_PREVIEWS_KEY))
            for key, state in detached.items():
                if key not in _PREVIEW_KEYS:
                    continue
                if expected_detached is not None:
                    current = previews.get(key)
                    if current is None or current.revision != expected_detached.get(key):
                        continue
                if state is None:
                    previews.pop(key, None)
                else:
                    previews[key] = state
            serialized = {}
            for key, state in previews.items():
                placement = state.placement
                bounds: dict[str, object] = {
                    "revision": state.revision, "width": placement.width, "height": placement.height,
                }
                if placement.x is not None and placement.y is not None:
                    bounds.update(x=placement.x, y=placement.y)
                serialized[key] = bounds
            data[_DETACHED_PREVIEWS_KEY] = serialized
        _write_preferences(path, data)


def save_language(language: str) -> None:
    _save_preference(configuration_path(), "language", language)


def save_theme(theme: str) -> None:
    if theme not in THEMES:
        raise ValueError("Unsupported appearance theme")
    _save_preference(_appearance_path(), "theme", theme)


def number(language: str, value: int | float, decimals: int = 0) -> str:
    rendered = f"{value:,d}" if isinstance(value, int) and decimals == 0 else f"{value:,.{decimals}f}"
    grouping = {"en": ",", "pl": "\u00a0", "de": ".", "fr": "\u202f", "pt-BR": "."}
    decimal = "." if language == "en" else ","
    return rendered.translate(str.maketrans({",": grouping[language], ".": decimal}))
