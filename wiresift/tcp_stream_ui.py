"""Display the bounded observations for a verified archived TCP connection."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from queue import Empty, Queue
from threading import Event, Lock, Thread
import tkinter as tk
from tkinter import ttk

from .message_inspector import preview_panel, set_preview_text
from .packet_archive import ImportSummary, PacketImportCancelled, PacketSourceMismatch, TcpEndpointPair
from .pcap import CaptureError, CaptureLimitError
from .tcp_reconstruction import (
    TcpDirection, TcpEpochAmbiguous, TcpFrameNotInPair, TcpReconstruction,
    TcpReconstructionError, TcpReconstructionUnavailable, reconstruct_tcp_pair,
)

from .tcp_timeline_ui import HttpTimelineCandidate, add_timeline_tab


_SPAN_PREVIEW_BYTES = 4096
_ACTIVE_RECONSTRUCTION = Lock()


class TcpStreamWindow:
    def __init__(
        self, parent: tk.Misc, path: Path, source: ImportSummary, pair: TcpEndpointPair, frame: int,
        tr: Callable[..., str], *, jump: Callable[[int], bool], restore_focus: Callable[[], None],
        format_time: Callable[[int | None], str], http_candidate: HttpTimelineCandidate | None,
    ) -> None:
        self.window = tk.Toplevel(parent, name="tcp_stream")
        self.window.transient(parent)
        self.window.geometry("760x545")
        self.window.minsize(630, 405)
        self.window.title(tr("tcp_stream_title"))
        self._tr = tr
        self._jump = jump
        self._restore_focus = restore_focus
        self._format_time = format_time
        self._http_candidate = http_candidate
        self._selected_frame = frame
        self._cancelled = Event()
        self._outcome: Queue[TcpReconstruction | str] = Queue(maxsize=1)
        self._poll_id: str | None = None

        self._content = content = ttk.Frame(self.window, name="content", padding=12)
        content.pack(fill=tk.BOTH, expand=True)
        content.columnconfigure(0, weight=1)
        content.rowconfigure(3, weight=1)
        scope = tr("tcp_stream_scope", source=source.name, section=str(pair.section), interface=str(pair.interface_id))
        ttk.Label(content, text=scope, wraplength=585).grid(row=0, sticky="w")
        self._status = ttk.Label(content, name="status", wraplength=585)
        self._status.grid(row=1, sticky="ew", pady=(5, 6))
        self._progress = ttk.Progressbar(content, mode="indeterminate")
        self._progress.grid(row=2, sticky="ew")
        self._close_button = ttk.Button(content, name="close", text=tr("cancel"), command=self.close)
        self._close_button.grid(row=4, sticky="e", pady=(8, 0))
        self.window.bind("<Escape>", self.close)
        self.window.bind("<Destroy>", self._destroyed)
        self.window.protocol("WM_DELETE_WINDOW", self.close)
        self._close_button.focus_set()

        cancelled, outcome = self._cancelled, self._outcome

        def reconstruct() -> None:
            result: TcpReconstruction | str = "tcp_stream_failed"
            try:
                result = reconstruct_tcp_pair(path, source, pair, frame, cancelled=cancelled.is_set)
            except PacketImportCancelled:
                pass
            except PacketSourceMismatch:
                result = "tcp_stream_mismatch"
            except TcpReconstructionUnavailable:
                result = "tcp_stream_engine_required"
            except (TcpEpochAmbiguous, TcpFrameNotInPair):
                result = "tcp_stream_ambiguous"
            except CaptureLimitError:
                result = "tcp_stream_limit_error"
            except (CaptureError, OSError):
                result = "tcp_stream_read_error"
            except TcpReconstructionError:
                result = "tcp_stream_direction_error"
            except Exception:
                # The UI reports a recoverable failure without including archive details.
                pass
            finally:
                _ACTIVE_RECONSTRUCTION.release()
                outcome.put_nowait(result)

        if not _ACTIVE_RECONSTRUCTION.acquire(blocking=False):
            self._finished("tcp_stream_busy", pair)
            return
        worker = Thread(target=reconstruct, name="WireSift TCP reconstruction", daemon=True)
        try:
            worker.start()
        except RuntimeError:
            _ACTIVE_RECONSTRUCTION.release()
            self._finished("tcp_stream_read_error", pair)
        else:
            self._status.configure(text=tr("tcp_stream_working"))
            self._progress.start()
            self._poll_id = self.window.after(40, self._poll, pair)

    def close(self, _event=None) -> str:
        self._cancelled.set()
        self._restore_focus()
        self.window.destroy()
        return "break"

    def _destroyed(self, event: tk.Event) -> None:
        if event.widget is self.window:
            self._cancelled.set()
            if self._poll_id is not None:
                self.window.after_cancel(self._poll_id)
                self._poll_id = None

    def _poll(self, pair: TcpEndpointPair) -> None:
        self._poll_id = None
        try:
            result = self._outcome.get_nowait()
        except Empty:
            self._poll_id = self.window.after(40, self._poll, pair)
            return
        self._finished(result, pair)

    def _finished(self, result: TcpReconstruction | str, pair: TcpEndpointPair) -> None:
        self._progress.stop()
        self._progress.grid_remove()
        self._close_button.configure(text=self._tr("close"))
        if self._cancelled.is_set():
            self.close()
        elif isinstance(result, str):
            self._status.configure(text=self._tr(result))
        else:
            self._show_result(result, pair)

    def _show_result(self, result: TcpReconstruction, pair: TcpEndpointPair) -> None:
        tr = self._tr
        context = tr(
            "tcp_stream_frames", first=str(result.first_frame), last=str(result.last_frame),
            opening=tr(f"tcp_stream_{result.opening}"),
        )
        if result.reset_frame is not None:
            context += " " + tr("tcp_stream_reset", frame=str(result.reset_frame))
        self._status.configure(text=context)
        tabs = ttk.Notebook(self._content, name="directions", takefocus=True)
        tabs.grid(row=3, sticky="nsew")
        tabs.enable_traversal()
        self._direction(tabs, "forward", pair.first, pair.second, result.forward)
        self._direction(tabs, "reverse", pair.second, pair.first, result.reverse)
        if result.observations:
            add_timeline_tab(
                tabs, result.observations, pair, self._selected_frame, self._http_candidate,
                tr=tr, format_time=self._format_time, jump=self._open_frame,
            )
        tabs.focus_set()

    def _open_frame(self, frame: int) -> bool:
        if not self._jump(frame):
            return False
        self.window.destroy()
        return True

    def _direction(self, tabs: ttk.Notebook, name: str, origin: str, target: str, result: TcpDirection) -> None:
        tr = self._tr
        panel = ttk.Frame(tabs, name=name, padding=8)
        tabs.add(panel, text=tr(f"tcp_stream_{name}"))
        panel.columnconfigure(0, weight=1)
        panel.rowconfigure(2, weight=3)
        panel.rowconfigure(3, weight=2)
        heading = f"{origin} → {target}"
        if result.anchor is not None:
            heading += "   " + tr("tcp_stream_anchor", sequence=str(result.anchor))
        ttk.Label(panel, text=heading, wraplength=545).grid(row=0, sticky="w")
        summary = tr(f"tcp_stream_fin_{result.fin}", offset=str(result.fin_offset), frame=str(result.fin_frame))
        if result.policy_limited:
            summary += " " + tr("tcp_stream_limit", extent=str(result.observed_extent))
        ttk.Label(panel, text=summary, wraplength=545).grid(row=1, sticky="w", pady=(2, 4))

        ranges = ttk.Frame(panel, name="ranges")
        ranges.grid(row=2, sticky="nsew")
        ranges.columnconfigure(0, weight=1)
        ranges.rowconfigure(0, weight=1)
        columns = ("start", "end", "state", "frames")
        table = ttk.Treeview(ranges, name="spans", columns=columns, show="headings", selectmode="browse", height=5)
        table.grid(sticky="nsew")
        scroll = ttk.Scrollbar(ranges, orient="vertical", command=table.yview)
        scroll.grid(row=0, column=1, sticky="ns")
        table.configure(yscrollcommand=scroll.set)
        for column, width in zip(columns, (74, 74, 224, 120), strict=True):
            table.heading(column, text=tr(f"tcp_stream_col_{column}"))
            table.column(column, width=width, minwidth=40, stretch=column == "state")
        for index, span in enumerate(result.spans):
            frames = ", ".join(str(frame) for frame in (span.frame, span.other_frame) if frame is not None)
            table.insert("", "end", iid=str(index), values=(
                span.start, span.end, tr(f"tcp_stream_{span.kind}"), frames,
            ))

        payload = ttk.LabelFrame(panel, name="payload", text=tr("tcp_stream_payload"), padding=6)
        payload.grid(row=3, sticky="nsew", pady=(5, 0))
        payload.rowconfigure(0, weight=1)
        preview = preview_panel(payload, tabs, row=0, height=3)
        buttons = ttk.Frame(panel, name="actions")
        buttons.grid(row=4, sticky="ew", pady=(4, 0))
        note = ttk.Label(buttons, wraplength=320)
        note.pack(side=tk.LEFT, fill=tk.X, expand=True)
        witness = ttk.Button(buttons, name="witness")
        witness.pack(side=tk.RIGHT)
        other = ttk.Button(buttons, name="other_witness")
        other.pack(side=tk.RIGHT, padx=(0, 5))

        def jump(frame: int) -> None:
            if not self._open_frame(frame):
                note.configure(text=tr("tcp_stream_frame_unavailable"))

        def update(_event=None) -> None:
            selected = table.selection()
            span = result.spans[int(selected[0])] if selected else None
            data = span.data if span is not None else None
            if data is None:
                text = tr("tcp_stream_no_bytes")
            else:
                text = "\n".join(
                    data[offset:offset + 16].hex(" ") for offset in range(0, min(len(data), _SPAN_PREVIEW_BYTES), 16)
                )
            set_preview_text(preview, text)
            note.configure(text=tr("tcp_stream_preview_limit") if data and len(data) > _SPAN_PREVIEW_BYTES else "")
            for button, frame in (
                (witness, span.frame if span is not None else None),
                (other, span.other_frame if span is not None else None),
            ):
                if frame is None:
                    button.pack_forget()
                else:
                    button.configure(text=tr("tcp_stream_jump_frame", frame=str(frame)), command=lambda f=frame: jump(f))
                    button.pack(side=tk.RIGHT, padx=(5, 0))

        table.bind("<<TreeviewSelect>>", update)
        if result.spans:
            table.focus("0")
            table.selection_set("0")
        update()
