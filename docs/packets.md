# Offline packet metadata

The Packet captures window imports local PCAP and PCAPNG files into the open WireSift project. Import runs on a separate thread and adds the source, interface and packet rows in one transaction. Reading the packet browser can continue during import. Closing the workspace cancels work in progress. Malformed files or limits roll back the source and all of its rows.

The parser supports both byte orders and microsecond or nanosecond legacy PCAP. PCAPNG import retains section and interface boundaries, interface timestamp conversion, packet flags and drop counters supplied by the file. The packet view decodes supported Ethernet, loopback, Linux cooked and raw IP link types and IPv4/IPv6 TCP headers. Unsupported or incomplete data keeps its recorded timing and length fields when available. It labels the decode issue independently from reported drop counts.

A project stores packet metadata only. The source basename, SHA-256 digest and offsets let WireSift verify the original input. Captured payload, embedded secrets, the absolute input path and arbitrary capture option text stay outside the project. TCP sequence, acknowledgment and flags are recorded observations.

## Observed TCP endpoint pairs

Select a decoded TCP frame and choose **Show TCP pair**. The browser matches the exact addresses and ports in either direction within the same import, section and interface. Frame numbers retain capture-file order. Use **Clear TCP pair** or Escape to restore the prior filter, page and selection. WireSift displays the pair scope separately from the capture's inbound or outbound labels. [TCP specification](https://www.rfc-editor.org/rfc/rfc9293.html) · [PCAPNG interface scope](https://datatracker.ietf.org/doc/draft-ietf-opsawg-pcapng/)

The page totals describe observed packets and captured TCP payload sizes. They include repeated observations. A pair of endpoints can recur across several TCP connections. Capture-reported drops apply to their observation interface, and the details distinguish frame lengths, TCP payload lengths declared by the packet headers, and how many of those bytes were captured.

## Archived TCP reconstruction

Select a decoded TCP frame and choose **Reconstruct stream…** or press Return. Choose the original source or a byte-identical copy. WireSift reparses the source on a background thread, matches the recorded import digest and keeps the original section and interface. The current Rust module assembles payload within each direction. On Linux, install the matching [Rust capture add-on](distribution.md#installed-encrypted-rust-capture). The packet metadata browser remains available with any development package.

A supported, observed opening handshake establishes separate sequence origins. With an incomplete opening, the view is limited to evidence in the selected frame when its sequence data is usable. Ambiguous connection assignments stop reconstruction. Use the scope and frame range at the top of the result to identify the observation. This view describes archived bytes, capture gaps and observed TCP events. Successful delivery and the cause of an unobserved range remain unknown. [TCP sequence space and connection state](https://www.rfc-editor.org/rfc/rfc9293.html#section-3.4)

The ranges distinguish observed bytes, absent observations, declared payload truncated by capture, and discrepancies between overlapping byte observations. Identical repeated bytes retain the first recorded witness. Conflicts show both source frames and omit a chosen byte value. Each direction has its own observed FIN state. A reset is shown separately, and diagnostic reset payload stays outside the stream.

Select a range to view its captured hex bytes. The view identifies the bounded display separately from the observed extent and limits the hex preview of each range to 4,096 bytes. **Open frame** returns to the cited packet, including packets on an older page. Escape from the pair view restores the prior search and selection. Reopen or cancel the reconstruction without changing the saved project. Run `python3 -m tests.gui_tcp_stream_smoke` with the native extension built to verify the two-process fixture.

Schema 6 adds an index for finding both directions. Opening a schema 5 project creates the index in the project migration transaction. Use a schema 6-capable build to reopen upgraded files, including encrypted projects. A local development measurement fetched the actual archive page for three matching frames among one million synthetic TCP records. The median of seven warm requests was about 163 ms before creating the index and 0.054 ms afterward. First reopen and migration took about 0.47 s and allocated about 42.4 MiB for the index. This measurement covers a sparse database query on one Apple Silicon machine.

The parser caps the input at 1 GiB, each block at 16 MiB and each captured packet at 1 MiB, and total records across interfaces, packets and auxiliary blocks. See [the parser](../wiresift/pcap.py) for exact configured ceilings and [the Linux smoke](../tests/gui_packet_smoke.py) for the import, cancel and reopen flow. Formats are described by the [PCAPNG specification](https://datatracker.ietf.org/doc/draft-ietf-opsawg-pcapng/) and [PCAP specification](https://datatracker.ietf.org/doc/draft-ietf-opsawg-pcap/).
