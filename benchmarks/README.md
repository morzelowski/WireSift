# HTTP loopback benchmark

Run from the WireSift repository root with Python 3.12 or later.

```sh
python -m benchmarks.run --profile smoke
python -m benchmarks.run --profile baseline > benchmark-baseline.json
```

The harness opens a synthetic IPv4 loopback origin on an ephemeral port. It creates a new SQLite project and starts the production capture session in a dedicated process for each proxied trial. The trial project is removed after verification. Use `--scratch DIRECTORY` to choose another local filesystem for those disposable projects. The harness writes JSON to stdout.

After [building the native extension](../engine/README.md), pass `--http-engine rust` to measure the Rust listener with the same project writer and fixture. The report names the chosen engine and records the native module digest when it is present.

The versioned fixture uses HTTP/1.1 POSTs and verifies status, an echoed per-request identifier and every response byte. Both modes use a new connection per request to match the current proxy. Latency uses an open-loop 250 requests/s schedule and measures from the intended client send time to the complete response. A bounded client queue counts refused admissions explicitly. Throughput uses 32 closed-loop clients with 64 KiB responses. It measures successful response payload bytes over the actual interval, including time for in-flight requests to finish. Both modes report errors separately, including operating-system error symbols when available. The proxy uses its production 16 worker limit, 16 KiB preview, 128-record capture queue and SQLite WAL with full synchronization.

The baseline profile uses three alternating direct/proxy pairs, a 2-second warm-up plus 8 measured seconds for latency, and a 1-second warm-up plus 5 measured seconds for throughput. Its engine RSS sample uses 100 requests/s with a 2-second warm-up and 20 measured seconds. RSS uses Linux `/proc` or macOS `ps` at 1 Hz. It excludes the origin, client driver, operating system cache and desktop process.

The extended profile lengthens the latency script to the specified release timing and keeps the same fresh-connection transport. See the [registered candidate criteria](../docs/research.md#candidate-benchmarks-and-release-thresholds) for the connection reuse, long soak, memory, search and UI requirements. For each completed trial the JSON records warm-up and measured counts, successful latency percentiles and buckets, capture counters, missing or duplicate persisted IDs, and the environment. The [Linux results](../docs/benchmark-results.md) describe the first baseline.

## Desktop history search during capture

```sh
python -m benchmarks.history --profile smoke --http-engine rust
python -m benchmarks.history --profile million --http-engine rust > history-million.json
```

Run from a graphical session or use `xvfb-run -a` on Linux. The harness writes a disposable project through the ordinary project API, opens the established Tk workspace and starts 100 synthetic loopback requests per second. It searches for two known exchanges near the oldest end, first by keyword and then with the 5xx status filter. The million-row profile records the first query and twenty warm repetitions per mode. It verifies the returned status, selects the row with Enter and reconciles every successfully completed capture. Use `--scratch` to choose the filesystem for the disposable project.

The report includes the entry update through Tk's idle queue, first matching widget row, and selected row. Display presentation requires separate instrumentation. The first keyword query starts after opening the seeded project. Activating 5xx filters the previous term before the first timed query in that mode. The OS page cache is left alone. [Measured results](../docs/benchmark-results.md#million-row-history-search-during-capture)

## Desktop memory and capture soak

The soak command opens a mapped WireSift workspace and uses its normal Start and Stop Capture actions. The project is plaintext and disposable. The app process includes the capture engine and SQLite writer. A separate supervisor runs the loopback origin, sends the requests, samples memory and reconciles the saved rows. Its memory and the X server are outside the app sample. The harness uses the selected production capture engine and its normal preview policy.

```sh
python -m benchmarks.soak --profile pilot --pilot-seconds 10 --http-engine rust
python -m benchmarks.soak --profile release --http-engine rust --scratch /path/to/scratch > desktop-soak.json
```

On Linux without a desktop session, prefix the command with `xvfb-run -a`. Build the native extension before selecting Rust. The release profile schedules 2,880,000 synthetic HTTP/1.1 POSTs over eight hours at 100 transactions per second. It uses the same 1 KiB request and 16 KiB response as the baseline memory trial and a fresh connection for each request. Scheduling starts when the desktop listener is ready. The driver caps pending work, counts elapsed slots it missed, and drains in-flight requests before stopping capture. It does not send missed slots in a catch-up burst.

Fixture bodies total 46.7 GiB for the release profile. SQLite pages and the WAL also use the scratch volume. The preflight checks available space for the fixture bodies, and the sampler stops the load if the free space falls below 256 MiB at a minute boundary. The supervisor owns the project, preferences and diagnostics in one temporary directory and removes it after reconciliation. Progress goes to stderr each minute and the final aggregate report goes to stdout. Ctrl+C stops the load, drains capture and reports the partial trial.

Memory is sampled once per second using `VmRSS` on Linux, `ps` RSS on macOS and the process working set on Windows. The report includes workload start and end in UTC, monotonic sample times, missing slots, and nearest-rank p95 for the run, hour two and hour eight. The growth measure is the difference between the two hourly p95 values. A release reading requires all scheduled samples for the corresponding window. The release thresholds are 384 MiB p95 and at most 32 MiB growth. The saved-project read uses a bounded fixture ID ledger to count missing, duplicate, extra and unrecognized records. A successful release command requires all three criteria to pass, including the scheduled exchanges without client or capture loss. Pilots verify the harness and leave all release criteria unevaluated. [Registered criteria](../docs/research.md#candidate-benchmarks-and-release-thresholds) · [Windows memory counters](https://learn.microsoft.com/en-us/windows/win32/api/psapi/nf-psapi-getprocessmemoryinfo)
