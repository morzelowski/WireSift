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
