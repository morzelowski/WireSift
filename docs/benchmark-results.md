# HTTP loopback benchmark

The Linux baseline measures the current capture-enabled HTTP/1.1 prototype against a direct connection to the same synthetic loopback origin. The [versioned harness](../benchmarks/run.py) records client errors and reconciles successful request IDs with the committed project rows. A matched run against the licensed desktop comparator and evidence for a performance advantage remain pending.

## Reproduce

From the repository root, run the standard-library harness on a quiet machine with enough local disk space for the disposable projects.

```sh
python -m benchmarks.run --profile smoke
python -m benchmarks.run --profile baseline > benchmark-baseline.json
```

The [fixture and output notes](../benchmarks/README.md) describe all profiles. The [candidate release targets](research.md#candidate-benchmarks-and-release-thresholds) were recorded before the measurement.

## Environment and protocol

The workload is `http-loopback-v1`, JSON schema 1. Each client opened a fresh connection for both modes because the prototype closes each HTTP/1.1 connection after one exchange. Requests were 1 KiB POSTs with unique paths and echoed IDs. The client confirmed each full response. The proxy had 16 workers, a 128-record capture queue, a 16 KiB preview limit, and a production project writer using SQLite WAL with full synchronization. Each proxy trial used a fresh project. The direct baseline went to the same origin without capture and persistence.

The load generator alternated mode order across three pairs for each workload. Latency used 250 scheduled requests/s, a 2-second warm-up, an 8-second measured window and 16 KiB responses. It measures latency from the intended client send through the complete response. The throughput workload used 32 closed-loop clients, a 1-second warm-up, a 5-second measured window and 64 KiB responses. Payload rates use completed response bytes divided by elapsed time, including in-flight drain. Latency percentiles are nearest rank over successful responses. Recorded client failures are separate.

The benchmark used product commit `f82fd4152867414650ab42d0ea743fc37af76863` with an unchanged product tree. The shared Linux executor presented `Linux-6.18.57-x86_64-with-glibc2.41`, 9 logical CPUs on an AMD EPYC 9V74 80-Core Processor, 9.73 GiB reported memory, an ext4 project filesystem, Python 3.12.14 and SQLite 3.53.1. The load generator and fixture origin shared the host with the capture process. Full measurement, warm-up, histogram, error and source fingerprint data are available in the [baseline JSON](../benchmarks/linux-x86_64-baseline-v1.json).

## Latency

| Pair and order | Direct completed / offered | Proxy completed / offered | Direct p50 / p95 / p99, ms | Proxy p50 / p95 / p99, ms | Added p50 / p95 / p99, ms | Proxy persisted / missing |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1. Direct → Proxy | 2,000/2,000 | 2,000/2,000 | 0.747 / 1.133 / 2.679 | 1.154 / 1.538 / 3.521 | +0.407 / +0.405 / +0.842 | 2,000 / 0 |
| 2. Proxy → Direct | 2,000/2,000 | 2,000/2,000 | 0.734 / 2.617 / 30.589 | 1.164 / 1.734 / 3.875 | +0.430 / -0.883 / -26.714 | 2,000 / 0 |
| 3. Direct → Proxy | 2,000/2,000 | 2,000/2,000 | 0.679 / 1.189 / 11.725 | 1.316 / 2.755 / 4.656 | +0.636 / +1.566 / -7.069 | 2,000 / 0 |

Two direct trials had larger tail values than their paired proxy trials. The observed variability includes host and fixture timing, so the short paired differences cannot establish a latency advantage.

## Throughput and retention

| Pair and order | Direct completed / offered | Proxy completed / offered | Direct MiB/s | Proxy MiB/s | Proxy / direct | Proxy persisted / missing | Proxy skipped / failed, including warm-up |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1. Direct → Proxy | 7,454/7,454 | 4,784/4,784 | 92.88 | 50.51 | 54.4% | 2,008 / 2,776 | 3,275 / 0 |
| 2. Proxy → Direct | 7,636/7,636 | 3,636/9,770 | 94.87 | 40.61 | 42.8% | 2,064 / 1,572 | 8,158 / 0 |
| 3. Direct → Proxy | 7,982/7,982 | 4,970/4,970 | 98.95 | 51.64 | 52.2% | 2,159 / 2,811 | 3,272 / 0 |

The proxy forwarded 42.8–54.4% of direct throughput and missed 7,159 of 13,390 successful responses in project history across the three saturated trials. Direct traffic produced zero client errors. Proxied traffic produced `BrokenPipeError` (5,947), `RemoteDisconnected` (187) errors. In the tables, missing counts refer to successful responses with no matching committed row after capture drained. The session skipped counter combines listener admission drops and capture-queue drops, and includes warm-up. The measured rows and session counts cover different intervals.

## Short capture process memory sample

The separate 100 requests/s run used 2 seconds of warm-up and 20 measured seconds. It completed 2,000/2,000 requests and committed 2,000 measured rows. It recorded 0 successful responses without a matching row, 0 duplicate rows and 0 client errors. Engine RSS across 20 samples at 1 Hz was 22.23 MiB minimum, 22.56 MiB p95 and 22.56 MiB peak. This covers the capture process for a short interval. The release requirement also measures the desktop and long-run memory growth.

## Release criteria status

| Candidate target | Baseline result |
| --- | --- |
| Added request latency p50 ≤ 1 ms, p95 ≤ 3 ms, p99 ≤ 8 ms at 250 requests/s | Open. This run used short, fresh-connection trials. The registered fixture requires 60 seconds of warm-up and five minutes of measurement with connection reuse. |
| Sustained throughput ≥ 80% of direct, at 32 clients with comparable capture | Open. See the measured ratios and missing records above. The prototype can forward exchanges without persisting all of them at this load. |
| Eight-hour soak at 100 transactions/s, p95 total RSS ≤ 384 MiB and ≤ 32 MiB growth between hours two and eight | The Ubuntu Rust run passed growth at −13.0 MiB. Six missing samples left the full-run memory criterion unevaluated. [Eight-hour result](#eight-hour-desktop-soak) |
| Zero missing exchanges in the normal soak and accounted loss under overload | Ubuntu Rust persisted every successful exchange in the eight-hour run. The load generator missed 2,427 slots before sending, so strict completeness failed. The overload trial remains open. [Eight-hour result](#eight-hour-desktop-soak) |
| Million-row search and timed UI workflows | An initial established-desktop search run measured warm p95 above the 250 ms candidate bar. Cold-cache, HTML live capture and paired desktop trials remain open. [History search](#million-row-history-search-during-capture) |
| External comparison, TCP throughput, macOS and Windows | Pending matched comparative and platform runs. |

## Recheck with batched HTTP persistence

Product commit `8219ff33c2d9ca85adad4a987ec1f31e7bad373f` commits available HTTP records in transactions of up to 32. It also exposes listener and capture-queue drops separately. The initial benchmark used project schema v2. This recheck used schema v3, which also includes intervening project changes. The HTTP proxy implementation and the benchmark harness are byte-for-byte unchanged. The two runs used the same shared Linux executor, Python and SQLite versions, and ext4 workspace filesystem. The same baseline profile and alternating run order were applied without tuning. The [batched JSON](../benchmarks/linux-x86_64-batched-v1.json) records aggregate measurements, histograms, errors and environment details.

### Latency and retention at 250 requests/s

| Pair | Direct completed / offered | Proxy completed / offered | Direct p50 / p95 / p99, ms | Proxy p50 / p95 / p99, ms | Added p50 / p95 / p99, ms | Proxy persisted / missing |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 2,000/2,000 | 2,000/2,000 | 0.769 / 1.158 / 3.737 | 1.233 / 2.466 / 5.002 | +0.464 / +1.308 / +1.265 | 2,000 / 0 |
| 2 | 2,000/2,000 | 2,000/2,000 | 0.738 / 1.516 / 24.598 | 1.244 / 2.537 / 10.843 | +0.507 / +1.021 / -13.755 | 2,000 / 0 |
| 3 | 2,000/2,000 | 2,000/2,000 | 0.737 / 1.111 / 4.773 | 1.242 / 1.847 / 4.156 | +0.505 / +0.736 / -0.617 | 2,000 / 0 |

### Throughput and retention at 32 clients

| Pair | Original direct / proxy MiB/s | Batched direct / proxy MiB/s | Original proxy / direct | Batched proxy / direct | Original missing | Batched missing | Batched proxy completed / offered |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 92.88 / 50.51 | 99.26 / 27.88 | 54.4% | 28.1% | 2,776 (58.0%) | 0 (0.0%) | 2,236/18,563 |
| 2 | 94.87 / 40.61 | 104.24 / 56.28 | 42.8% | 54.0% | 1,572 (43.2%) | 0 (0.0%) | 5,349/5,352 |
| 3 | 98.95 / 51.64 | 105.80 / 46.24 | 52.2% | 43.7% | 2,811 (56.6%) | 0 (0.0%) | 4,403/10,493 |

The original run missed 7,159 of 13,390 successful responses (53.5%). The batched run missed 0 of 11,988 (0.0%). Each table cell for missing responses divides by successful responses within its own measured period. Batched throughput ranged from 27.88 to 56.28 MiB/s (28.1–54.0% of direct), below the 80% candidate target in all three pairs.

| Pair | Batched listener drops | Batched queue drops | Batched combined failed | Batched client failures in measurement |
| --- | ---: | ---: | ---: | ---: |
| 1 | 16,327 | 0 | 0 | 16,327 |
| 2 | 8 | 0 | 0 | 3 |
| 3 | 6,090 | 0 | 0 | 6,090 |

Server counters include warm-up. The client failure and missing-ID counts cover the measured interval. The queue drops occur after the proxy accepts a connection. Listener drops occur at admission. The combined failed metric includes connection and writer failures. The batched trials recorded 22,420 client failures in the measured throughput windows, with no queue drops. Listener admission and throughput remain the main limits under this load.

### Short memory sample and release impact

The batched engine completed 2,000/2,000 at 100 requests/s and persisted 2,000 measured rows. Across 20 samples in 20 seconds, engine RSS p95 was 22.75 MiB, compared with 22.56 MiB in the original short run. Peak batched engine RSS was 22.75 MiB.

The runs compare two WireSift commits on a shared executor. Host scheduling, short windows and the schema change limit attribution to batching alone. The registered latency scenario requires connection reuse and longer timing. Eight-hour soak, full-app RSS, TCP throughput, macOS and Windows measurements, and a matched external comparison remain pending.

## Bounded listener worker pool

The third run uses `9d0d1009a3c3e3d69d81df0d2f80c41909f654cc` in a clean checkout, with the same baseline profile, fixture and harness hash. The listener reuses 16 workers and admits up to 16 waiting sockets. The production writer still commits up to 32 immediately available records per transaction. See the [fixed-pool JSON](../benchmarks/linux-x86_64-workers-v1.json).

| Pair | Direct MiB/s | Fixed pool MiB/s | Fixed pool / direct | Completed / offered | Successful but missing | Client errors | Listener drops | Save queue drops |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 101.07 | 81.57 | 80.7% | 6,552 / 6,848 | 2,700 | 296 | 323 | 2,974 |
| 2 | 98.08 | 82.53 | 84.2% | 6,627 / 6,909 | 2,836 | 282 | 328 | 3,335 |
| 3 | 102.13 | 76.30 | 74.7% | 6,128 / 6,387 | 2,694 | 259 | 305 | 3,040 |

Compared with the batched-writer run, proxy throughput increased from 27.88–56.28 MiB/s to 76.30–82.53 MiB/s. Measured client errors fell from 22,420 to 837. All 11,988 successful responses in the previous run persisted. In the fixed-pool run, 8,230 of 19,307 successful measured responses missed persistence, with zero duplicates. Listener and queue counters include warm-up.

At 250 requests/s all 6,000 exchanges persisted with zero errors and drops. Added median latency ranged from 0.288 to 0.427 ms, added p95 from 0.126 to 1.195 ms, and paired p99 differences from −11.912 to +2.197 ms. The short 20-second engine RSS p95 and peak were both 23.73 MiB. The comparison uses a shared executor and short windows. The recurring-load target, persistence under saturation, long-running memory and the matched external comparison remain open.

## Coalesced HTTP writes

Run `865eaaf626ed97fcf9e9dc0464abbf371b7c8dd2` repeats the baseline for `9d0d100` on the same Linux executor and ext4 filesystem. It uses a clean detached checkout, the same harness SHA-256, three alternating pairs, and the same fixed worker/admission limits. The newer writer allows up to 3 ms to collect an HTTP batch, up to 32 rows, and uses one SQLite `executemany` call per transaction. Both runs use project schema v3 and SQLite WAL with full synchronization. The [coalesced run JSON](../benchmarks/linux-x86_64-coalesced-v1.json) records the source fingerprints, counts and histograms.

| Pair | Fixed pool direct / proxy MiB/s | Coalesced direct / proxy MiB/s | Coalesced proxy / direct | Coalesced completed / offered | Fixed pool → coalesced missing | Coalesced client errors | Coalesced listener / save queue drops |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 101.07 / 81.57 | 95.44 / 79.98 | 83.8% | 6,421 / 6,628 | 2,700 → 0 | 207 | 265 / 0 |
| 2 | 98.08 / 82.53 | 98.10 / 78.51 | 80.0% | 6,310 / 6,600 | 2,836 → 0 | 290 | 342 / 0 |
| 3 | 102.13 / 76.30 | 104.18 / 80.59 | 77.4% | 6,474 / 6,703 | 2,694 → 0 | 229 | 271 / 0 |

The measured share of successful responses missing from storage moved from 8,230/19,307 (42.6%) to 0/19,205 (0.0%). Client failures moved from 837 to 726. The coalesced run reported 0 duplicate measured rows and 0 writer failures. Drop counters include warm-up, and missing rows use only the measured interval.

At 250 requests/s the coalesced run persisted 6,000 of 6,000 successful responses with 0 client errors. Added p50 ranged +0.417 to +0.488 ms, p95 +0.374 to +1.279 ms, and p99 -11.137 to +0.605 ms. The 20-second engine RSS p95/peak was 24.35/24.36 MiB. The shared executor, fresh connections, short durations and client failures leave the commercial throughput, latency, persistence and soak criteria open. The matched external comparison is pending.

## Short macOS arm64 baseline

The same harness and `baseline` profile ran on an Apple Silicon workstation at `2215849`, with CPython 3.12.10 and SQLite 3.49.1. The [aggregate JSON](../benchmarks/macos-arm64-baseline-v1.json) records the inputs, distributions, and reconciliation. The harness and application source matched the checkpoint. Packaging and documentation work in the checkout was outside the measured path.

At 250 requests/s the app retained all 6,000 completed exchanges with zero client errors. Added paired p50 ranged from +0.101 to +0.365 ms, p95 from −2.250 to +0.490 ms and p99 from −9.801 to +0.547 ms. At 32 clients it retained all 18,321 completed exchanges, with 9,721 client errors and 4.2–52.7% of matched direct throughput. Generic `OSError` accounts for most proxy-path failures and 3,820 failures in two direct trials. The run cannot isolate the cause. The short 100 requests/s trial retained all 2,000 exchanges. The harness records no process RSS samples on this host.

This is a WireSift development baseline. The large spread and error count leave the commercial throughput target open. This run compared WireSift with the direct baseline.

## First Python and Rust comparison

The same Apple Silicon workstation ran the fresh-connection `baseline` profile once per engine at application commit `dbc8a61`. Both runs used CPython 3.12.10, the same harness and writer, and three alternating direct/proxy pairs per workload. Python ran first, followed by Rust after a 30-second pause. Both reports record the exact input settings. The Rust report also records the native extension digest. [Python JSON](../benchmarks/macos-arm64-python-v1.json), [Rust JSON](../benchmarks/macos-arm64-rust-v1.json)

| Measure | Python | Rust |
| --- | ---: | ---: |
| Added p50 at 250 requests/s | 0.347–0.370 ms | 0.141–0.156 ms |
| Added p95 at 250 requests/s | 0.477–0.487 ms | 0.102–0.127 ms |
| Added p99 at 250 requests/s | 0.501–0.567 ms | −0.029–0.118 ms |
| Persisted successful exchanges at 250 requests/s | 6,000 / 6,000 | 6,000 / 6,000 |
| Capture process RSS p95 over 20 seconds | 34.81 MiB | 34.66 MiB |

At 32 clients, Python retained all 19,169 completed exchanges and Rust retained all 27,493. Both configurations had thousands of `EADDRNOTAVAIL` errors in direct and proxied trials. The unstable direct denominators make the saturated ratios unsuitable for ranking the engines. The short fixed-rate trials observed lower added latency for Rust under this fixture. Longer counterbalanced trials, connection reuse, the eight-hour soak, and the matched external comparison remain open.

## Current Apple Silicon baseline

Application commit [`9b6fd68`](https://github.com/morzelowski/WireSift/commit/9b6fd68ec72fe8e31186297eab3d2884b4bff073) ran the same baseline harness on Apple Silicon with CPython 3.12.10 and SQLite 3.49.1. Python ran first, followed by Rust after a 30-second pause. Each engine alternated direct and proxied trials within the profile. The reports contain aggregate measurements, typed client errors, capture counts and the source and harness hashes. The Rust report also identifies the native extension. [Python measurements](../benchmarks/macos-arm64-python-v2.json) · [Rust measurements](../benchmarks/macos-arm64-rust-v2.json)

| Measure | Python | Rust |
| --- | ---: | ---: |
| Added p50 at 250 requests/s | 0.370 to 0.929 ms | 0.143 to 0.161 ms |
| Added p95 at 250 requests/s | 0.653 to 1.272 ms | 0.161 to 0.193 ms |
| Added p99 at 250 requests/s | −6.007 to 1.177 ms | 0.184 to 0.287 ms |
| Persisted successful exchanges at 250 requests/s | 6,000 / 6,000 | 6,000 / 6,000 |
| Capture process RSS p95 over 20 seconds | 37.78 MiB | 37.75 MiB |
| Completed proxied exchanges at 32 clients | 23,038 | 27,174 |
| Proxied client errors at 32 clients | 11,057 | 11,480 |
| Direct client errors at 32 clients | 6,302 | 14,464 |

Both engines retained all completed exchanges at either load. In one saturated Python trial the project contained two rows for requests without recorded client success. The direct and proxied fresh-connection trials reported thousands of `EADDRNOTAVAIL` errors, consistent with ephemeral port pressure. Saturated throughput varied sharply with the direct denominator, so these runs leave the release throughput criterion open. The 20-second RSS sample covers the capture subprocess. The registered eight-hour run still needs total app and engine RSS. The registered latency trial also needs connection reuse.

## Million-row history search during capture

On Apple M5 arm64 with 32 GiB RAM and macOS 27.0.1, the established Aqua Tk workspace at `893f4d8` opened a one-million-row project. The Rust listener captured synthetic loopback traffic at an offered rate of 100 requests per second while the search alternated between two unique terms near the oldest end of history. Each mode recorded one first query and 20 warm queries. The independent Ubuntu soak remained active on the same host. [Reproduction](../benchmarks/README.md#desktop-history-search-during-capture) · [Per-attempt results](../benchmarks/macos-arm64-history-million-v1.json)

| Search mode | First result, ms | Warm p50 result, ms | Warm p95 result, ms | Warm p95 selected result, ms |
| --- | ---: | ---: | ---: | ---: |
| Keyword | 587.5 | 600.2 | 618.6 | 1,116.5 |
| Keyword with 5xx filter | 221.8 | 233.9 | 250.2 | 316.3 |

The Rust listener saved all 2,928 offered exchanges. The driver found zero missing, duplicate or unrecognized captures. The Tk input update through the idle queue took 0.18 ms warm p95 for the keyword alone and 0.12 ms with 5xx. Those measurements cover the widget. The query result timings start when the term is entered and include the normal debounce. Enter triggers another query through the established search action, as reflected in the time to select the result.

Both warm result series exceeded the 250 ms target. Cold-search acceptance requires controlled cache conditions and repeatable first-open trials. The HTML workspace's capture and search behavior, other desktop platforms, and the licensed desktop comparison require separate evidence.

The follow-up uses the same harness and Rust extension. It reuses an applied HTTP history page on Enter when the query and project revision still match. The source checksums in the report identify the measured changes over branch base revision 59c2d6b. [Per-attempt follow-up results](../benchmarks/macos-arm64-history-million-v2.json)

| Search mode | Warm p95 result, ms | Warm p95 selected result, ms | Warm p95 from result to selection, ms |
| --- | ---: | ---: | ---: |
| Keyword | 639.2 | 1,150.0 | 516.8 |
| Keyword with 5xx filter | 209.3 | 326.5 | 117.8 |

The capture saved all 3,061 offered exchanges with zero client errors, missing exchanges, duplicates or unrecognized rows. Ongoing commits invalidate the displayed revision. The rerun showed no improvement in selection timing during active capture. The unfiltered keyword result remained above the 250 ms candidate bar. In a separate local diagnostic with capture stopped, the same Tk widget timing placed the median from result to selection at 233.4 ms before the change and 16.9 ms afterward, with ten warm searches per version. The first result took about 367 ms in both versions.

## Full desktop stability pilot

Harness commit [`0422d9a`](https://github.com/morzelowski/WireSift/commit/0422d9a72aef0b836573279eb7d92f041134c704) opened the regular desktop and drove its capture controls. Each 10-second pilot offered 1,000 loopback exchanges. Each platform and engine combination below completed and persisted every offered exchange, with zero client errors, missing exchanges or duplicate rows. [Harness and reproduction commands](../benchmarks/README.md#desktop-memory-and-capture-soak)

| Desktop runtime | Capture engine | RSS samples | Desktop RSS p95 |
| --- | --- | ---: | ---: |
| macOS arm64 with Aqua Tk | Python | 10/10 | 212.95 MiB |
| macOS arm64 with Aqua Tk | Rust | 10/10 | 212.88 MiB |
| Ubuntu 24.04 amd64 with Xvfb in Docker on Apple Silicon | Rust | 10/10 | 71.11 MiB |

The pilots validate the measurement path. The eight-hour run below used the same archived desktop and native capture mechanism.

## Eight-hour desktop soak

The release profile at `0422d9a` completed 28,800.009 seconds on the monotonic workload clock. Ubuntu 24.04 amd64 ran under Rosetta translation on the Apple Silicon host, within a network-isolated Docker VM. Its Tk window used Xvfb, and the same desktop process ran the Rust capture engine and SQLite writer. Each synthetic HTTP request used a fresh connection, a 1 KiB request body and a 16 KiB response. The run lasted about 19 hours and 13 minutes by UTC timestamps. The reason for the difference between UTC and monotonic elapsed time was unverified. [Reproduction](../benchmarks/README.md#desktop-memory-and-capture-soak) · [Measured data](../benchmarks/linux-x86_64-desktop-soak-v1.json) · [Native package](https://github.com/morzelowski/WireSift/actions/runs/46724084171/artifacts/15529156041)

| Measurement | Result | Acceptance |
| --- | ---: | --- |
| Scheduled slots | 2,880,000 | 100/s for eight measured hours |
| Successful responses and matching saved exchanges | 2,877,573 | Strict completeness failed |
| Successful responses without a matching row, duplicate rows or unrecognized rows | 0 | All successful responses persisted |
| Full-run RSS p95 | 73.51 MiB | Unevaluated with 28,794 of 28,800 samples |
| RSS p95 in hour two and hour eight | 72.66 → 59.65 MiB | Passed growth at −13.01 MiB against a 32 MiB maximum |

The supervisor missed 2,319 schedule slots and 108 worker slots before sending. The listener and capture queues reported zero drops and the writer reported zero failures. The harness exited with status 1 under the strict completeness criterion. The separate overload run, a repeat with a complete sample window and full runs on the other desktop platforms remain open.
