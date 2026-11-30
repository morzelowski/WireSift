# HTTP loopback benchmark

The Linux baseline measures the current capture-enabled HTTP/1.1 prototype against a direct connection to the same synthetic loopback origin. The [versioned harness](../benchmarks/run.py) records client errors and reconciles successful request IDs with the committed project rows. Burp Suite Professional was unavailable in this environment. A comparison against Burp and claims of a performance advantage remain unverified.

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
| Eight-hour soak at 100 transactions/s, p95 total RSS ≤ 384 MiB and ≤ 32 MiB growth between hours two and eight | Pending. The sample covers 20 seconds of engine RSS. |
| Zero missing exchanges in the normal soak and accounted loss under overload | Pending. The baseline uses matched fixture IDs for loss measurement, with combined skip counters. |
| Million-row search and timed UI workflows | Pending. |
| Burp comparison, TCP throughput, macOS and Windows | Pending matched comparative and platform runs. |
