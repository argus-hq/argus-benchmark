# argus-benchmark

High-throughput, wire-faithful HTTP evaluation suite and live WAF replay runner (pure Go + legacy Python fallback) for benchmarking any Web Application Firewall, reverse proxy, or HTTP security engine.

See **[BENCHMARK.md](BENCHMARK.md)** for full dataset documentation, evaluation rules, look budgets, wire schema, and scoring details.

## Quick Start (Go — Recommended)

Requires Go 1.24+ (zero CGO, pure Go Parquet reader/writer).

```bash
# 1. Build the Go replay runner and dummy backend
go build -o bin/argus-bench ./cmd/argus-bench
go build -o bin/dummy-backend ./cmd/dummy-backend

# 2. Download the benchmark parquet datasets into release/
gh release download v10-2026-11-29 --repo argus-hq/argus-benchmark -D release

# 3. (Optional) Start a high-throughput 200 OK dummy upstream for reverse-proxy WAFs
./bin/dummy-backend --host 127.0.0.1 --port 8080

# 4. Run the multithreaded live HTTP benchmark against any WAF IP/port
./bin/argus-bench --target http://127.0.0.1:18087 --workers 32 --live-addr 127.0.0.1:19090
```

## Mid-Run Live Result Inspection

While `argus-bench` is running, you can inspect live TPR, TNR, FPR, Balanced Accuracy, F1, latency (`p50`/`p95`/`p99`), req/s, ETA, and error counts without interrupting the benchmark:

- **Terminal**: prints live per-dataset metrics every `--progress-interval` seconds (default `2s`).
- **HTTP Status API**: `curl http://127.0.0.1:19090/status` (JSON) or `curl http://127.0.0.1:19090/` (plain-text summary). Use `--live-addr 127.0.0.1:0` (default) for an automatic free port or `--live-addr off` to disable.
- **Atomic Live File**: `<out>.live.json` is atomically updated every `--progress-interval` seconds.
- **Graceful `Ctrl-C`**: saves all decisions collected so far and prints + writes a partial scorecard JSON.

## Offline Scoring

Score any precomputed `decisions.parquet` or `decisions.csv` (`id, blocked`):

```bash
./bin/argus-bench --score-only results/decisions.parquet
```

## Legacy Python Runner

The original Python scripts (`run_benchmark.py` and `dummy_backend.py`) remain available as a fallback:

```bash
pip install -r requirements.txt
python run_benchmark.py --target http://127.0.0.1:18087
```
