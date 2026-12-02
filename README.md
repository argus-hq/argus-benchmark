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

## Live Web Dashboard & Mid-Run Inspection

`argus-bench` includes an embedded real-time Web Dashboard (zero external CDN dependencies) served on `--live-addr` (default `http://127.0.0.1:19090/`):

- **Web Dashboard (`GET /`)**: Live progress bar, req/s & Balanced Accuracy sparkline, TPR/TNR/FPR/BalAcc/F1 KPIs, p50/p95/p99 latency, per-location breakdown, and a **Saved Runs** tab comparing all `results/*.score.json` runs.
- **Keep Dashboard Open After Run**: add `--hold-ui` so the browser UI stays live after completion until `Ctrl-C`.
- **Standalone Dashboard Server**:
  ```bash
  ./bin/argus-bench --dashboard-only --live-addr 127.0.0.1:19090 --results-dir results
  ```
- **JSON API & Atomic File**: `GET /status` (live mid-run JSON), `GET /api/runs` (saved scorecards), and `<out>.live.json` updated every `--progress-interval` (default `2s`).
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
