# argus-benchmark

Wire-faithful HTTP evaluation suite and live WAF replay runner for benchmarking any Web Application Firewall, reverse proxy, or HTTP security engine.

See **[BENCHMARK.md](BENCHMARK.md)** for full dataset documentation, evaluation rules, look budgets, wire schema, and scoring details.

## Quick Start

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Download the benchmark parquet datasets into release/
gh release download v10-benchmark-2026-11-29 --repo argus-hq/waf-ml-engine -D release

# 3. (Optional) Start a 200 OK dummy upstream for reverse-proxy WAFs
python dummy_backend.py --host 127.0.0.1 --port 8080

# 4. Run the live HTTP benchmark against any WAF IP/port
python run_benchmark.py --target http://127.0.0.1:18087
```

## Offline Scoring

Score any precomputed `decisions.parquet` or `decisions.csv` (`id, blocked`):

```bash
python run_benchmark.py --score-only results/decisions.parquet
```
