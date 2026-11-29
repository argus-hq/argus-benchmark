# Argus Benchmark — WAF HTTP Evaluation Suite

A standardized, wire-faithful HTTP evaluation suite for benchmarking **any** Web Application Firewall (WAF), reverse proxy, or HTTP security engine—whether rule-based, ML-based, or hardware-accelerated.

Every evaluation set consists of plain HTTP requests with stable IDs. You can benchmark any WAF in two ways:
1. **Live HTTP Replay (`run_benchmark.py --target http://<ip>:<port>`)** — sends wire-exact HTTP/1.1 requests over the network to your WAF endpoint, detects block/allow responses, records latency, and prints a full WCP-style scorecard.
2. **Offline Scoring (`run_benchmark.py --score-only decisions.parquet`)** — evaluates precomputed `id, blocked` decisions exported by any model or engine.

---

## Evaluation Discipline (Read First)

**All evaluation sets in `release/` are strictly for evaluation. Never train on them**, never tune thresholds or calibration on them, and never inspect individual false-positive rows on held-out crawl sets:

- **`crawl3-check.parquet`** has a **16-look budget**. Report aggregates only (request FPR, site-bootstrapped 95% CI, share of sites with a block, worst site rate) and never inspect which specific sites or requests were blocked. `run_benchmark.py` skips `crawl3-check` by default unless explicitly passed in `--sets`, and automatically logs each look to `crawl3_look_log.txt`.
- **`placed-twin.parquet`** is the only request set intended for tuning/ablation. **`placed-eval.parquet`** and **`gate.parquet`** are evaluation-only.
- **`wcp_diag_keys.parquet`** contains diagnosis-half keys only for open-appsec's [waf-comparison-project](https://github.com/openappsec/waf-comparison-project); held-out WCP keys are never included and should be read at most 3 times per milestone.

---

## Datasets (`release/`)

| File | Rows | Role | Primary Aggregates |
| :--- | ---: | :--- | :--- |
| `gate.parquet` | 10,538 | **Eval only** — 8,760 benign + 1,778 attack single-field requests | Attack recall & benign FPR (95% Wilson CIs), breakdown by location & family *(16 unsendable control-byte attack fields are omitted from the file and counted as missed on full runs)* |
| `placed-eval.parquet` | 23,894 | **Eval only** — WCP diagnosis-half attack payloads placed into browsing carriers across 7 locations (+ native & carrier controls) | Placed vs. native recall by location & attack class, carrier FPR |
| `placed-twin.parquet` | 28,729 | **Tunable twin** — same placement structure built from independent crawl + attack data | Same paired placed/native & carrier metrics |
| `crawl3-check.parquet` | 124,984 | **Eval only (16-look budget)** — benign requests across 446 unseen sites | Request FPR (site-bootstrapped 95% CI), sites with ≥1 block, worst-site FPR |
| `wcp_diag_keys.parquet` | 541,434 | **Eval only** — WCP diagnosis-half request keys | Balanced Accuracy, TPR, TNR, per-class recall |
| `calib_requests*.parquet` | 3 files | **Calibration only** — benign crawl + Bamberg requests for threshold calibration | Used strictly for fitting operating thresholds |
| `wafbench.md` | — | Pointer to Hugging Face `netgoat-ai/WAF-Bench` (`test.jsonl`, 77 rows) | Detection & false alarms |

Verify file integrity at any time against `release/SHA256SUMS-eval` and `release/manifest.json`.

---

## Quick Start: Live HTTP Benchmark Against Any WAF

### 1. (Optional) Start a Dummy Upstream Backend
If your WAF runs as a reverse proxy and needs a fast `200 OK` upstream:
```bash
python dummy_backend.py --host 127.0.0.1 --port 8080
```
*(You can also pass `--mock-waf` to start a toy regex `403` blocker for sanity-checking the harness itself.)*

### 2. Run the Benchmark Against Your WAF IP/Port
```bash
# Default evaluation (gate + placed-eval):
python run_benchmark.py --target http://127.0.0.1:18087

# Select specific sets (e.g., tunable placed-twin, or include crawl3-check):
python run_benchmark.py --target http://127.0.0.1:18087 --sets gate placed-eval placed-twin

# Quick smoke test (500 requests per set):
python run_benchmark.py --target http://127.0.0.1:18087 --sets gate --limit 500
```

### Block Detection Options
`run_benchmark.py` uses raw HTTP/1.1 keep-alive sockets so targets and headers are sent **wire-exact** (without client URL normalization or re-encoding). Configure how your WAF signals a block:

- `--block-codes 403,406,429` — HTTP status codes counted as blocked (default: `403,406,429`)
- `--block-header X-Event-ID` — count response as blocked if a given header is present (repeatable)
- `--block-body-regex "Access Denied"` — regex matched against response body (for WAFs that return `200` with a block page)
- `--treat-reset-as-block` — count TCP connection resets (`RST`) as blocked
- `--workers 16` — concurrent keep-alive worker threads (default: `16`)
- `--host-header example.com` — default `Host` header when a request does not explicitly carry one

### Output Files
Each run writes:
- `results/decisions_<timestamp>.parquet` — per-request `id`, `blocked`, `status_code`, `latency_ms`, `error`
- `results/decisions_<timestamp>.score.json` — full machine-readable scorecard (overall metrics, CIs, location/class breakdowns, latency `p50`/`p95`/`p99`)

---

## Offline Scoring (Precomputed Decisions)

Any engine can bypass HTTP replay by writing a `.parquet` or `.csv` file with columns:
- `id`: exact request ID from the dataset (`<set>:...`)
- `blocked`: boolean (`true` / `false`) at the model's calibrated decision threshold
- `latency_ms` *(optional)*

Score it with:
```bash
python run_benchmark.py --score-only results/decisions.parquet
```

---

## Request Wire Schema

Every request parquet (`gate`, `placed-eval`, `placed-twin`, `crawl3-check`) contains:
- `id` (`string`): stable unique identifier (`<set>:...`)
- `method` (`string`): HTTP method (`GET`, `POST`, `DELETE`, …)
- `target` (`bytes`): raw request target (path + query) as read off the wire
- `headers` (`list<[bytes, bytes]>`): ordered `[name, value]` wire header pairs (`Host` is omitted except when the tested field itself is a `Host` header)
- `body` (`bytes`): raw request body (empty bytes when absent)
- `label` (`int8`): `0` = benign, `1` = attack

---

## Attribution
- **Bamberg** rows in `calib_requests.parquet`: Bamberg web-request dataset (Zenodo [3930471](https://zenodo.org/records/3930471), CC-BY-4.0).
- **WCP** keys and placements (`wcp_diag_keys.parquet`, `placed-eval.parquet`): open-appsec's [waf-comparison-project](https://github.com/openappsec/waf-comparison-project) (Apache-2.0, diagnosis half only).
- **WAF-Bench**: Hugging Face `netgoat-ai/WAF-Bench` (fetched separately).
