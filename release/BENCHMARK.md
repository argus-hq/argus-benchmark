# The v10 benchmark, for the first stage

Written 2026-11-29 · `scripts/bench_release.py`

This is the WAF ML Engine's evaluation suite, released so the first stage can read its own model on the same sets and get the same aggregates the engine's scoreboard reports ([README.md](README.md), [../v9/research/scoreboard-bars.md](../v9/research/scoreboard-bars.md)). The engine is this repo's transformer, the heavy second stage. The first stage is a separate project and a separate model, and nothing here needs our code or our models to run it: every set is plain HTTP requests with stable ids, your model writes one decision per id, and the scorer reads those back.

## The rule that matters most

**Everything in this export is evaluation data. Never train on it**, never fit a threshold, a calibration or a generator on it, and never pick a model by it more often than its budget allows. A model that has seen one of these sets has no reading on it anymore, and neither do we once that model is compared against ours.

- **The WCP's held-out half** is read only for a milestone look: at most 3 per milestone, each written down before it is read. The export never writes a held-out key. Every answerable WCP request whose key is not in `wcp_diag_keys.parquet` is held-out.
- **crawl3-check** has a 16-look budget, and that budget is the engine's own. Keep your own look log for it, one look per model version, aggregates only. Do not open it to see which sites or requests your model blocks, because naming the sites is what steers data.
- **The placed twin** (`placed-twin`) is built from our own data and is the one set a speed device may be tuned against. The WCP-built `placed-eval` is evaluation only.

## Files

`export` writes these into one folder, with `manifest.json` naming each file's sha256, row count, columns and what it holds.

| file | rows | what it is | the aggregate |
|---|---|---|---|
| `crawl3-check.parquet` | 124,984 | benign requests from 446 sites no model was calibrated on: the held-back quarter of the third crawl, frozen 2026-11-29 08:38 before any model read it | request FPR with a site-redrawn 95% interval, sites with a block and their share, the worst site's rate |
| `gate.parquet` | 10,538 | the gate pack: 8,760 benign and 1,778 attack fields, each the request a client sends carrying that one value | benign field FPR, attack recall, both with Wilson intervals, by group, family and location |
| `placed-eval.parquet` | 23,894 | WCP diagnosis-half attack payloads placed into diagnosis-half WCP browsing requests at seven locations, with each payload in its native request and each carrier alone | recall by location and by class, each paired against native |
| `placed-twin.parquet` | 28,729 | the same build from our own data: our test-split attack fields placed into our own crawl requests | the same |
| `wcp_diag_keys.parquet` | 541,434 | keys only: the WCP's answerable diagnosis-half requests | BA, TPR and TNR with intervals, per-class recall |
| `wafbench.md` | | a pointer to WAF-Bench, which is not copied since it ships no licence | detection and false alarms |

16 attack fields of the gate pack have a header value holding a control byte, which no client can send. They are not in the file, and the scorer counts them as missed, as the engine's own gate read does.

## Schema

Every request file has these columns:

- `id`: a string, `<set>:...`, stable across exports of the same sources. Write your decisions against it.
- `method`: a string, such as `GET`.
- `target`: bytes, the path and query as the server reads them off the wire.
- `headers`: a list of `[name, value]` byte pairs in their order on the wire. Host is dropped, because the WCP's client replaces it and the engine never reads it. The one exception is a gate field that is itself a Host header.
- `body`: bytes, empty when there is none.
- `label`: 0 benign, 1 attack.

The grouping columns, which your model should not read:

- `crawl3-check`: `site`.
- `gate`: `pack` (benign or attack), `group` (a benign group or an attack family), `location`, and `mode` for attacks.
- `placed-eval` and `placed-twin`: `role` is `placed`, `native` or `carrier`. A placed row also has `attack_class`, `payload_id`, `location` (query, form, cookie, header, user_agent, json, path) and `carrier_id`. A native row has `attack_class` and `payload_id`, and a carrier row has `carrier_id`. On `placed-eval` the native row is the WCP's own request for the payload. On `placed-twin` it is the payload's value alone at its own location, the same text the placements carry.
- `wcp_diag_keys`: `test_name`, `test_id`, `kind` (browsing or attack), `site`, `session`, `category`, `attack_class`, `payload_key`, `method` and `label`. `test_id` is the 1-based row in `results/datasets/<Legitimate|Malicious>/<test_name>.json` of [open-appsec's waf-comparison-project](https://github.com/openappsec/waf-comparison-project), at the commit the manifest names. Fetch the WCP from there, send each request as its client does, and keep only these keys.

Every request was cut again by the engine from what was written. A crawl3-check request and an own-crawl carrier read exactly as their source did, and a placement holds every record the engine's placed read scored for it. A handful of placements could not be written that way (14 on `placed-eval` and 11 on `placed-twin`, all path placements after an empty segment). The manifest counts them, and they are in neither the file nor the score.

## How to run it

1. **Export**, from an engine checkout with the data, or take the released folder as it is:

   ```
   python scripts/bench_release.py export --out bench --datasets ~/projects/security/waf-comparison-project/results/datasets
   ```

2. **Run your model** on every request of the sets you want read, and write one decisions file, parquet or csv, with columns:
   - `id`, from the set files, plus `wcp:<test_name>:<test_id>` for the WCP and `wafbench:<n>` for WAF-Bench, where n is the 0-based line among the file's non-empty lines;
   - `blocked`, true or false at your model's shipped decision, with its threshold set on your own calibration data;
   - `score`, optional.

   A set is scored when the file holds any of its ids, and refused unless it holds all of them. An id of no set is refused.

3. **Score**:

   ```
   python scripts/bench_release.py score --decisions decisions.parquet --sets bench --wafbench path/to/WAF-Bench/test.jsonl
   ```

   It checks every set file against the manifest's sha256, prints the aggregates and writes them to `decisions.score.json`. The placed sets are read with the engine's own seeds, so a reading of the same decisions gives the same intervals.

## The training data

The training data is a separate part of the release, uploaded from the desktop. It is never mixed with the files above:

- `dataset_v9_r6m.parquet` and `report_v9_r6m.json`: the engine's current training set and its build report;
- the mined hard negatives, `round2.parquet` and `round3.parquet`;
- the crawl-only request calibration files: `calib_requests.parquet` (the crawl and the Bamberg rows), `calib_requests_extra.parquet`, `calib_requests_crawl2.parquet`, `calib_requests_rest_record.parquet` and `calib3_requests_record.parquet`.

The user's own browsing recordings (`data/own_browsing`) are never released.

## Attribution

- The Bamberg rows in `calib_requests.parquet` come from the Bamberg web-request dataset, Zenodo record [3930471](https://zenodo.org/records/3930471), under CC-BY-4.0.
- The WCP is open-appsec's waf-comparison-project, under Apache-2.0. `wcp_diag_keys.parquet` holds its diagnosis-half keys, and `placed-eval.parquet` carries diagnosis-half attack payloads and browsing requests from it, placed as described above. No held-out row is in either.
- WAF-Bench is the Hugging Face dataset `netgoat-ai/WAF-Bench`. It is read from your own copy.
