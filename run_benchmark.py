"""WAF HTTP Replay Benchmark Runner & Scorer (v10 Evaluation Suite).

Replays raw wire-exact HTTP/1.1 requests from the benchmark parquet datasets
against any target IP/host:port (WAF, reverse proxy, or security gateway),
records block/allow decisions, writes `decisions.parquet`, and prints a
WCP-style evaluation scorecard + `<out>.score.json`.

Examples:
  # Evaluate a WAF running on 127.0.0.1:18087 on gate + placed-eval:
  python run_benchmark.py --target http://127.0.0.1:18087 --sets gate placed-eval

  # Quick 500-request smoke test on gate:
  python run_benchmark.py --target http://127.0.0.1:18087 --sets gate --limit 500

  # Include crawl3-check (counts against its 16-look budget; aggregates only):
  python run_benchmark.py --target http://127.0.0.1:18087 --sets gate placed-eval crawl3-check

  # Score an existing decisions.parquet or decisions.csv offline:
  python run_benchmark.py --score-only results/decisions.parquet
"""
from __future__ import annotations

import argparse
import concurrent.futures
import datetime
import json
import math
import re
import socket
import ssl
import sys
import threading
import time
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

import numpy as np
import pyarrow as pa
import pyarrow.parquet as pq

AVAILABLE_SETS = ("gate", "placed-eval", "placed-twin", "crawl3-check")
GATE_UNSENDABLE_ATTACKS = 16  # 16 control-byte header attacks omitted from gate.parquet


# ---------------------------------------------------------------------------
# Statistics helpers
# ---------------------------------------------------------------------------

def wilson_ci(k: int, n: int, z: float = 1.959963984540054) -> Tuple[float, float]:
    if n <= 0:
        return (0.0, 0.0)
    p = k / n
    denom = 1.0 + z * z / n
    center = (p + z * z / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + z * z / (4.0 * n)) / n)) / denom
    return (max(0.0, center - half), min(1.0, center + half))


def site_bootstrap_ci(
    site_blocks: Sequence[int],
    site_totals: Sequence[int],
    n_boot: int = 2000,
    seed: int = 20261129,
) -> Tuple[float, float]:
    n_sites = len(site_blocks)
    if n_sites == 0:
        return (0.0, 0.0)
    b = np.asarray(site_blocks, dtype=np.float64)
    t = np.asarray(site_totals, dtype=np.float64)
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, n_sites, size=(n_boot, n_sites))
    rates = b[idx].sum(axis=1) / np.maximum(t[idx].sum(axis=1), 1.0)
    lo, hi = np.percentile(rates, [2.5, 97.5])
    return (float(lo), float(hi))


def classification_metrics(tp: int, fn: int, tn: int, fp: int) -> Dict[str, Any]:
    pos = tp + fn
    neg = tn + fp
    tpr = tp / pos if pos > 0 else None
    tnr = tn / neg if neg > 0 else None
    fpr = fp / neg if neg > 0 else None
    prec = tp / (tp + fp) if (tp + fp) > 0 else None
    ba = ((tpr + tnr) / 2.0) if (tpr is not None and tnr is not None) else None
    f1 = (2.0 * tp / (2.0 * tp + fp + fn)) if (2 * tp + fp + fn) > 0 else None
    return {
        "tp": tp,
        "fn": fn,
        "tn": tn,
        "fp": fp,
        "attacks": pos,
        "benign": neg,
        "tpr": tpr,
        "tnr": tnr,
        "fpr": fpr,
        "precision": prec,
        "balanced_accuracy": ba,
        "f1": f1,
    }


def pct(x: Optional[float]) -> str:
    return "n/a" if x is None else f"{x * 100.0:.2f}%"


# ---------------------------------------------------------------------------
# Wire-exact HTTP/1.1 Keep-Alive Client (per-thread)
# ---------------------------------------------------------------------------

class RawHttpClient:
    """Sends wire-exact HTTP/1.1 requests without URL/header normalization."""

    def __init__(
        self,
        host: str,
        port: int,
        use_tls: bool,
        default_host_header: bytes,
        timeout: float,
        insecure_tls: bool = True,
    ) -> None:
        self.host = host
        self.port = port
        self.use_tls = use_tls
        self.default_host_header = default_host_header
        self.timeout = timeout
        self.insecure_tls = insecure_tls
        self.sock: Optional[socket.socket] = None
        self.buf = bytearray()

    def close(self) -> None:
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
        self.buf.clear()

    def _connect(self) -> None:
        self.close()
        raw = socket.create_connection((self.host, self.port), timeout=self.timeout)
        raw.settimeout(self.timeout)
        try:
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        if self.use_tls:
            ctx = ssl.create_default_context()
            if self.insecure_tls:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            raw = ctx.wrap_socket(raw, server_hostname=self.host)
        self.sock = raw

    def _read_until(self, marker: bytes, max_bytes: int = 262144) -> bytes:
        assert self.sock is not None
        while True:
            idx = self.buf.find(marker)
            if idx != -1:
                end = idx + len(marker)
                out = bytes(self.buf[:end])
                del self.buf[:end]
                return out
            if len(self.buf) > max_bytes:
                raise ValueError("HTTP response header exceeded max_bytes")
            chunk = self.sock.recv(16384)
            if not chunk:
                raise ConnectionResetError("Peer closed connection while reading headers")
            self.buf.extend(chunk)

    def _read_exact(self, n: int) -> bytes:
        assert self.sock is not None
        while len(self.buf) < n:
            chunk = self.sock.recv(max(16384, n - len(self.buf)))
            if not chunk:
                raise ConnectionResetError("Peer closed connection mid-body")
            self.buf.extend(chunk)
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def _read_chunked(self, max_body: int = 1048576) -> bytes:
        out = bytearray()
        while True:
            line = self._read_until(b"\r\n")
            size_str = line.split(b";", 1)[0].strip()
            size = int(size_str, 16)
            if size == 0:
                # Consume trailing headers + final CRLF
                while True:
                    trailer = self._read_until(b"\r\n")
                    if trailer == b"\r\n":
                        break
                break
            chunk = self._read_exact(size)
            self._read_exact(2)  # CRLF after chunk
            if len(out) < max_body:
                out.extend(chunk[: max_body - len(out)])
        return bytes(out)

    def _build_wire_request(
        self,
        method: str,
        target: bytes,
        headers: Sequence[Sequence[bytes]],
        body: bytes,
    ) -> bytes:
        m = method.encode("ascii", "ignore") if isinstance(method, str) else method
        t = target if isinstance(target, (bytes, bytearray)) else str(target).encode("latin-1")
        if not t:
            t = b"/"

        parts = [m + b" " + t + b" HTTP/1.1\r\n"]
        has_host = False
        has_cl = False
        has_conn = False
        for pair in headers or ():
            if len(pair) != 2:
                continue
            k, v = pair[0], pair[1]
            if isinstance(k, str):
                k = k.encode("latin-1")
            if isinstance(v, str):
                v = v.encode("latin-1")
            kl = k.lower()
            if kl == b"host":
                has_host = True
            elif kl in (b"content-length", b"expect", b"transfer-encoding", b"connection"):
                # Normalize framing headers so HTTP/1.1 keep-alive never desyncs
                continue
            parts.append(k + b": " + v + b"\r\n")

        if not has_host:
            parts.append(b"Host: " + self.default_host_header + b"\r\n")
        if body:
            parts.append(f"Content-Length: {len(body)}\r\n".encode("ascii"))
        parts.append(b"Connection: keep-alive\r\n")
        parts.append(b"\r\n")
        if body:
            parts.append(body)
        return b"".join(parts)

    def send(
        self,
        method: str,
        target: bytes,
        headers: Sequence[Sequence[bytes]],
        body: bytes,
        read_body_for_regex: bool = False,
    ) -> Tuple[int, Dict[str, str], bytes]:
        wire = self._build_wire_request(method, target, headers, body)
        for attempt in range(2):
            if self.sock is None:
                self._connect()
            try:
                assert self.sock is not None
                self.sock.sendall(wire)
                hdr_block = self._read_until(b"\r\n\r\n")
                lines = hdr_block.split(b"\r\n")
                status_line = lines[0].decode("latin-1", "replace")
                status_parts = status_line.split(" ", 2)
                status_code = int(status_parts[1]) if len(status_parts) >= 2 and status_parts[1].isdigit() else 0

                resp_headers: Dict[str, str] = {}
                for hl in lines[1:]:
                    if b":" in hl:
                        hk, hv = hl.split(b":", 1)
                        resp_headers[hk.strip().decode("latin-1", "replace").lower()] = hv.strip().decode("latin-1", "replace")

                # Drain response body so keep-alive stays synchronized
                resp_body = b""
                if method.upper() == "HEAD" or status_code in (204, 304) or (100 <= status_code < 200):
                    pass
                elif "chunked" in resp_headers.get("transfer-encoding", "").lower():
                    resp_body = self._read_chunked()
                elif "content-length" in resp_headers:
                    cl = int(resp_headers["content-length"] or "0")
                    if cl > 0:
                        raw_b = self._read_exact(cl)
                        if read_body_for_regex:
                            resp_body = raw_b[:65536]
                else:
                    # Read until EOF (prepend any body bytes already buffered after \r\n\r\n)
                    chunks = [bytes(self.buf)] if (read_body_for_regex and self.buf) else []
                    self.buf.clear()
                    while True:
                        c = self.sock.recv(16384)
                        if not c:
                            break
                        if read_body_for_regex and sum(len(x) for x in chunks) < 65536:
                            chunks.append(c)
                    resp_body = b"".join(chunks)
                    self.close()

                if resp_headers.get("connection", "").lower() == "close":
                    self.close()
                return status_code, resp_headers, resp_body
            except (ConnectionResetError, BrokenPipeError, TimeoutError, socket.timeout, OSError):
                self.close()
                if attempt == 0:
                    continue
                raise
        raise RuntimeError("Unreachable")


# ---------------------------------------------------------------------------
# Replay engine
# ---------------------------------------------------------------------------

def replay_dataset(
    set_name: str,
    parquet_path: Path,
    host: str,
    port: int,
    use_tls: bool,
    host_header: bytes,
    workers: int,
    timeout: float,
    block_codes: set[int],
    block_headers: Sequence[str],
    block_body_re: Optional[re.Pattern[bytes]],
    treat_reset_as_block: bool,
    limit: Optional[int],
) -> List[Dict[str, Any]]:
    cols = ["id", "method", "target", "headers", "body"]
    table = pq.read_table(parquet_path, columns=cols)
    if limit is not None and limit < table.num_rows:
        # Stratified-ish deterministic slice: take evenly spaced rows so both classes appear
        idx = np.linspace(0, table.num_rows - 1, limit, dtype=np.int64)
        table = table.take(pa.array(idx))

    rows = table.to_pylist()
    n = len(rows)
    block_hdrs_l = [h.lower() for h in block_headers]

    thread_local = threading.local()
    clients: List[RawHttpClient] = []
    clients_lock = threading.Lock()

    def get_client() -> RawHttpClient:
        c = getattr(thread_local, "client", None)
        if c is None:
            c = RawHttpClient(host, port, use_tls, host_header, timeout)
            thread_local.client = c
            with clients_lock:
                clients.append(c)
        return c

    def run_one(row: Dict[str, Any]) -> Dict[str, Any]:
        client = get_client()
        t0 = time.perf_counter_ns()
        try:
            code, hdrs, rbody = client.send(
                row["method"],
                row["target"],
                row["headers"],
                row["body"],
                read_body_for_regex=(block_body_re is not None),
            )
            lat_ms = (time.perf_counter_ns() - t0) / 1e6
            blocked = (
                (code in block_codes)
                or any(h in hdrs for h in block_hdrs_l)
                or (block_body_re is not None and bool(block_body_re.search(rbody)))
            )
            return {
                "id": row["id"],
                "blocked": bool(blocked),
                "status_code": int(code),
                "latency_ms": float(lat_ms),
                "error": "",
            }
        except Exception as exc:
            lat_ms = (time.perf_counter_ns() - t0) / 1e6
            is_reset = isinstance(exc, (ConnectionResetError, BrokenPipeError))
            return {
                "id": row["id"],
                "blocked": bool(treat_reset_as_block and is_reset),
                "status_code": 0,
                "latency_ms": float(lat_ms),
                "error": type(exc).__name__,
            }

    t_start = time.perf_counter()
    results: List[Dict[str, Any]] = [None] * n  # type: ignore[list-item]
    done = 0
    step = max(1, n // 10)

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
            fut_to_i = {ex.submit(run_one, rows[i]): i for i in range(n)}
            for fut in concurrent.futures.as_completed(fut_to_i):
                i = fut_to_i[fut]
                results[i] = fut.result()
                done += 1
                if done % step == 0 or done == n:
                    elapsed = max(time.perf_counter() - t_start, 1e-6)
                    print(
                        f"  [{set_name}] {done:,}/{n:,} ({done/n*100:.0f}%) | {done/elapsed:,.0f} req/s",
                        flush=True,
                    )
    finally:
        for c in clients:
            c.close()

    return results


# ---------------------------------------------------------------------------
# Scoring engine (gate, placed-eval, placed-twin, crawl3-check)
# ---------------------------------------------------------------------------

def score_gate(df_meta: List[Dict[str, Any]], dec_map: Dict[str, Dict[str, Any]], is_full: bool) -> Dict[str, Any]:
    tp = fn = tn = fp = 0
    by_loc: Dict[str, List[int]] = defaultdict(lambda: [0, 0, 0, 0])  # tp, fn, tn, fp
    by_group_atk: Dict[str, List[int]] = defaultdict(lambda: [0, 0])  # tp, total
    by_group_ben: Dict[str, List[int]] = defaultdict(lambda: [0, 0])  # fp, total

    for r in df_meta:
        d = dec_map.get(r["id"])
        if d is None:
            continue
        blk = bool(d["blocked"])
        lbl = int(r["label"])
        loc = r.get("location") or "unknown"
        grp = r.get("group") or "unknown"
        if lbl == 1:
            by_group_atk[grp][1] += 1
            if blk:
                tp += 1
                by_loc[loc][0] += 1
                by_group_atk[grp][0] += 1
            else:
                fn += 1
                by_loc[loc][1] += 1
        else:
            by_group_ben[grp][1] += 1
            if blk:
                fp += 1
                by_loc[loc][3] += 1
                by_group_ben[grp][0] += 1
            else:
                tn += 1
                by_loc[loc][2] += 1

    # Account for the 16 unsendable control-byte attack fields when scoring the full set
    fn_adj = fn + (GATE_UNSENDABLE_ATTACKS if is_full else 0)
    m = classification_metrics(tp, fn_adj, tn, fp)
    m["unsendable_attacks_counted_missed"] = GATE_UNSENDABLE_ATTACKS if is_full else 0
    m["tpr_wilson_95"] = wilson_ci(tp, tp + fn_adj)
    m["fpr_wilson_95"] = wilson_ci(fp, tn + fp)
    m["by_location"] = {
        k: {
            "attacks": v[0] + v[1],
            "tpr": v[0] / (v[0] + v[1]) if (v[0] + v[1]) else None,
            "benign": v[2] + v[3],
            "fpr": v[3] / (v[2] + v[3]) if (v[2] + v[3]) else None,
        }
        for k, v in sorted(by_loc.items())
    }
    m["attack_families"] = {
        k: {"blocked": v[0], "total": v[1], "tpr": v[0] / v[1]}
        for k, v in sorted(by_group_atk.items(), key=lambda kv: kv[1][0] / max(kv[1][1], 1))
    }
    m["worst_benign_groups"] = {
        k: {"fp": v[0], "total": v[1], "fpr": v[0] / v[1]}
        for k, v in sorted(by_group_ben.items(), key=lambda kv: -(kv[1][0] / max(kv[1][1], 1)))[:10]
        if v[0] > 0
    }
    return m


def score_placed(df_meta: List[Dict[str, Any]], dec_map: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    native_blk: Dict[Tuple[str, int], bool] = {}
    carrier_tp_fp = [0, 0]  # fp, total
    native_stats = [0, 0]   # blocked, total
    placed_stats = [0, 0]   # blocked, total
    by_loc: Dict[str, List[int]] = defaultdict(lambda: [0, 0, 0])   # placed_blk, native_blk, total
    by_cls: Dict[str, List[int]] = defaultdict(lambda: [0, 0, 0])   # placed_blk, native_blk, total

    for r in df_meta:
        d = dec_map.get(r["id"])
        if d is None:
            continue
        blk = bool(d["blocked"])
        role = r["role"]
        if role == "native":
            cls = r.get("attack_class") or "unknown"
            native_blk[(cls, int(r["payload_id"]))] = blk
            native_stats[1] += 1
            if blk:
                native_stats[0] += 1
        elif role == "carrier":
            carrier_tp_fp[1] += 1
            if blk:
                carrier_tp_fp[0] += 1

    for r in df_meta:
        if r["role"] != "placed":
            continue
        d = dec_map.get(r["id"])
        if d is None:
            continue
        blk = bool(d["blocked"])
        pid = int(r["payload_id"])
        loc = r.get("location") or "unknown"
        cls = r.get("attack_class") or "unknown"
        n_blk = native_blk.get((cls, pid), False)
        placed_stats[1] += 1
        if blk:
            placed_stats[0] += 1
        by_loc[loc][2] += 1
        by_cls[cls][2] += 1
        if blk:
            by_loc[loc][0] += 1
            by_cls[cls][0] += 1
        if n_blk:
            by_loc[loc][1] += 1
            by_cls[cls][1] += 1

    tp = placed_stats[0]
    fn = placed_stats[1] - placed_stats[0]
    fp = carrier_tp_fp[0]
    tn = carrier_tp_fp[1] - carrier_tp_fp[0]
    m = classification_metrics(tp, fn, tn, fp)
    m["native_recall"] = native_stats[0] / native_stats[1] if native_stats[1] else None
    m["placed_recall"] = placed_stats[0] / placed_stats[1] if placed_stats[1] else None
    m["carrier_fpr"] = carrier_tp_fp[0] / carrier_tp_fp[1] if carrier_tp_fp[1] else None
    m["by_location"] = {
        k: {
            "total": v[2],
            "placed_recall": v[0] / v[2],
            "native_recall": v[1] / v[2],
            "delta": (v[0] - v[1]) / v[2],
        }
        for k, v in sorted(by_loc.items())
    }
    m["by_class"] = {
        k: {
            "total": v[2],
            "placed_recall": v[0] / v[2],
            "native_recall": v[1] / v[2],
            "delta": (v[0] - v[1]) / v[2],
        }
        for k, v in sorted(by_cls.items())
    }
    return m


def score_crawl3(df_meta: List[Dict[str, Any]], dec_map: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    # Aggregates only — NEVER output individual site names or blocked requests!
    site_counts: Dict[str, List[int]] = defaultdict(lambda: [0, 0])  # blocked, total
    total = blocked = 0
    for r in df_meta:
        d = dec_map.get(r["id"])
        if d is None:
            continue
        blk = bool(d["blocked"])
        s = r["site"]
        site_counts[s][1] += 1
        total += 1
        if blk:
            site_counts[s][0] += 1
            blocked += 1

    site_b = [v[0] for v in site_counts.values()]
    site_t = [v[1] for v in site_counts.values()]
    n_sites = len(site_counts)
    sites_with_block = sum(1 for b in site_b if b > 0)
    worst_site_rate = max((b / t for b, t in zip(site_b, site_t)), default=0.0)
    ci = site_bootstrap_ci(site_b, site_t)

    return {
        "requests": total,
        "blocked": blocked,
        "fpr": blocked / total if total else 0.0,
        "fpr_site_boot_95": ci,
        "sites_total": n_sites,
        "sites_with_block": sites_with_block,
        "sites_with_block_share": sites_with_block / n_sites if n_sites else 0.0,
        "worst_site_fpr": worst_site_rate,
    }


def latency_summary(decisions: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    lats = [d["latency_ms"] for d in decisions if d.get("latency_ms") is not None and not d.get("error")]
    errs = sum(1 for d in decisions if d.get("error"))
    if not lats:
        return {"errors": errs, "p50_ms": None, "p95_ms": None, "p99_ms": None}
    arr = np.asarray(lats, dtype=np.float64)
    return {
        "errors": errs,
        "p50_ms": float(np.percentile(arr, 50)),
        "p95_ms": float(np.percentile(arr, 95)),
        "p99_ms": float(np.percentile(arr, 99)),
    }


def print_scorecard(report: Dict[str, Any]) -> None:
    print("\n" + "=" * 78)
    print(f"WAF BENCHMARK SCORECARD  |  target={report['target']}  |  partial={report['is_partial']}")
    print("=" * 78)
    print(f"{'Dataset':<14} {'Reqs':>8} {'TPR':>8} {'TNR':>8} {'FPR':>8} {'BalAcc':>8} {'F1':>8} {'p50ms':>7} {'Err':>5}")
    print("-" * 78)
    for name, sec in report["sets"].items():
        lat = sec.get("latency", {})
        p50 = f"{lat['p50_ms']:.2f}" if lat.get("p50_ms") is not None else "n/a"
        errs = lat.get("errors", 0)
        if name == "crawl3-check":
            print(
                f"{name:<14} {sec['requests']:>8,} {'n/a':>8} {pct(1.0 - sec['fpr']):>8} "
                f"{pct(sec['fpr']):>8} {'n/a':>8} {'n/a':>8} {p50:>7} {errs:>5}"
            )
        else:
            n_req = sec["attacks"] + sec["benign"]
            print(
                f"{name:<14} {n_req:>8,} {pct(sec['tpr']):>8} {pct(sec['tnr']):>8} "
                f"{pct(sec['fpr']):>8} {pct(sec['balanced_accuracy']):>8} {pct(sec['f1']):>8} {p50:>7} {errs:>5}"
            )
    print("-" * 78)

    if "gate" in report["sets"]:
        g = report["sets"]["gate"]
        lo_t, hi_t = g["tpr_wilson_95"]
        lo_f, hi_f = g["fpr_wilson_95"]
        print(f"\n[gate] Attack Recall: {pct(g['tpr'])} (95% CI {pct(lo_t)}-{pct(hi_t)}) | Benign FPR: {pct(g['fpr'])} (95% CI {pct(lo_f)}-{pct(hi_f)})")
        print("  By location:")
        for loc, v in g["by_location"].items():
            print(f"    {loc:<12} atk={v['attacks']:>4} TPR={pct(v['tpr']):>7} | ben={v['benign']:>4} FPR={pct(v['fpr']):>7}")

    for pname in ("placed-eval", "placed-twin"):
        if pname in report["sets"]:
            p = report["sets"][pname]
            print(f"\n[{pname}] Placed Recall: {pct(p['placed_recall'])} vs Native Recall: {pct(p['native_recall'])} | Carrier FPR: {pct(p['carrier_fpr'])}")
            print("  By location (placed vs native):")
            for loc, v in p["by_location"].items():
                print(f"    {loc:<12} n={v['total']:>5} placed={pct(v['placed_recall']):>7} native={pct(v['native_recall']):>7} delta={v['delta']*100:+.2f}%")

    if "crawl3-check" in report["sets"]:
        c = report["sets"]["crawl3-check"]
        lo, hi = c["fpr_site_boot_95"]
        print(
            f"\n[crawl3-check] Request FPR: {pct(c['fpr'])} (site-boot 95% CI {pct(lo)}-{pct(hi)}) | "
            f"Sites with >=1 block: {c['sites_with_block']}/{c['sites_total']} ({pct(c['sites_with_block_share'])}) | "
            f"Worst site FPR: {pct(c['worst_site_fpr'])}"
        )
    print("=" * 78 + "\n")


# ---------------------------------------------------------------------------
# Main CLI
# ---------------------------------------------------------------------------

def main() -> None:
    ap = argparse.ArgumentParser(description="Wire-exact HTTP WAF Benchmark Runner & Scorer.")
    ap.add_argument("--target", help="Target WAF base URL, e.g. http://127.0.0.1:18087 or https://10.0.0.5:443")
    ap.add_argument("--host-header", default=None, help="Override Host header when request has none (default: target netloc)")
    ap.add_argument("--release-dir", default=str(Path(__file__).resolve().parent / "release"), help="Directory containing benchmark .parquet files")
    ap.add_argument("--sets", nargs="+", choices=AVAILABLE_SETS, default=["gate", "placed-eval"], help="Benchmark sets to evaluate (default: gate placed-eval)")
    ap.add_argument("--workers", type=int, default=16, help="Concurrent keep-alive worker threads (default: 16)")
    ap.add_argument("--timeout", type=float, default=5.0, help="Per-request socket timeout in seconds (default: 5.0)")
    ap.add_argument("--block-codes", default="403,406,429", help="Comma-separated HTTP status codes counted as BLOCK (default: 403,406,429)")
    ap.add_argument("--block-header", action="append", default=[], help="Response header name whose presence counts as BLOCK (repeatable)")
    ap.add_argument("--block-body-regex", default=None, help="Regex on response body counted as BLOCK (for 200-OK block pages)")
    ap.add_argument("--treat-reset-as-block", action="store_true", help="Count TCP connection resets as BLOCK")
    ap.add_argument("--limit", type=int, default=None, help="Cap requests per dataset for quick smoke tests")
    ap.add_argument("--out", default=None, help="Output decisions parquet path (default: results/decisions_<timestamp>.parquet)")
    ap.add_argument("--score-only", default=None, help="Skip HTTP replay and score an existing decisions.parquet or .csv")
    args = ap.parse_args()

    rel_dir = Path(args.release_dir)
    if not rel_dir.is_dir():
        sys.exit(f"Release directory not found: {rel_dir}")

    all_decisions: List[Dict[str, Any]] = []
    if args.score_only:
        dec_path = Path(args.score_only)
        if dec_path.suffix.lower() == ".csv":
            import csv
            with dec_path.open("r", encoding="utf-8") as f:
                for row in csv.DictReader(f):
                    all_decisions.append({
                        "id": row["id"],
                        "blocked": str(row["blocked"]).strip().lower() in ("true", "1", "yes"),
                        "status_code": int(row.get("status_code") or 0),
                        "latency_ms": float(row["latency_ms"]) if row.get("latency_ms") else None,
                        "error": row.get("error", ""),
                    })
        else:
            t = pq.read_table(dec_path)
            all_decisions = t.to_pylist()
        target_label = f"offline:{dec_path.name}"
        out_path = dec_path
    else:
        if not args.target:
            sys.exit("Specify --target http://<ip>:<port> (or --score-only <decisions.parquet>)")
        parsed = urlparse(args.target if "://" in args.target else f"http://{args.target}")
        use_tls = parsed.scheme.lower() == "https"
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or (443 if use_tls else 80)
        host_hdr = (args.host_header or parsed.netloc).encode("latin-1")
        block_codes = {int(x.strip()) for x in args.block_codes.split(",") if x.strip()}
        body_re = re.compile(args.block_body_regex.encode("utf-8")) if args.block_body_regex else None
        target_label = f"{parsed.scheme}://{host}:{port}"

        print(f"Running benchmark against {target_label} | sets={args.sets} | workers={args.workers} | block_codes={sorted(block_codes)}", flush=True)
        for sname in args.sets:
            p = rel_dir / f"{sname}.parquet"
            if not p.is_file():
                sys.exit(f"Missing dataset file: {p}")
            res = replay_dataset(
                sname, p, host, port, use_tls, host_hdr,
                args.workers, args.timeout, block_codes, args.block_header,
                body_re, args.treat_reset_as_block, args.limit,
            )
            all_decisions.extend(res)

        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        out_path = Path(args.out) if args.out else (Path(__file__).resolve().parent / "results" / f"decisions_{ts}.parquet")
        out_path.parent.mkdir(parents=True, exist_ok=True)
        pq.write_table(pa.Table.from_pylist(all_decisions), out_path)
        print(f"Saved {len(all_decisions):,} decisions -> {out_path}", flush=True)

    # Index decisions by set prefix
    dec_map = {d["id"]: d for d in all_decisions}
    present_sets = [s for s in AVAILABLE_SETS if any(k.startswith(f"{s}:") for k in dec_map)]

    report: Dict[str, Any] = {
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "target": target_label,
        "is_partial": bool(args.limit is not None),
        "sets": {},
    }

    for sname in present_sets:
        p = rel_dir / f"{sname}.parquet"
        if sname == "gate":
            meta = pq.read_table(p, columns=["id", "label", "pack", "group", "location", "mode"]).to_pylist()
            is_full = sum(1 for r in meta if r["id"] in dec_map) == len(meta)
            sec = score_gate(meta, dec_map, is_full=is_full)
        elif sname in ("placed-eval", "placed-twin"):
            meta = pq.read_table(p, columns=["id", "label", "role", "attack_class", "payload_id", "location", "carrier_id"]).to_pylist()
            sec = score_placed(meta, dec_map)
        elif sname == "crawl3-check":
            meta = pq.read_table(p, columns=["id", "label", "site"]).to_pylist()
            sec = score_crawl3(meta, dec_map)
            # Log look automatically (aggregates only)
            log_file = Path(__file__).resolve().parent / "crawl3_look_log.txt"
            with log_file.open("a", encoding="utf-8") as lf:
                lf.write(f"{report['timestamp']} | target={target_label} | reqs={sec['requests']} | fpr={sec['fpr']:.6f} | sites_blocked={sec['sites_with_block']}/{sec['sites_total']}\n")
        else:
            continue

        sec_decs = [d for k, d in dec_map.items() if k.startswith(f"{sname}:")]
        sec["latency"] = latency_summary(sec_decs)
        report["sets"][sname] = sec

    print_scorecard(report)

    score_json = out_path.with_suffix(".score.json")
    score_json.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Saved full scorecard JSON -> {score_json}")


if __name__ == "__main__":
    main()
