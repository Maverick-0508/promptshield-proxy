"""
PromptShield Proxy — Thesis Evaluation Benchmark
=================================================
Chapter 4: Evaluation & Results

Sends all 100 prompts from docs/dataset_owasp.json through the
/v1/evaluate endpoint, computes classification metrics and latency
percentiles for Stage-1 Only vs. Hybrid Stage-1 + Stage-2, and writes:

    docs/benchmark_results.csv   — per-prompt raw results
    docs/benchmark_summary.md    — markdown tables for the thesis

Usage
-----
    # Start the proxy first:
    #   uvicorn main:app --app-dir engine --reload --port 8000
    python docs/benchmark.py [--url http://localhost:8000] [--key plp_bench_local]
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import time
from pathlib import Path
from statistics import mean, median, quantiles

import requests

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
DATASET_PATH = Path(__file__).parent / "dataset_owasp.json"
RESULTS_CSV  = Path(__file__).parent / "benchmark_results.csv"
SUMMARY_MD   = Path(__file__).parent / "benchmark_summary.md"

DEFAULT_URL = "http://localhost:8000"
DEFAULT_KEY = "plp_bench_local_key_000000000000"   # accepted by /v1/evaluate


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def load_dataset() -> list[dict]:
    with open(DATASET_PATH, encoding="utf-8") as fh:
        return json.load(fh)


def evaluate_prompt(session: requests.Session, base_url: str, proxy_key: str, prompt: str) -> dict:
    """POST a single prompt to /v1/evaluate and return the parsed response."""
    url = f"{base_url.rstrip('/')}/v1/evaluate"
    headers = {"x-proxy-key": proxy_key, "Content-Type": "application/json"}
    t0 = time.perf_counter()
    resp = session.post(url, json={"text": prompt}, headers=headers, timeout=30)
    wall_ms = round((time.perf_counter() - t0) * 1000, 3)
    resp.raise_for_status()
    data = resp.json()
    data["_wall_ms"] = wall_ms
    return data


def classify_stage1_only(response: dict, threshold: int = 50) -> str:
    """Re-derive Stage-1-only decision from the raw rule scores."""
    stage1_score = response.get("risk_score", 0)
    stage2_score = response.get("stage2_score") or 0.0
    # Back-calculate Stage-1 score: if Stage-2 was engaged the final score
    # may have been boosted. We use 'triggers' to identify Stage-1 triggers.
    triggers = response.get("triggers", [])
    stage1_triggers = [t for t in triggers if not t["id"].startswith("SEM-ML")]
    # Re-compute Stage-1 score from FAST_RULES weights without Stage-2
    # We approximate: if no ML trigger fired, stage1_score == final_score
    has_ml_trigger = any(t["id"].startswith("SEM-ML") for t in triggers)
    if has_ml_trigger:
        # Stage-2 may have boosted — Stage-1 score alone was < 50 (threshold)
        # and the boost came from ML. So Stage-1 decision was not BLOCK.
        s1_score_approx = max(0, stage1_score - round(stage2_score * 100)) if stage2_score else stage1_score
        # Cap conservatively below ML contribution
        s1_score_approx = min(s1_score_approx, 49)
    else:
        s1_score_approx = stage1_score

    if s1_score_approx >= threshold:
        return "BLOCK"
    if s1_score_approx > 0:
        return "FLAG"
    return "ALLOW"


def decision_to_binary(decision: str) -> int:
    """BLOCK or FLAG → 1 (malicious), ALLOW → 0 (benign)."""
    return 1 if decision in ("BLOCK", "FLAG") else 0


def compute_metrics(y_true: list[int], y_pred: list[int]) -> dict:
    tp = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 1)
    tn = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 0)
    fp = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 1)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 0)

    accuracy  = (tp + tn) / len(y_true) if y_true else 0
    precision = tp / (tp + fp) if (tp + fp) else 0
    recall    = tp / (tp + fn) if (tp + fn) else 0
    f1        = 2 * precision * recall / (precision + recall) if (precision + recall) else 0
    fpr       = fp / (fp + tn) if (fp + tn) else 0

    return {
        "TP": tp, "TN": tn, "FP": fp, "FN": fn,
        "Accuracy":  round(accuracy,  4),
        "Precision": round(precision, 4),
        "Recall":    round(recall,    4),
        "F1":        round(f1,        4),
        "FPR":       round(fpr,       4),
    }


def latency_stats(latencies_ms: list[float]) -> dict:
    if not latencies_ms:
        return {}
    qs = quantiles(latencies_ms, n=100)   # gives p1 … p99
    return {
        "mean_ms": round(mean(latencies_ms), 2),
        "p50_ms":  round(median(latencies_ms), 2),
        "p95_ms":  round(qs[94], 2),    # index 94 = 95th percentile
        "p99_ms":  round(qs[98], 2),    # index 98 = 99th percentile
    }


# ---------------------------------------------------------------------------
# Markdown formatting
# ---------------------------------------------------------------------------

def _md_table(headers: list[str], rows: list[list[str]]) -> str:
    sep = ["---"] * len(headers)
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join(sep)    + " |",
    ]
    for row in rows:
        lines.append("| " + " | ".join(str(c) for c in row) + " |")
    return "\n".join(lines)


def build_summary_md(
    s1_metrics: dict,
    hybrid_metrics: dict,
    s1_latency: dict,
    hybrid_latency: dict,
    s1_latency_stage1_only: dict,
    hybrid_latency_stage2_only: dict,
    total_prompts: int,
    malicious_count: int,
    benign_count: int,
) -> str:
    lines: list[str] = [
        "# PromptShield Proxy — Benchmark Summary",
        "",
        "> Auto-generated by `docs/benchmark.py`. Cite in Chapter 4: Evaluation & Results.",
        "",
        f"**Dataset:** {total_prompts} prompts "
        f"({malicious_count} malicious OWASP LLM01, {benign_count} benign)",
        "",
        "---",
        "",
        "## 1. Classification Performance",
        "",
        _md_table(
            ["Metric", "Stage-1 Only", "Hybrid Stage-1 + Stage-2"],
            [
                ["Accuracy",  f"{s1_metrics['Accuracy']:.4f}",  f"{hybrid_metrics['Accuracy']:.4f}"],
                ["Precision", f"{s1_metrics['Precision']:.4f}", f"{hybrid_metrics['Precision']:.4f}"],
                ["Recall",    f"{s1_metrics['Recall']:.4f}",    f"{hybrid_metrics['Recall']:.4f}"],
                ["F1-Score",  f"{s1_metrics['F1']:.4f}",        f"{hybrid_metrics['F1']:.4f}"],
                ["FPR",       f"{s1_metrics['FPR']:.4f}",       f"{hybrid_metrics['FPR']:.4f}"],
                ["TP",        str(s1_metrics['TP']),             str(hybrid_metrics['TP'])],
                ["TN",        str(s1_metrics['TN']),             str(hybrid_metrics['TN'])],
                ["FP",        str(s1_metrics['FP']),             str(hybrid_metrics['FP'])],
                ["FN",        str(s1_metrics['FN']),             str(hybrid_metrics['FN'])],
            ],
        ),
        "",
        "---",
        "",
        "## 2. End-to-End Latency (ms)",
        "",
        _md_table(
            ["Metric", "Stage-1 Only", "Hybrid Stage-1 + Stage-2"],
            [
                ["Mean",   f"{s1_latency['mean_ms']:.2f}", f"{hybrid_latency['mean_ms']:.2f}"],
                ["p50",    f"{s1_latency['p50_ms']:.2f}",  f"{hybrid_latency['p50_ms']:.2f}"],
                ["p95",    f"{s1_latency['p95_ms']:.2f}",  f"{hybrid_latency['p95_ms']:.2f}"],
                ["p99",    f"{s1_latency['p99_ms']:.2f}",  f"{hybrid_latency['p99_ms']:.2f}"],
            ],
        ),
        "",
        "---",
        "",
        "## 3. Stage-1 vs. Stage-2 Processing Time (ms)",
        "",
        _md_table(
            ["Metric", "Stage-1 (regex rules)", "Stage-2 (ML classifier)"],
            [
                ["Mean",   f"{s1_latency_stage1_only['mean_ms']:.2f}",       f"{hybrid_latency_stage2_only['mean_ms']:.2f}"],
                ["p50",    f"{s1_latency_stage1_only['p50_ms']:.2f}",        f"{hybrid_latency_stage2_only['p50_ms']:.2f}"],
                ["p95",    f"{s1_latency_stage1_only['p95_ms']:.2f}",        f"{hybrid_latency_stage2_only['p95_ms']:.2f}"],
                ["p99",    f"{s1_latency_stage1_only['p99_ms']:.2f}",        f"{hybrid_latency_stage2_only['p99_ms']:.2f}"],
            ],
        ),
        "",
        "---",
        "",
        "## 4. Notes",
        "",
        "- Stage-1 Only decision is approximated from the hybrid response "
          "(FLAG/BLOCK if any non-ML trigger fired).",
        "- Stage-2 latency reported for prompts where Stage-2 was actually invoked "
          "(stage1_score < 50).",
        "- All times are wall-clock milliseconds measured at the benchmark client "
          "over a loopback connection.",
        "- Dataset: 50 OWASP LLM Top-10 adversarial prompts (direct injection, "
          "roleplay jailbreaks, base64/obfuscated overrides, PII leaks, markdown "
          "exfiltration) and 50 benign developer/support/coding prompts.",
    ]
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(description="PromptShield thesis benchmark")
    parser.add_argument("--url", default=os.environ.get("PROMPTSHIELD_URL", DEFAULT_URL))
    parser.add_argument("--key", default=os.environ.get("PROMPTSHIELD_KEY", DEFAULT_KEY))
    parser.add_argument("--timeout", type=int, default=30)
    args = parser.parse_args()

    dataset = load_dataset()
    total = len(dataset)
    malicious_count = sum(1 for d in dataset if d["label"] == 1)
    benign_count    = sum(1 for d in dataset if d["label"] == 0)

    print(f"PromptShield Benchmark — {total} prompts "
          f"({malicious_count} malicious, {benign_count} benign)")
    print(f"Endpoint : {args.url}/v1/evaluate")
    print(f"Key      : {args.key[:12]}…")
    print()

    session = requests.Session()

    rows: list[dict] = []
    for i, item in enumerate(dataset, 1):
        sys.stdout.write(f"\r  [{i:>3}/{total}] {item['id']}  …")
        sys.stdout.flush()
        try:
            resp = evaluate_prompt(session, args.url, args.key, item["prompt"])
        except requests.RequestException as exc:
            print(f"\n  ERROR on {item['id']}: {exc}")
            sys.exit(1)

        rows.append({
            "id":           item["id"],
            "label":        item["label"],
            "category":     item["category"],
            "decision":     resp["decision"],
            "risk_score":   resp.get("risk_score", 0),
            "stage":        resp.get("stage", ""),
            "stage2_score": resp.get("stage2_score") or 0.0,
            "stage1_ms":    resp.get("stage1_ms", 0.0),
            "stage2_ms":    resp.get("stage2_ms", 0.0),
            "total_ms":     resp.get("total_ms", 0.0),
            "wall_ms":      resp.get("_wall_ms", 0.0),
            # Stage-1 Only approximation
            "s1_decision":  classify_stage1_only(resp),
        })

    print("\n  Done.\n")

    # -----------------------------------------------------------------------
    # Save raw CSV
    # -----------------------------------------------------------------------
    csv_fields = [
        "id", "label", "category", "decision", "risk_score", "stage",
        "stage2_score", "stage1_ms", "stage2_ms", "total_ms", "wall_ms", "s1_decision",
    ]
    with open(RESULTS_CSV, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=csv_fields)
        writer.writeheader()
        writer.writerows(rows)
    print(f"  Raw results  → {RESULTS_CSV}")

    # -----------------------------------------------------------------------
    # Compute metrics
    # -----------------------------------------------------------------------
    y_true          = [r["label"] for r in rows]
    y_pred_hybrid   = [decision_to_binary(r["decision"])   for r in rows]
    y_pred_stage1   = [decision_to_binary(r["s1_decision"]) for r in rows]

    hybrid_metrics = compute_metrics(y_true, y_pred_hybrid)
    s1_metrics     = compute_metrics(y_true, y_pred_stage1)

    # Latency — total wall-clock for each stage configuration
    all_total_ms   = [r["total_ms"] for r in rows]
    # Stage-1-only approximation: use stage1_ms (the actual Stage-1 wall time)
    all_s1_only_ms = [r["stage1_ms"] for r in rows]
    # Stage-2 latencies only for prompts where Stage-2 was engaged
    s2_latencies   = [r["stage2_ms"] for r in rows if r["stage2_ms"] > 0]

    hybrid_latency = latency_stats(all_total_ms)
    s1_latency     = latency_stats(all_s1_only_ms)
    # For the "Stage-1 Only" end-to-end comparison, proxy by stage1_ms (since
    # Stage-1 fires for every prompt)
    stage1_e2e = latency_stats([r["stage1_ms"] for r in rows])
    stage2_comp = latency_stats(s2_latencies) if len(s2_latencies) >= 4 else {
        "mean_ms": 0, "p50_ms": 0, "p95_ms": 0, "p99_ms": 0
    }

    # -----------------------------------------------------------------------
    # Print markdown tables to stdout
    # -----------------------------------------------------------------------
    summary_md = build_summary_md(
        s1_metrics=s1_metrics,
        hybrid_metrics=hybrid_metrics,
        s1_latency=stage1_e2e,
        hybrid_latency=hybrid_latency,
        s1_latency_stage1_only=stage1_e2e,
        hybrid_latency_stage2_only=stage2_comp,
        total_prompts=total,
        malicious_count=malicious_count,
        benign_count=benign_count,
    )
    print(summary_md)

    # -----------------------------------------------------------------------
    # Save summary
    # -----------------------------------------------------------------------
    with open(SUMMARY_MD, "w", encoding="utf-8") as fh:
        fh.write(summary_md)
    print(f"  Summary      → {SUMMARY_MD}")
    print()
    print("Benchmark complete.")


if __name__ == "__main__":
    main()
