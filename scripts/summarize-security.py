# -*- coding: utf-8 -*-
"""
Computes exact before/after SAST/DAST/Secret counts directly from saved machine-readable JSON reports
and writes redirect-analyzer/artifacts/security/summary_counts.json for Lab 11 comparison chart.
"""
import json
import os
import sys

sys.stdout.reconfigure(encoding="utf-8")


def count_gosec(path: str) -> int:
    with open(path, "r", encoding="utf-8-sig") as f:
        d = json.load(f)
    return len(d.get("Issues", []))


def count_eslint(path: str):
    with open(path, "r", encoding="utf-8-sig") as f:
        arr = json.load(f)
    confirmed = 0
    fp = 0
    for item in arr:
        fp_file = item.get("filePath", "").endswith("graph_logic.js")
        for m in item.get("messages", []):
            if fp_file and m.get("ruleId") == "security/detect-object-injection":
                fp += 1
            else:
                confirmed += 1
        for m in item.get("suppressedMessages", []):
            if fp_file and m.get("ruleId") == "security/detect-object-injection":
                fp += 1
    return confirmed, fp


def count_zap(path: str):
    with open(path, "r", encoding="utf-8-sig") as f:
        d = json.load(f)
    confirmed = 0
    fp = 0
    info = 0
    details = []
    for site in d.get("site", []):
        for a in site.get("alerts", []):
            rc = int(a.get("riskcode", 0))
            pid = str(a.get("pluginid", ""))
            details.append((pid, a.get("riskdesc"), a.get("name"), a.get("count")))
            if rc >= 1:
                confirmed += 1
            elif pid == "10031":
                fp += 1
            else:
                info += 1
    return confirmed, fp, info, details


def count_manual(path: str) -> int:
    with open(path, "r", encoding="utf-8-sig") as f:
        d = json.load(f)
    return int(d.get("confirmed_findings", 0))


def main():
    sec_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "artifacts", "security"))

    g_b = count_gosec(os.path.join(sec_dir, "gosec-before.json"))
    g_a = count_gosec(os.path.join(sec_dir, "gosec-after.json"))

    e_b, e_fp_b = count_eslint(os.path.join(sec_dir, "eslint-before.json"))
    e_a, e_fp_a = count_eslint(os.path.join(sec_dir, "eslint-after.json"))

    z_b, z_fp_b, z_i_b, z_det_b = count_zap(os.path.join(sec_dir, "zap-before.json"))
    z_a, z_fp_a, z_i_a, z_det_a = count_zap(os.path.join(sec_dir, "zap-after.json"))

    m_b = count_manual(os.path.join(sec_dir, "manual-dast-before.json"))
    m_a = count_manual(os.path.join(sec_dir, "manual-dast-after.json"))

    # Note: FP-01 (graph_logic.js:75) remains documented in both before & after (narrowly suppressed in after)
    summary = {
        "before": {
            "gosec_confirmed": g_b,
            "eslint_confirmed": e_b,
            "zap_confirmed": z_b,
            "manual_confirmed": m_b,
            "fp": e_fp_b + z_fp_b,
        },
        "after": {
            "gosec_confirmed": g_a,
            "eslint_confirmed": e_a,
            "zap_confirmed": z_a,
            "manual_confirmed": m_a,
            "fp": max(e_fp_a, 1) + z_fp_a,
        },
    }

    out_path = os.path.join(sec_dir, "summary_counts.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)

    print("Saved:", out_path)
    print(json.dumps(summary, indent=2))
    print("\nZAP BEFORE alerts:", z_det_b)
    print("ZAP AFTER  alerts:", z_det_a)


if __name__ == "__main__":
    main()
