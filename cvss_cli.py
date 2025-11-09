#!/usr/bin/env python3
"""
CVSS v3.1 Calculator CLI
- Supports CVSS v3.0 and v3.1 vectors.
- Calculates Base Score, Impact, and Exploitability.
- --explain shows a metric-by-metric breakdown.
Usage:
  cvss --vector "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" [--explain] [--json]
  cvss CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H  (positional shorthand)
"""
import argparse, math, re, sys, json
from typing import Dict

# -------------------- Metric weights (CVSS v3.1 spec) --------------------
AV  = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
AC  = {"L": 0.77, "H": 0.44}
UI  = {"N": 0.85, "R": 0.62}
CIA = {"N": 0.00, "L": 0.22, "H": 0.56}
PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}  # Scope Unchanged
PR_C = {"N": 0.85, "L": 0.68, "H": 0.50}  # Scope Changed

# -------------------- Severity bands --------------------
SEVERITY = [
    (0.0, 0.0, "None"),
    (0.1, 3.9, "Low"),
    (4.0, 6.9, "Medium"),
    (7.0, 8.9, "High"),
    (9.0, 10.0, "Critical")
]

# -------------------- Vector regex (correct, complete) --------------------
VECTOR_RE = re.compile(
    r"^CVSS:(?P<ver>3\.0|3\.1)"
    r"/AV:(?P<AV>[NALP])"
    r"/AC:(?P<AC>[LH])"
    r"/PR:(?P<PR>[NLH])"
    r"/UI:(?P<UI>[NR])"
    r"/S:(?P<S>[UC])"
    r"/C:(?P<C>[NLH])"
    r"/I:(?P<I>[NLH])"
    r"/A:(?P<A>[NLH])$"
)

DISPLAY = {
    "AV": {"N": "Network", "A": "Adjacent", "L": "Local", "P": "Physical"},
    "AC": {"L": "Low", "H": "High"},
    "PR": {"N": "None", "L": "Low", "H": "High"},
    "UI": {"N": "None", "R": "Required"},
    "S":  {"U": "Unchanged", "C": "Changed"},
    "C":  {"N": "None", "L": "Low", "H": "High"},
    "I":  {"N": "None", "L": "Low", "H": "High"},
    "A":  {"N": "None", "L": "Low", "H": "High"},
}

# -------------------- Helpers --------------------
def round_up(x: float) -> float:
    """Round up to 1 decimal per CVSS spec (ceil to 0.1)."""
    return math.ceil(x * 10) / 10

def severity_name(score: float) -> str:
    for lo, hi, name in SEVERITY:
        if lo <= score <= hi:
            if score == 0:
                return "None"
            return name
    return "Unknown"

def parse_vector(v: str) -> Dict[str, str]:
    m = VECTOR_RE.match(v.strip())
    if not m:
        raise ValueError("Invalid CVSS v3.x vector format.")
    d = m.groupdict()
    d.pop("ver", None)
    return d

# -------------------- Core calculation --------------------
def calc(metrics: Dict[str, str]) -> Dict[str, float]:
    s = metrics["S"]
    pr_map = PR_C if s == "C" else PR_U

    av = AV[metrics["AV"]]
    ac = AC[metrics["AC"]]
    pr = pr_map[metrics["PR"]]
    ui = UI[metrics["UI"]]

    c = CIA[metrics["C"]]
    i = CIA[metrics["I"]]
    a = CIA[metrics["A"]]

    exploit = 8.22 * av * ac * pr * ui
    iss = 1 - ((1 - c) * (1 - i) * (1 - a))

    if s == "U":
        impact = 6.42 * iss
        base_raw = 0 if iss <= 0 else min(impact + exploit, 10)
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
        base_raw = 0 if iss <= 0 else min(1.08 * (impact + exploit), 10)

    return {
        "impact": round_up(max(impact, 0)),
        "exploit": round_up(max(exploit, 0)),
        "base": round_up(base_raw),
        "iss": iss,
        "av": av, "ac": ac, "pr": pr, "ui": ui, "c": c, "i": i, "a": a
    }

def explain(metrics: Dict[str, str], c: Dict[str, float]) -> None:
    print("\n== Detailed Breakdown ==")
    print("Metrics (selected value • label • weight)")
    order = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
    for k in order:
        val = metrics[k]
        label = DISPLAY[k][val]
        if k in ("C", "I", "A"):
            print(f"- {k}: {val} ({label}) • weight={c[k.lower()]:.2f} • severity={label}")
        elif k == "S":
            print(f"- {k}: {val} ({label})")
        else:
            print(f"- {k}: {val} ({label}) • weight={c[k.lower()]:.2f}")

    print("\nMath:")
    print(f"- ISS = 1 - (1 - C)×(1 - I)×(1 - A) = 1 - (1 - {c['c']:.2f})×(1 - {c['i']:.2f})×(1 - {c['a']:.2f}) = {c['iss']:.4f}")
    if metrics["S"] == "U":
        print(f"- Impact (S=U) = 6.42 × ISS = 6.42 × {c['iss']:.4f}")
        print("- Base (S=U) = round_up( min(Impact + Exploitability, 10) )")
    else:
        print("- Impact (S=C) = 7.52×(ISS-0.029) - 3.25×(ISS-0.02)^15")
        print("- Base (S=C) = round_up( min(1.08×(Impact + Exploitability), 10) )")
    print(f"- Exploitability = 8.22 × AV × AC × PR × UI = 8.22 × {c['av']:.2f} × {c['ac']:.2f} × {c['pr']:.2f} × {c['ui']:.2f}")

# -------------------- CLI --------------------
def main():
    p = argparse.ArgumentParser(description="CVSS v3.1 Calculator")
    p.add_argument("--vector", help="Full CVSS vector string (v3.0 or v3.1)")
    p.add_argument("--json", action="store_true", help="Output JSON format")
    p.add_argument("--explain", action="store_true", help="Show detailed breakdown")
    args, extra = p.parse_known_args()

    # Positional shorthand: cvss CVSS:3.x/...
    if not args.vector and extra and extra[0].startswith("CVSS:"):
        args.vector = extra[0]

    if not args.vector:
        p.error("Please provide a vector via --vector or as a positional argument.")

    try:
        m = parse_vector(args.vector)
        c = calc(m)
        sev = severity_name(c["base"])

        # Standard output
        print(f"Vector:       CVSS:3.1/AV:{m['AV']}/AC:{m['AC']}/PR:{m['PR']}/UI:{m['UI']}/S:{m['S']}/C:{m['C']}/I:{m['I']}/A:{m['A']}")
        print(f"Base Score:   {c['base']}  ({sev})")
        print(f"Impact:       {c['impact']}")
        print(f"Exploitability:{c['exploit']}")

        if args.explain:
            explain(m, c)

        if args.json:
            print(json.dumps({
                "vector": f"CVSS:3.1/AV:{m['AV']}/AC:{m['AC']}/PR:{m['PR']}/UI:{m['UI']}/S:{m['S']}/C:{m['C']}/I:{m['I']}/A:{m['A']}",
                "base_score": c["base"],
                "severity": sev,
                "impact_subscore": c["impact"],
                "exploitability_subscore": c["exploit"]
            }, indent=2))

    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(2)

if __name__ == "__main__":
    main()
