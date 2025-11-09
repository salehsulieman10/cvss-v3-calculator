# CVSS v3.1 CLI Calculator

A fast, offline command-line tool for calculating **CVSS v3.1** (and **v3.0**) base scores.  
Ideal for vulnerability management engineers, red teamers, and DevSecOps professionals who need to score CVSS vectors without web tools.

---

## 🚀 Features

- ✅ Supports **CVSS v3.1** and **v3.0**
- 🧮 Calculates Base Score, Impact, and Exploitability
- 💬 `--explain` flag for a full breakdown of metrics and math
- 🧠 Auto-detects vector input (no `--vector` flag needed)
- ⚙️ `--json` output for pipeline integration
- 💻 Works 100 % offline — no dependencies beyond Python 3

---

## ⚙️ Installation

Clone the repo or copy the script locally:
```bash
git clone https://github.com/salehsulieman10/cvss-v3-calculator.git
cd cvss-v3-calculator
chmod +x cvss_cli.py
