# ⚠️ Moving into pentest-toolkit

Vin decision (2026-12-26): Red-Team's 10 unique modules are being ported
into [pentest-toolkit](https://github.com/divshettyy/pentest-toolkit)
`hakuza/` behind CLI commands + approval gates (phases 3-5 never ungated).
This repo then becomes a historical archive. It is **not** archived or
deleted yet — that needs Vin's explicit approval after the port merges.
New work belongs in pentest-toolkit.

---

# HAKUZA — Red-Team Research Workspace

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue?logo=python&logoColor=white)](https://python.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Last Commit](https://img.shields.io/github/last-commit/divshettyy/Red-Team)](https://github.com/divshettyy/Red-Team/commits/main)

**Research workspace for authorized security assessments** — engagement
tracking, findings database, reporting, a MITRE ATT&CK-mapped technique
library, and prototype orchestration modules.

> **Authorized use only.** Run only against systems you own or have
> written permission to test.

## Honest status (read this first)

This README previously claimed a fully autonomous platform ("<10 minutes,
10–15 vulnerabilities, working PoCs, 90%+ success, Enterprise-Ready
v7.0+"). **Those claims were not true of the code and have been removed.**

What the code actually is today:

- `hakuza.py` reports `VERSION = "3.1.0"`. There is no v7.0.
- The master orchestrator (`mod_master_orchestrator.py`) runs Phase 1
  (LLM planning) and Phase 7 (reporting from findings already in the
  database). **Phases 3–5 are commented out**: technique execution
  prints `Testing: <technique>` and records the name without executing
  anything, PoC generation is commented out, and attack-graph enrichment
  is commented out. Phase 6 (attack paths) currently returns an empty
  list, and the fireteam coordinator returns empty wave results.
  So `master-orchestrate --autonomous` does **not** discover
  vulnerabilities, generate PoCs, or build an attack graph by itself.
- There are 25 `mod_*.py` modules; a code review found 18 of them are
  not reachable from the CLI. They are research/prototype code, not a
  wired-up product surface.
- `techniques.yaml` contains 127 technique-library entries (a previous
  README said 34). It is currently byte-identical to
  `techniques_expanded.yaml` — that duplicate still needs to be removed,
  and a library entry is a catalogue description, not proof that the
  technique executes end-to-end.
- Test count is not stated here until CI verifies it. Earlier "259
  tests" and throughput/accuracy numbers were unverified and removed.

Direction being decided: port the unique modules into the main
pentest-toolkit and archive this repo, or keep it as a research fork.
Until that decision lands, treat this as a workspace and prototype,
not an enterprise or autonomous product.

---

## What is in here

| Area | What exists |
|------|-------------|
| Engagement core | `hakuza.py` — engagements, findings DB (SQLite), import parsers (nmap / nuclei / Nessus / Burp), HTML/JSON reporting |
| Technique library | `techniques.yaml` — 127 ATT&CK-mapped catalogue entries, extensible via YAML (duplicate of `techniques_expanded.yaml`, see status above) |
| Orchestration prototype | `mod_master_orchestrator.py` — LLM planning + reporting wired; execution / PoC / graph phases commented out |
| Research modules | 25 `mod_*.py` files (attack graph, PoC generator, threat intel, ML prioritizer, mobile, evasion, etc.); most not CLI-reachable yet |
| Templates | Rules of engagement + AI security assessment checklist |

## Quick Start

```bash
git clone https://github.com/divshettyy/Red-Team.git
cd Red-Team
pip install -r requirements.txt

# Initialize an engagement
python3 hakuza.py init myapp --target http://target.local
python3 hakuza.py status
python3 hakuza.py findings
python3 hakuza.py report --html
```

`python3 hakuza.py master-orchestrate --autonomous` exists, but see
"Honest status" above: it plans and reports; it does not execute
techniques or generate PoCs in its current form.

## Usage

```bash
python3 hakuza.py init myapp --target http://target.local
python3 hakuza.py switch myapp
python3 hakuza.py scan --profile vuln
python3 hakuza.py findings
python3 hakuza.py findings --export json
python3 hakuza.py report --html
python3 hakuza.py status
```

## Technique library

`techniques.yaml` catalogues techniques across web, authentication,
infrastructure, post-exploitation and AI/LLM (MITRE ATLAS) categories,
each with ATT&CK IDs, prerequisites, procedure notes and expected
artifacts. Adding a catalogue entry is YAML-only; wiring a new
technique to an executor is separate work and is not claimed here.

## Testing

```bash
python3 -m pytest -v
python3 -m pytest test_autonomous_chains.py -v
```

There are 8 `test_*.py` files at the repo root. No test-count badge is
shown until a CI run verifies the number.

## Documentation

| File | Contents |
|------|----------|
| [ABOUT.md](ABOUT.md) | Architecture overview, design decisions, roadmap |
| [AI-RED-TEAMING-METHODOLOGY.md](AI-RED-TEAMING-METHODOLOGY.md) | Industry frameworks: NIST AI RMF, OWASP LLM/Agentic, MITRE ATLAS, Microsoft |
| [INTEGRATION-SUMMARY.md](INTEGRATION-SUMMARY.md) | Integration guide for CI/CD and existing tooling |
| [templates/RULES-OF-ENGAGEMENT.md](templates/RULES-OF-ENGAGEMENT.md) | Pre-engagement authorization template |
| [templates/AI-SECURITY-ASSESSMENT-CHECKLIST.md](templates/AI-SECURITY-ASSESSMENT-CHECKLIST.md) | AI system security assessment checklist |
| [SECURITY.md](SECURITY.md) | Vulnerability reporting policy |

Note: some linked documents may still contain older, stronger claims
than the code supports; this README is the corrected summary, and
reconciling those documents is pending the port-vs-archive decision.

## Requirements

- Python 3.11+
- pip, `requirements.txt`
- Internet access only for optional threat-intelligence / LLM features

## Contributing

Issues and pull requests are welcome. Please keep claims in docs tied
to code that actually runs, with a test or CI link as evidence.

## License

MIT — see [LICENSE](LICENSE).
