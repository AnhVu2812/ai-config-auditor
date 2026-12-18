# Auditor — AI-assisted configuration audit & cross-host risk correlation

Auditor audits the configuration of Linux and Windows hosts, scores risk in the context of each asset,
and uses an AI agent to connect weaknesses on different machines into attack chains, with every
AI conclusion checked by deterministic code before it reaches the report.

> Code comments and the generated reports are in Vietnamese.

## How it works

```
 Tier 1 · baseline pipeline (no AI, reproducible)
 ┌────────────┐   ┌───────────────────────┐   ┌───────────────────────────┐   ┌─────────────────┐
 │ Collector  │──►│ CIS via Wazuh SCA     │──►│ Scoring                   │──►│ results.json    │
 │ SSH, read- │   │ + verification rules  │   │ risk = likelihood×impact  │   │ (+ Lynis and    │
 │ only       │   │ + 26 extra rules      │   │ by asset role/exposure    │   │ OpenVAS as      │
 └────────────┘   └───────────────────────┘   └───────────────────────────┘   │ cross-checks)   │
                                                                               └────────┬────────┘
 Tier 2 · verified AI agent                                                             ▼
 ┌──────────────────────────────────────────────┐   ┌──────────────────────────────────────────┐
 │ ReAct agent (Claude API)                     │──►│ Verifier (plain code)                    │
 │ 9 read-only tools + 2 submit tools, ≤40 steps│◄──│ IDs must exist, each chain step must use │
 │ contextual risk, MITRE ATT&CK, attack chains,│err│ an allowed network flow/port, no high-   │
 │ prioritized remediation plan                 │   │ risk change may be called harmless       │
 └──────────────────────────────────────────────┘   └───────────────────┬──────────────────────┘
                                                                        ▼
                                              HTML report · Telegram · remediation scripts
```

* **Correction of scanner errors.** Verification rules read the live configuration and override Wazuh SCA
  where it is wrong (e.g. a `NOPASSWD` entry in `/etc/sudoers.d/` that SCA misses).
* **Severity for every CIS item.** CIS has no severity; all 703 items are mapped to a severity level.
* **Verified agent.** The verifier rejects any submission that still has errors and returns specific error
  messages; the agent must fix and resubmit.
* **Event-driven re-audit.** A Wazuh FIM alert (security config file changed) triggers a fresh audit and a
  new agent analysis; results are pushed to Telegram.

## Results on a 7-VM lab

| Metric | Result |
|---|---|
| Planted misconfigurations detected | 21/21, 0 false positives (Wazuh SCA + Lynis + OpenVAS combined: 62%) |
| Fixes needed to cut all 3 known attack chains | 2–5 items (tool output alone: ~530 items) |
| Wrong conclusions per run, verifier off → on | 22 → 0 |

## Quick start

Requires Python 3.10+.

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest                                   # unit and end-to-end tests

# Offline demo on recorded lab output (no VMs needed)
secaudit run --replay samples/lab --no-scan --no-wazuh
secaudit evaluate runs/<run-id>          # compare with lab/ground_truth.csv
```

AI agent (needs an Anthropic API key, see `.env.example`):

```bash
export ANTHROPIC_API_KEY=...
secaudit agent runs/<run-id>             # default strategy: react_verify
secaudit agent runs/<run-id> --strategy react_noverify   # ablation: verifier off
```

Other commands: `secaudit rules list|lint|show`, `import-wazuh`, `import-openvas`, `baseline`, `plan`,
`bot` (Telegram bot + Wazuh webhook). Run `secaudit -h` for details.

## Repository layout

| Path | Contents |
|---|---|
| `src/secaudit/` | collector helpers, rule engine, scoring, agent (`agent/`), verifier, web UI, bot |
| `rules/` | rule packs (Linux, Windows, extra rules), CIS catalog with severities, compliance map |
| `config/secaudit.yaml` | main configuration |
| `lab/` | lab inventory, network policy, ground truth, expected chains, provisioning and fault-injection scripts |
| `samples/lab/` | recorded collector output for the offline demo |
| `tests/` | pytest suite |

## Configuration and secrets

Secrets are never stored in the repository. The API key comes from `ANTHROPIC_API_KEY` or
`~/.config/secaudit/anthropic_key`; Telegram token, Wazuh API password and webhook secret are read from
files under `~/.config/secaudit/` (chmod 600). Lab IP addresses in `config/` and `lab/` refer to a private
test network.
