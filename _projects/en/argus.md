---
title: "Argus - npm Supply Chain Malware Detection Registry Proxy"
summary: "White Hat School team project. A registry proxy that intercepts npm install requests, inspects packages for malicious behavior and decides allow or block"
type: team
team_size: "8 members"
role: "PM, Scanner"
period: "2026.08 ~ 2026.10"
tags: ["npm", "Supply Chain Security", "Semgrep", "Deobfuscation", "PM"]
cat: malware
order: 1
list_title: "Argus, an npm supply chain malware detection proxy"
context: "White Hat School 4th cohort, 8 members, PM and Scanner"
finding: "I opened all 42 deobfuscation failures, grouped them by cause, and fixed them in that order."
blurb: "A proxy that intercepts npm install requests and inspects packages. I owned the custom Semgrep rules and webcrack/Babel deobfuscation, and re-measured an estimated figure with real pipeline results."
key_num: "1,276"
key_label: "Scanner tests"
facts:
  - ["Report", "30-page final report"]
  - ["Validation", "Docker integration check"]
  - ["Release", "Open source"]
---

## Overview
A **registry proxy** that inspects npm packages before an organization installs them, built to counter open-source supply chain attacks. It targets enterprise security staff, focuses on prevention and detection, and is scoped to the npm ecosystem.

- Stack: NestJS (Scanner), FastAPI (Policy Engine), PostgreSQL, Next.js (Dashboard), Docker

## My Role
Served as both **PM** and **Scanner** developer.

- **PM**: Led schedule, role assignment, collaboration process and mentor feedback for an 8-member team
- **Scanner**: Owned package detection logic and analysis; contributed to Tier1 / Tier2 inspection

## Architecture
```
npm install
   │
   ▼
Gateway ──▶ Scanner ──▶ Policy Engine ──▶ Verdaccio
              │              │
              └──── results & evidence ────▶ Dashboard
```

- **Gateway**: Receives install requests and hands them to the Scanner
- **Scanner**: Analyzes packages in stages and produces detection signals with evidence
- **Policy Engine**: Decides whether to allow installation based on Scanner output
- Since the Policy Engine and Dashboard consume Scanner output directly, the output format and evidence fields were agreed on before each part was implemented

## Scanner Details

### Three tiers

| Tier | Description |
|---|---|
| Tier1 | Metadata checks, custom Semgrep rules, GuardDog |
| Tier2 | Deobfuscation (webcrack, Babel) followed by re-analysis |
| Tier3 | LLM analysis (disabled by default; only for items passing the entry criteria) |

### What I built

- **Custom Semgrep rules**: Detect sensitive file access, process execution, outbound network calls and combinations of them
- **GuardDog integration** as a Tier1 signal
- **Tier2 deobfuscation**: pipeline `restoreStrings → normalizeCode → validateRestore`
  - webcrack: splits bundled/packed code into modules (structure stage)
  - Babel: replaces hidden string constants with their original values on the AST and normalizes the code
  - Only results that pass validation become evidence candidates

## Analysis & Improvements

### Classifying 42 restore failures
Opened each of the 42 Tier2 restore failures and grouped them by cause.

| Cause | Count |
|---|---|
| Unsupported transform | 23 |
| Dynamic code not restored | 13 |
| Syntax / transform error | 6 |

The structure (webcrack) stage did not apply to these files; the failures came from Babel's string replacement and normalization path. This breakdown set the priority for fixes.

### Calibrating LLM entry criteria
Calibrated the Tier3 (LLM) entry criteria on 20 benign and 20 malicious packages (40 total).

| Condition | Tier3 entries |
|---|---|
| With GuardDog | 1 / 40 (2.5%) |
| Without GuardDog | 5 / 40 (12.5%) |

### Replacing an estimate with a measured result
The first entry rate (~2.5%) used an estimated (proxy) restore state rather than an actual pipeline run, which could have made the number look better than reality. I re-measured with real pipeline results and documented what was verified and what was not.

### Shrinking Tier3 input
In a 139-package experiment, the total Tier3 input JSON was reduced by 59.3%, with code bodies unchanged and zero previously malicious input candidates dropped. (This is input JSON size, not LLM cost savings.)

## PM Work

- **Kickoff and operations**: Ran two regular meetings a week plus weekly mentoring after kickoff
- **Role design**: Split tracks according to members' experience and adjusted the organization using team feedback (2 frontend, 2 backend, DB/infra, QA, docs)
- **Scope control**: Within a roughly 2.5-month window, limited the deliverable scope, excluding a custom registry, multi-ecosystem support and GNN detection
- **Collaboration rules**: Every task as an Issue with an owner → feature branch → PR with at least one code review → merge into develop; commit conventions
- **Mentor feedback**: Reordered the design process after feedback to define threat modeling and workflows before architecture
- **Prototype**: During research, built a Verdaccio + proxy + GuardDog prototype that intercepts install requests and allows them or blocks with 403

## Results

- 30-page final report
- Docker-based integration check: normal package install path and 401 on unauthenticated requests confirmed
- Scanner tests: 75 suites / 1,276 tests
- Released as open source

## Limitations

- Labels are per package, so file- or behavior-level correctness was not verified separately
- The 40- and 139-package measurements are pilot scale
- Malicious detection performance, real LLM quality, final Policy Engine verdicts, LLM cost and production E2E were not demonstrated in this validation

## Takeaways

- **Scanner**: An install script or a network call alone does not prove a package is malicious. Building criteria from combinations of signals and their evidence, and recalibrating by breaking down why classifications failed, is the core of detection work.
- **PM**: Even with the whole project in view, each part's difficulties only became visible from the inside. Agreeing on interfaces between parts before starting turned out to be faster overall.
