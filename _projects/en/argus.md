---
title: "Argus - npm Supply Chain Malware Detection Registry Proxy"
summary: "An 8-member team project: a registry proxy that intercepts npm installs to build Evidence and connect it to policy Decisions, real install control and monitoring. PM and Scanner"
type: team
team_size: "8 members"
role: "PM, Scanner"
period: "2026.08 ~ 2026.10"
tags: ["npm", "Supply Chain Security", "Deobfuscation", "Policy Decision", "PM"]
cat: malware
order: 1
list_title: "Argus, an npm supply chain malware detection proxy"
context: "Team of 8, PM and Scanner"
finding: "Connected analysis Evidence to policy Decisions, real install control and monitoring, all traceable"
blurb: "A platform that controls npm installs before download. I owned the Scanner's Tier2 deobfuscation and Tier3 integration, and as PM coordinated an 8-member team."
key_num: "9"
key_label: "integrated services"
facts:
  - ["Validation", "Integration install E2E"]
  - ["Deliverables", "OSS, paper, report"]
  - ["License", "Apache 2.0"]
---

| Item | Detail |
|---|---|
| Period | 2026.08.03 ~ 2026.10.17 |
| Team | 8 members, mentor Ryu Sojun, PL Han Seungheon |
| My role | PM · Scanner (part coordination, Tier2 deobfuscation, Tier3 integration) |
| Stack | NestJS (Scanner), FastAPI (Policy), PostgreSQL, Next.js (Dashboard), 9 Docker services |
| Release | [WHSProject/WHSproject-public](https://github.com/WHSProject/WHSproject-public) (Apache License 2.0) |

## Overview
ARGUS is a platform that **analyzes risk and decides whether to allow an npm package before it is downloaded**. Its core contribution is not just bundling analysis tools but connecting them so everything stays traceable: **Evidence → policy Decision → real install control → history lookup**.

- Developers install through the Gateway; operators review requests, decisions, evidence and history in the Dashboard.
- Only `ACCEPT` is served; `REJECT` / `HOLD` / `REVIEW` are blocked. The LLM only assists analysis and never approves an install directly.

## My role
Served as both **PM** and **Scanner** developer.

- **PM**: part coordination, schedule, collaboration process and mentor feedback for the 8-member team
- **Scanner**: Tier2 deobfuscation and Tier3 (contextual) integration

## Architecture (9 services)
The Gateway asks the Scanner to inspect, Policy evaluates the evidence, the Gateway enforces the stored decision, and the Dashboard shows results.

```
npm install
   │
   ▼
Gateway ──▶ Scanner ──▶ Policy ──▶ (ACCEPT) ──▶ Verdaccio ──▶ install
   │          │           │
   │       Evidence     Decision
   └──────────────┴──────────▶ Dashboard (requests, decisions, evidence, history)
                    OSV Feed ──┘
```

Flow: **auth → request type → target resolution (dependency analysis) → new analysis → decision re-check → serve/enforce → record lookup**. Already-accepted targets are re-checked without re-analysis; only unjudged targets are analyzed anew.

## Scanner tiers

| Tier | Description |
|---|---|
| Tier1 | Metadata checks, Custom Rules (Semgrep), GuardDog |
| Tier2 | Deobfuscate with webcrack/Babel, then re-run static analysis |
| Tier3 | Agent (LLM) contextual analysis — only when static results are ambiguous |

Evidence, policy Decision and the allow/deny outcome are kept separate so the reasoning is preserved.

## What I built (Scanner)

- **Tier2 deobfuscation**: selectively restored obfuscated files with webcrack/Babel, then re-applied Custom Rules and GuardDog to re-analyze signals hard to see in the original. Restore success, code-structure change and final verdict were tracked as separate results, and incomplete restorations were conservatively excluded.
- **Tier3 integration**: when Tier2 results were ambiguous, connected the original/restored artifacts and related signals into the Agent input.
- **Personal analysis work**: classified the 42 Tier2 restore failures by cause (23 unsupported transform / 13 dynamic code not restored / 6 syntax-transform errors) to prioritize fixes, and calibrated the Tier3 entry criteria on 20 benign + 20 malicious packages. In a 139-package experiment, reduced the total Tier3 input JSON by 59.3% (code bodies unchanged; this is input JSON size, not LLM cost savings).

## PM work

- **Part coordination**: split responsibilities across Gateway/Dashboard, DevOps/QA, Verdaccio, Scanner and Data/Policy, and agreed interfaces between parts (the shared Evidence/Decision format) before starting
- **Collaboration rules**: Issue → feature branch → PR + code review → merge; commit conventions
- **Mentor feedback**: reordered the design to define threat modeling and workflows before architecture

## Four deliverables

1. **Open-source software** — custom analyzers plus Gateway/Policy/Dashboard integration, compose-based run assets, Korean/English README, released under Apache License 2.0. On 2026.10.14, anonymous access, license and baseline-version automated checks passed.
2. **Integration install validation (2026.10.14)** — rebuilt in a separate environment; all 9 services responded.
   - New analysis → install: `sasl-plain@0.1.0` (no prior verdict) analyzed through Tier3, `ACCEPT`ed, actually installed via npm, and re-queried
   - Error blocking: when analysis/policy evaluation did not finish, `HOLD` was stored → Gateway re-query returned `HTTP 403`; an evaluation error never flipped to allow
   - Request tracing: DB records of a real install matched the Dashboard display
3. **Conference paper** — "Evidence-based platform design for open-source npm supply chain security", submitted to the 2026 Cybersecurity Paper Competition (technical track, 2026.10.17). A pilot sequentially requested 5 direct dependencies and confirmed Policy LLM calls and decision/audit records were stored (all 5 returned HTTP 200).
4. **Malicious package report** — reported `discord-selfbot-functions@1.0.0` to npm, citing code in `index.js` that reads `Token.txt` and sends it to a fixed webhook (received by npm Support, ticket pending).

## Results

- A working integrated platform with 9 services running from an independent build, deployed via Docker
- Validated new analysis, evidence generation, policy decision and real install as **one request flow**
- Extended to external review via open-source release (Apache 2.0), a paper submission and an npm malicious-package report

## Limitations
ARGUS **distinguishes install-control (blocking) success from malicious-detection success**. This validation demonstrated that analysis connects seamlessly to policy, install and monitoring; detection rate, accuracy and real LLM quality were not demonstrated in this scope. Verdict-quality evaluation and broader benign-package compatibility are future work.

## Takeaways

- **Scanner**: an install script or outbound signal alone does not prove a package is malicious. Building criteria from combinations of signals and evidence, and recalibrating by breaking down restore failures, is the core of detection work.
- **PM**: even with the whole project in view, each part's difficulties only showed from inside. Agreeing on interfaces (a shared data format) before starting was faster overall.
