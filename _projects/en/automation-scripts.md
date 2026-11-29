---
title: "Analysis Automation Scripts - Turning Tool Output into Report Material"
summary: "Three scripts that run Volatility memory analysis, payload decryption and Sysmon log summarization in one go, saving results as Markdown reports"
type: personal
role: "Solo"
period: "2026.10 ~ 2026.11"
tags: ["Automation", "Python", "Bash", "Volatility 3", "Sysmon"]
cat: tools
order: 5
list_title: "Three analysis automation scripts"
kind: "tool"
finding: "Bundled analysis commands I kept re-running and saved results as evidence-preserving Markdown reports"
key_num: "3"
key_label: "scripts"
---

## Why
Every analysis meant typing the same commands one by one and copying output into a report, and it was easy to lose **which command and which evidence a result came from**. The scripts follow three rules:

- **One run**: bundle the needed commands into a single paste
- **Record evidence integrity**: the report header automatically includes the target file's hash and tool version
- **Keep command and output together**: each section stores the command, exit code, run time and output, ready to cite in a report

## 1. Volatility 3 batch analysis (`vol_redline.sh`)
Used for the [incident analysis report](/projects/en/incident-report.html).

| Item | Detail |
|---|---|
| Input | Memory dump |
| Runs | `windows.info`, `pslist`, `pstree`, `cmdline`, `netscan`, `malware.malfind` in order |
| Second pass | Suspect process dump and hash, `filescan` keyword search, Run keys, DLL list |
| Output | `redline_report.md` (dump SHA256, tool version, per-plugin results) |

```bash
run() {   # $1=title, rest=vol arguments
  T="$1"; shift
  S=$(date +%s)
  R=$("$PY" "$VOL" -q -f "$DUMP" "$@" 2>&1 | grep -v -E "FutureWarning|warnings.warn")
  { echo; echo "## $T"; echo "- Command: \`vol $*\` / Time: $(( $(date +%s) - S ))s"
    echo '```'; echo "$R"; echo '```'; } >> "$OUT"
}
```

**Problems solved along the way**

- **Moved virtualenv**: moving a venv breaks the absolute path in the shebang of `bin/vol`; fixed by running the script with the venv's Python directly.
- **Searching a binary dump**: macOS `sort` failed on invalid bytes in the memory dump; forced byte-wise handling with `LC_ALL=C`.
- **Catching 0-byte dumps**: a failed process dump still leaves an empty file, so a human check stays in place to avoid using its hash (`e3b0c442…`) as an IOC.

## 2. Payload decryption (`decrypt_payload.py`)
Used in the [MalwareTech Multistage analysis](/projects/en/multistage.html).

| Item | Detail |
|---|---|
| Input | Response file from the C2 |
| Process | Read a 4-byte length and a 32-byte key, then repeat-XOR the rest |
| Check | Confirm the result starts with `MZ` |
| Output | `decoded_payload.dll`, `decrypt_report.md` (length, key, MZ check, first 16 bytes) |

## 3. Sysmon log summary (`sysmon_report.py`)
Written for the HTB Sherlock Unit42 analysis, so Sysmon logs can be read on a MacBook without Event Viewer.

| Item | Detail |
|---|---|
| Input | Challenge zip, Sysmon `.evtx` |
| Check | Compare the zip's SHA1 with the published value and record the result |
| Process | Count events per ID, extract key fields per ID (process, command line, file, domain, IP), sort by time |
| Output | `unit42_report.md` (count per ID, chronological event table) |

The script is written; results from applying it to Unit42 are still being organized.

## Limitations and next steps

- All three scripts have paths and targets baked in for a specific case. They will be refactored to take arguments so they work on other cases.
- After that they will be published as a GitHub repository with a README covering inputs, outputs and limitations.

## Takeaways

- **Automation is about preserving evidence**: more than speed, the value was having commands, hashes and output in one file that anyone can reproduce later.
- **Automated output needs checking too**: plausible-looking output like the hash of a 0-byte dump can be wrong, so the human review step stays.
