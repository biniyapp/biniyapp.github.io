---
type: personal
title: "Incident Analysis Report - Tracing a Malicious Process from a Memory Dump"
summary: "Identified a malicious process running from a Temp folder, its C2 traffic and signs of scheduled-task re-execution in a Windows 10 memory dump, organized into a timeline and IOCs"
role: "Solo"
period: "2026.11"
tags: ["DFIR", "Memory Forensics", "Volatility 3", "Timeline", "IOC"]
cat: dfir
order: 1
list_title: "Incident analysis from a memory dump"
kind: "report"
finding: "Traced C2 traffic and re-execution of a malicious process run from Temp, and dismissed 2 of 3 alerts as false positives"
key_num: "6"
key_label: "IOCs"
---

| Item | Detail |
|---|---|
| Document | Incident Analysis Report v1.0 |
| Date | 2026-11-29 |
| Author | Hoseobin |
| Severity | **High** (malware execution, external C2 traffic, re-execution) |
| Evidence | One memory dump (Windows 10 x64, VMware virtual machine) |

> All times in this report are UTC.

## 1. Summary

- **Conclusion**: `oneetx.exe`, executed from user Tammam's Temp folder, unpacked executable code in memory and communicated over HTTP with the external server `77.91.124.20`.
- **Persistence**: The same file was re-executed under the Task Scheduler service, indicating scheduled-task persistence (no direct artifact recovered).
- **Malware family**: Path and behavior match public sandbox reports of the Amadey loader. Not confirmed from this dump alone.

## 2. Analysis Environment

| Item | Value |
|---|---|
| Tools | Volatility 3 Framework 2.28.2, grep, shasum (macOS) |
| Evidence | `MemoryDump.mem` |
| Evidence SHA256 | `2b3cedfd0b0573e174ab97d38f8cde09fa7c8d3154205cde514aee6e7cc4c9d2` |
| Automation | Custom shell script that collects plugin output into a Markdown report |

## 3. Target System

| Item | Value | Evidence |
|---|---|---|
| OS | Windows 10 x64 (build 19041) | windows.info |
| Acquisition time | 2023-05-21 23:02:39 UTC | windows.info SystemTime |
| Environment | VMware virtual machine | vmtoolsd.exe |
| User | Tammam | Executable path |
| IP | 192.168.190.141 (LAN), 10.0.85.2 (VPN tunnel) | windows.netscan |

## 4. Timeline (UTC)

![Figure 1. Process relationship](/assets/img/incident/fig1_process_tree.png)
*Figure 1. Process relationship*

| Time | Activity | Evidence |
|---|---|---|
| 22:27:10 | System boot | pslist: System creation time |
| 22:30:28 | User logon (explorer.exe) | pstree: userinit → explorer |
| **22:30:56** | **`oneetx.exe` (PID 5896) starts.** Parent PID 8844 is not in the process list | pslist, pstree |
| **22:31:53** | **`oneetx.exe` spawns `rundll32.exe` (PID 7732, SysWOW64)** | pstree |
| 22:36:09 | Outline VPN starts (legitimate) | pstree: Program Files (x86)\Outline |
| 22:43:56 | FTK Imager starts (likely the responder's acquisition tool) | pslist |
| **23:01:22** | **`oneetx.exe` (5896) → `77.91.124.20:80` TCP** | netscan |
| 23:02:28 | FTK Imager starts again | pslist |
| 23:02:39 | Memory acquisition | windows.info |
| **23:03:00** | **`oneetx.exe` (PID 5480) runs again.** Parent is `svchost.exe -k netsvcs` (PID 448) | pstree, cmdline |

> 23:03:00 is recorded later than the acquisition time. See Limitations for timestamp reliability.

## 5. Detailed Analysis

### 5-1. Process: why oneetx.exe

| Observation | Meaning |
|---|---|
| Path `C:\Users\Tammam\AppData\Local\Temp\c3912af058\oneetx.exe` | Randomly named folder under Temp, where legitimate software is not installed |
| Wow64 = True | 32-bit process on a 64-bit OS |
| Parent PID 8844 missing | The launching process (likely a dropper) had already exited |
| Child `rundll32.exe` with no arguments | Legitimate binary commonly abused to run DLLs or code |

![Figure 2. windows.pstree](/assets/img/incident/fig2_pstree.png)
*Figure 2. windows.pstree — two oneetx.exe instances and child rundll32.exe (full path from the pstree Audit column)*

### 5-2. Memory: unpacking artifact
`windows.malware.malfind` flagged PID 5896's `0x400000–0x437fff` region, which met all of the following:

- Protection `PAGE_EXECUTE_READWRITE` (writable and executable)
- Private memory not backed by a file (VadS)
- Starts with `4D 5A` (MZ header)

![Figure 3. windows.malware.malfind](/assets/img/incident/fig3_malfind.png)
*Figure 3. windows.malware.malfind — RWX region with an MZ header in PID 5896*

This indicates a PE **unpacked in memory at runtime** rather than code loaded from the file (packing/unpacking).

### 5-3. Network: C2 traffic

| Item | Value | Evidence |
|---|---|---|
| Connection | 10.0.85.2:55462 → 77.91.124.20:80 (CLOSED) | netscan, Owner = oneetx.exe (5896) |
| URL | `http://77.91.124.20/store/games/index.php` (3 hits) | Memory string search |
| Other path | `http://77.91.124.20/DSC01491/` (2 hits, purpose unknown) | Memory string search |

![Figure 4. windows.netscan](/assets/img/incident/fig4_netscan.png)
*Figure 4. windows.netscan — oneetx.exe (5896) connecting to 77.91.124.20:80*

![Figure 5. Memory string search](/assets/img/incident/fig5_url.png)
*Figure 5. Memory string search — C2 URL hit counts*

Plain HTTP (port 80) requests to a PHP page are a typical pattern for loader malware reporting to C2 and receiving commands.

### 5-4. Persistence: scheduled-task re-execution

- The second `oneetx.exe` (5480) has `svchost.exe -k netsvcs` as its parent; this group hosts the Task Scheduler (Schedule) service.
- In public sandbox analysis, `oneetx.exe` at the same path created a task running itself every minute with `schtasks /Create /SC MINUTE /MO 1 /TN oneetx.exe`.
- No related values were found in the Run registry keys.

→ **Assessed as scheduled-task persistence, but no schtasks command or task file was recovered from the dump.**

### 5-5. False positives

| Item | Why it looked suspicious | Assessment |
|---|---|---|
| malfind: RuntimeBroker.exe (5704) | Executable private region | Region is all zeros, no code or PE → **false positive** |
| malfind: smartscreen.exe (7540) | RWX region | Legitimate path, started just before acquisition, register-saving trampoline code → **likely false positive** |
| Outline.exe / tun2socks.exe | External 443 traffic, 32-bit | VPN client in a legitimate install path → **benign** |
| FTK Imager.exe | Started just before acquisition | Memory acquisition tool → **responder activity** |

## 6. IOCs

| Type | Value | Note |
|---|---|---|
| IP | `77.91.124.20` | C2 |
| URL | `http://77.91.124.20/store/games/index.php` | C2 |
| URL | `http://77.91.124.20/DSC01491/` | Purpose unknown |
| File path | `C:\Users\Tammam\AppData\Local\Temp\c3912af058\oneetx.exe` | |
| SHA256 | `8d5d5bbdccb82a10ac28e2779ba0821f12da3e1f08f03ec467ce213a6fccf38c` | Memory-mapped image (ImageSectionObject). **Differs from the on-disk file hash** |
| SHA256 | `0c4f8505f12acae6e1598a2f73e64cfa8c1d0ee19841f441e77c2d7d39711f77` | Unpacked region extracted with malfind |

## 7. MITRE ATT&CK

| Technique | ID | Evidence level |
|---|---|---|
| Obfuscated Files: Software Packing | T1027.002 | Direct (malfind) |
| System Binary Proxy Execution: Rundll32 | T1218.011 | Direct (pstree) |
| Application Layer Protocol: Web Protocols | T1071.001 | Direct (netscan, strings) |
| Scheduled Task | T1053.005 | Circumstantial (parent process + public analysis) |

## 8. Recommendations

1. **Isolate**: Disconnect the host from the network
2. **Block**: Block `77.91.124.20` at the firewall/proxy and search for other hosts that contacted it
3. **Remove**: Delete the `oneetx` scheduled task and the `c3912af058` folder, then confirm it does not run again
4. **Reset credentials**: Loaders often fetch info-stealers, so reset passwords saved in the browser
5. **Collect more**: Acquire a disk image to identify the initial infection vector (dropper, PID 8844) and the task file

## 9. Detection Rules

I turned three observed behaviors into Sigma rules. Repository: [biniyapp/detection-rules](https://github.com/biniyapp/detection-rules)

| Rule | Log | Behavior | Basis |
|---|---|---|---|
| Executable in Temp registers a per-minute scheduled task | Sysmon EID 1 | `schtasks /create ... minute` targeting `\AppData\Local\Temp\` | 5-4 (public analysis) |
| Executable in Temp spawns rundll32 with no arguments | Sysmon EID 1 | Parent in Temp, no `,` argument on `rundll32.exe` | 5-1 (pstree) |
| Executable in Temp connects out on port 80 | Sysmon EID 3 | Image in Temp, private ranges excluded, destination port 80 | 5-3 (netscan) |

I validated syntax with `sigma check` and confirmed the rules convert to Splunk queries. **I did not measure detection or false-positive rates against real event logs**, so the conditions and exclusions are drafts inferred from this case.

## 10. Limitations

- **Memory only**: The initial infection vector (PID 8844) and on-disk task files were not examined.
- **Timestamp inconsistencies**: Some processes predate boot, one (5480) postdates acquisition, and one socket predates its process. Ordering was not concluded from timestamps alone.
- **No direct persistence artifact**: schtasks strings were searched in ASCII only, not UTF-16.
- **Empty plugin results**: The DLL list for rundll32 (7732) was empty, and the process dump (pslist --dump) failed with 0 bytes.
- **Family not confirmed**: The Amadey assessment rests on matching path and behavior with public analysis, not on a hash match. No RedLine Stealer payload was observed.

## Takeaways
I drew conclusions only when process, memory and network evidence all pointed to the same process, not from a single alert. Two of the three malfind hits were false positives, and recording why they were dismissed is what makes a monitoring report trustworthy.

<p class="src">The memory dump analyzed here is public lab material from CyberDefenders <a href="https://cyberdefenders.org/blueteam-ctf-challenges/redline/">RedLine Lab</a>.</p>
