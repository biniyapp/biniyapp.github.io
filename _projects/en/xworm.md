---
title: "XWorm RAT Malware Analysis (in progress)"
summary: "Static and dynamic analysis in dnSpy of a real XWorm RAT sample disguised as an Adobe installer: anti-analysis checks, scheduled-task persistence and configuration encryption"
type: personal
role: "Solo"
period: "2026.11 ~ ongoing"
tags: ["Malware Analysis", ".NET", "dnSpy", "RAT", "FLARE-VM"]
cat: malware
order: 2
list_title: "XWorm RAT malware analysis (in progress)"
kind: "malware"
finding: "Bypassed 5 anti-analysis checks in the debugger to confirm scheduled-task persistence, and identified AES-256 config encryption"
key_num: "5"
key_label: "anti-analysis checks"
---

> Target: CyberDefenders [XWorm Lab](https://cyberdefenders.org/blueteam-ctf-challenges/xworm/). This is a real in-the-wild sample, analyzed only in a network-isolated VM. **Config decryption (C2 address etc.) is still in progress.**

| Item | Detail |
|---|---|
| SHA256 | `ced525930c76834184b4e194077c8c4e7342b3323544365b714943519a0f92af` |
| Internal name | `xWmDDA.exe` (version 2.12.0.20) |
| Size, format | 85.50 KiB, PE32, VB.NET (.NET Framework 4.0) |
| VirusTotal | 61 of 71 engines, family label `xworm` |
| Environment | VirtualBox FLARE-VM (Windows 11), host-only network, snapshot before analysis |
| Tools | Detect It Easy, dnSpyEx (64-bit), VirusTotal |

## 1. Triage (Detect It Easy)

| Result | Meaning |
|---|---|
| VB.NET, .NET Framework 4.0 | Managed IL code, so dnSpy decompiles it close to source |
| `Malware: XWorm (3.0-5.0) [Obfuscated]` | Matches a DIE signature |
| `Obfuscation [Modified EP + Bad namings]` | Modified entry point, obfuscated class and method names |
| `Anti analysis [Anti-debug + Anti-SandBoxie + Anti-VM]` | Likely debugger, sandbox and VM detection (heuristic, to be confirmed in code) |

VirusTotal labels varied by vendor (XWorm, AsyncRAT, njRAT, CoinMiner and others), likely because similar .NET RATs share code. I treated labels as hints and **confirmed behavior in the code**.

## 2. Disguise and compile info

- **Disguise**: assembly attributes say `Adobe Installer` and `Adobe Inc.`. These are just labels; the size (85 KB) and missing signature show it is not an Adobe file.
- **Compile time**: PE timestamp `0x65DBC4F4` = **2024-02-25 22:53:40 UTC**. dnSpy shows it in the VM's time zone (KST) as `2024-02-26 07:53:40`, so 9 hours were subtracted.

## 3. Anti-analysis: five checks before FailFast
With names obfuscated, I started from **where the result is handled**. Searching for `Environment.FailFast`, which kills the process immediately, led straight to the checks above it:

```text
if (!checkA() && !checkB())   ← two checks on one line
  if (!checkC())
    if (!checkD())
      if (!checkE())
        return;               ← all passed: continue normally
Environment.FailFast(null);   ← any hit: terminate immediately
```

There are 4 `if` statements but **5 distinct check methods**. A `Thread.Sleep` right at startup also suggests an attempt to outlast short sandbox runs.

## 4. Persistence: scheduled task (confirmed in the debugger)
The `schtasks` code (`new ProcessStartInfo("schtasks.exe")`, `/create ... /tn ... /tr`) was found, but the task name and path come from **encrypted config fields**, so the values were not visible statically.

I let the sample decrypt them itself:

1. Breakpoint on the line right before `Process.Start`
2. To avoid being killed by the anti-analysis checks, stop in the check method and **Set Next Statement to `return`**
3. At the breakpoint, read `Arguments` in the `Locals` window
4. **Stop with `Shift+F5`** before the task is actually created, then restore the VM snapshot

| Item | Value |
|---|---|
| Task name (`/tn`) | `WmiPrvSE` |
| Executable (`/tr`) | `WmiPrvSE.exe` under AppData |

`WmiPrvSE` matches a legitimate Windows process (WMI Provider Host), a likely **masquerading** choice. Another code branch adds `/RL HIGHEST` when running as admin, but the task name comes from the same field.

**Problems and fixes**

| Symptom | Cause | Fix |
|---|---|---|
| `schtasks` search returned 0 hits | Search was set to identifiers | Switched to `Number/String` mode to find string constants in method bodies |
| File-in-use error when debugging | Conflict with the file open for static analysis | Used a separate `.exe` copy (same hash) |
| Bitness mismatch warning | 32-bit dnSpy | Ran 64-bit dnSpy |

## 5. Config encryption
Reading the decryption routine for config values (file names, C2 address, etc.) showed:

- Algorithm: **Rijndael (AES-256), ECB mode**
- Key: the **MD5 (16 bytes) of a hardcoded string, copied into a 32-byte array at offsets 0 and 15**
- Ciphertext: Base64-encoded string fields

Reimplementing this in Python decrypts every config value at once without the debugger; that is the next step.

## 6. IOCs so far

| Type | Value |
|---|---|
| SHA256 | `ced525930c76834184b4e194077c8c4e7342b3323544365b714943519a0f92af` |
| Scheduled task | `WmiPrvSE` |
| Dropped file | `WmiPrvSE.exe` under `%AppData%` |
| Disguise | Company `Adobe Inc.`, Product `Adobe Installer` |

## Remaining work

- Decrypt the config in Python to get the **C2 IP, port and USB spreading file name**
- Confirm startup registration, sandbox-detection DLL, hidden registry keys, process protection and keyboard hooking
- Write a YARA rule and check it for false positives against clean files

## Takeaways so far

- **Start where results converge**: even with unreadable names, walking back from a result handler like `FailFast` put all the checks in one place.
- **When static analysis stalls, let the sample decrypt itself**: read values from memory at runtime, stop right before dangerous actions, and roll back with a snapshot.
- **Detection labels are hints**: vendors labeled the same hash differently; the final call has to come from the code.
