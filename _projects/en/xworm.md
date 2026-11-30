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

> Target: an XWorm RAT sample disguised as an Adobe installer (SHA256 in the table below). This is a real in-the-wild sample, analyzed only in a network-isolated VM. **Config decryption (C2 address etc.) is still in progress.**

| Item | Detail |
|---|---|
| SHA256 | `ced525930c76834184b4e194077c8c4e7342b3323544365b714943519a0f92af` |
| Internal name | `xWmDDA.exe` (version 2.12.0.20) |
| Size, format | 85.50 KiB, PE32, VB.NET (.NET Framework 4.0) |
| VirusTotal | 61 of 71 engines, family label `xworm` |
| Environment | VirtualBox FLARE-VM (Windows 11), host-only network, snapshot before analysis |
| Tools | Detect It Easy, dnSpyEx (32-bit for static analysis, 64-bit for debugging), VirusTotal |

## 1. Triage (Detect It Easy)

| Result | Meaning |
|---|---|
| VB.NET, .NET Framework 4.0 | Managed IL code, so dnSpy decompiles it close to source |
| `Malware: XWorm (3.0-5.0) [Obfuscated]` | Matches a DIE signature |
| `Obfuscation [Modified EP + Bad namings]` | Modified entry point, obfuscated class and method names |
| `Anti analysis [Anti-debug + Anti-SandBoxie + Anti-VM]` | Likely debugger, sandbox and VM detection (heuristic, to be confirmed in code) |

![Figure 1. Detect It Easy result](/assets/img/xworm/xworm-1-die.png)
*Figure 1. DIE result: VB.NET, .NET Framework (CLR 4.0.30319), and the `(Heur)` heuristic hits for the XWorm signature, obfuscation and anti-analysis*

VirusTotal labels varied by vendor (XWorm, AsyncRAT, njRAT, CoinMiner and others). I suspect similar .NET RATs share code, but I did not verify that. I treated labels as hints and **confirmed behavior in the code**.

![Figure 2. VirusTotal detections](/assets/img/xworm/xworm-1-virustotal.png)
*Figure 2. 61 of 71 engines flag the file. Vendor labels split across XWorm, AsyncRAT, njRAT and CoinMiner*

## 2. Disguise and compile info

- **Disguise**: assembly attributes say `Adobe Installer` and `Adobe Inc.`. These are just labels; the size (85 KB) and missing signature show it is not an Adobe file.
- **Compile time**: PE timestamp `0x65DBC4F4` = **2024-02-25 22:53:40 UTC**. dnSpy shows it in the VM's time zone (KST) as `2024-02-26 07:53:40`, so 9 hours were subtracted.

![Figure 3. dnSpy module header](/assets/img/xworm/xworm-2-header.png)
*Figure 3. Entry point and timestamp `65DBC4F4 (2024-02-26 07:53:40, VM time zone)`*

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

There are 4 `if` statements but **5 distinct check methods**. I opened only one of them: it queries `http://ip-api.com/line/?fields=hosting` and treats a response containing `true` as a hosting (data center) IP. In the offline VM that call throws and returns `false`, so it was probably not the check that sent execution to `FailFast` (an inference). I could not determine which check fired.

![Figure 4. Checks before FailFast and the ip-api check](/assets/img/xworm/xworm-3-failfast.png)
*Figure 4. Nested `if (!check())` and the stop at `Environment.FailFast(null)` (line 201). Below it, the method that queries `ip-api.com` for a hosting IP*

The entry method also waits with `Thread.Sleep(setting * 1000)` right at startup, apparently to outlast short sandbox runs. The setting seems to come from an integer config field (`3`), but I did not confirm that this is the right field.

![Figure 5. Thread.Sleep in the entry method](/assets/img/xworm/xworm-3-sleep.png)
*Figure 5. `Thread.Sleep` in the entry method (line 24). Below it, encrypted config values are passed through the decryption function*

## 4. Persistence: scheduled task (confirmed in the debugger)
The `schtasks` code (`new ProcessStartInfo("schtasks.exe")`, `/create ... /tn ... /tr`) was found, but the task name and path come from **encrypted config fields**, so the values were not visible statically. It runs with a hidden window (`WindowStyle = Hidden`) and has two branches, with and without `/RL HIGHEST`.

![Figure 6. Code that builds the schtasks command](/assets/img/xworm/xworm-4-schtasks-code.png)
*Figure 6. The value of an encrypted field (`GetFileNameWithoutExtension`) fills the `/tn` slot. The search at the bottom is in `Number/String` mode*

I let the sample decrypt them itself:

1. Breakpoint on the line right before `Process.Start`
2. Execution falls through to the `FailFast` line (201), so I put a breakpoint there too and, when it stopped, used **Set Next Statement to move execution to the `}` right below it**
3. At the breakpoint, read `Arguments` in the `Locals` window
4. **Stop with `Shift+F5`** before the task is actually created, then restore the VM snapshot

| Item | Value |
|---|---|
| Task name (`/tn`) | `WmiPrvSE` |
| Executable (`/tr`) | `C:\Users\<user>\AppData\Roaming\WmiPrvSE.exe` |
| Interval | Every minute (`/sc minute /mo 1`) |

`WmiPrvSE` matches a legitimate Windows process (WMI Provider Host), a likely **masquerading** choice. This run took the branch without `/RL HIGHEST`; both branches take the task name from the same field.

![Figure 7. Arguments read at the breakpoint](/assets/img/xworm/xworm-4-arguments.png)
*Figure 7. The `Locals` window just before `Process.Start`. `FileName` is `schtasks.exe` and `Arguments` contains `/tn "WmiPrvSE"` (the part after `/tr` is cut off in the pane and was read from the value cell)*

Elsewhere in the same method there is code that writes a value of the same name under `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` (startup registration), and above it code that writes bytes it has read to the path used in `/tr` (`text`) with `File.WriteAllBytes`. **Both come from reading the code; I did not verify them by execution**, and I did not confirm whether the bytes come from the sample itself.

![Figure 8. Breakpoint and Run key code](/assets/img/xworm/xworm-4-runkey.png)
*Figure 8. Stopped at `Process.Start` (line 100), with the `Registry...OpenSubKey("...\Run").SetValue(...)` code below (line 108)*

**Problems and fixes**

| Symptom | Cause | Fix |
|---|---|---|
| `schtasks` search returned 0 hits | Probably the search was in identifier mode (**inferred**) | Switched to `Number/String` mode to find string constants in method bodies |
| File-in-use error when debugging | Probably a conflict with the file open for static analysis (**inferred**; the `.malware` extension may have played a part) | Used a separate `.exe` copy (same hash) |
| Bitness mismatch warning | 32-bit dnSpy tried to debug a 64-bit process | Ran 64-bit dnSpy |

The second problem looks like an environment issue I could have avoided by renaming the sample to `.exe` before analysis. I learned that later.

![Figure 9. Search results by mode](/assets/img/xworm/xworm-4-search-modes.png)
*Figure 9. With `Search For` set to `All of the above`, the `schtasks` search is empty. Switching to `Number/String` finds `schtasks` inside method bodies, as in Figure 6*
![Figure 10. Bitness mismatch warning](/assets/img/xworm/xworm-4-bitness.png)
*Figure 10. The warning when starting a debug session in 32-bit dnSpy*

## 5. Config encryption
Reading the decryption routine for config values (file names, C2 address, etc.) showed:

- Algorithm: **Rijndael (AES-256), ECB mode**
- Key: the **MD5 (16 bytes) of a hardcoded string, copied into a 32-byte array once at offset 0 and once at offset 15**. The two copies overlap at bytes 15 to 16, and the last (31st) byte stays 0
- Ciphertext: Base64-encoded string fields

![Figure 11. Config decryption function](/assets/img/xworm/xworm-5-decrypt-func.png)
*Figure 11. The decryption function: `RijndaelManaged`, `MD5CryptoServiceProvider`, two `Array.Copy` calls, `CipherMode.ECB` and `FromBase64String`*

Reimplementing this in Python decrypts every config value at once without the debugger; that is the next step.

## 6. IOCs so far

| Type | Value |
|---|---|
| SHA256 | `ced525930c76834184b4e194077c8c4e7342b3323544365b714943519a0f92af` |
| Scheduled task | `WmiPrvSE` |
| Dropped file | `%APPDATA%\WmiPrvSE.exe` (Roaming) |
| Startup | Code writing to `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` seen (not verified by execution) |
| Disguise | Company `Adobe Inc.`, Product `Adobe Installer` |

## Takeaways so far

- **Obfuscation only hides names.** Class and method names were unreadable, but built-in .NET APIs such as `Environment.FailFast`, `ProcessStartInfo("schtasks.exe")` and `RijndaelManaged` stayed visible. Walking back from a result handler like `FailFast` worked better than trying to decode names, and that is how I found the five checks.
- **The tool's search mode decides what you see.** The same `schtasks` gave 0 hits in one mode and 2 in another. No result does not mean absent from the code; check the search settings first. I did not confirm the exact internal cause.
- **There are two ways to get the same value.** This time I read what the sample decrypted in the debugger: fast, but it requires execution. Reimplementing the decryption is safer and reusable for other values, so it is the next step. I now have a way to choose between them: risk versus reusability.
- **Much of the time went to environment problems.** The `.malware` extension, a file lock and a 32/64-bit mismatch blocked debugging several times. I should check each tool's environment requirements (extension, bitness) before starting.
- **Running a sample needs a procedure.** Network isolation and a snapshot first, then read the value at a breakpoint right before the dangerous call (`Process.Start`), stop immediately and restore. Deciding how far execution may go is the core of dynamic analysis.
- **Detection labels are hints.** Vendors labeled the same hash differently; the final call has to come from the code.

## Limitations

**Scope of the analysis**

- I did not finish the config decryption, so **I have no C2 address, port or USB-spreading file name.** There are no network IOCs yet.
- Of the five anti-analysis checks I opened only the `ip-api.com` one, and **I could not tell which check sent this VM to `FailFast`.**
- Dynamic analysis stopped right before `Process.Start`. **I did not observe the real behavior** (file drop, registry changes, network traffic). Startup registration and similar items rest on reading code.
- Skipping the anti-analysis with `Set Next Statement` is an analyst's manipulation, so the real flow on an infected host may differ.

**Method**

- One sample. It is .NET with standard AES and simple anti-analysis, so it is on the easy side and does not generalize to native or packed samples.
- The network was isolated, so I did not observe C2 behavior.
- Some causes remain unconfirmed (why the search returned 0 hits, the file-lock error).
- No detection rule (YARA) or false-positive check yet.

**How I worked**

- Many of the tools were new to me, so I worked with an AI assistant and got help with tool operation and interpreting hints.

## Next steps

1. Decrypt the config in Python to get the C2, port and file names, and cross-check against the value read in the debugger (`WmiPrvSE`)
2. Confirm in code the startup registration, sandbox-detection DLL, hidden registry keys, process protection and keyboard hooking
3. Observe real behavior (files, registry) with ProcMon and RegShot
4. Write a YARA rule from the confirmed IOCs and check it against clean files
5. Move on to a native or packed sample
