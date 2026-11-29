---
title: "KakaoTalk LOCO Protocol Reverse Engineering"
summary: "Mapped the call structure of the LOCO send/receive functions in Themida-protected KakaoTalk PC with static and dynamic analysis, then built a live packet parser using runtime RTTI discovery"
type: personal
role: "Solo"
tags: ["Reverse Engineering", "Frida", "IDA Pro", "Themida", "RTTI"]
cat: re
order: 6
period: "2026.07"
list_title: "KakaoTalk LOCO protocol reverse engineering"
kind: "report"
finding: "Bypassed Themida anti-debugging with Frida, pinned the send/receive functions via the RTTI chain, and built a BSON parser"
key_num: "31"
key_label: "report pages"
---

| Item | Detail |
|---|---|
| Target | `KakaoTalk.exe` (Windows x64, Themida-protected, analyzed from an `unlicense` unpacked dump) |
| Static analysis | IDA Pro (Hex-Rays) |
| Dynamic analysis | Frida (frida-server on a Windows laptop, attached remotely from a MacBook over Tailscale) |
| Parser | Python (`frida`, `bson`) |
| Deliverable | 31-page report (Part 1: call structure, Part 2: packet parser) |

## Overview
Located where the KakaoTalk PC client **encrypts and sends (`loco_send`) and receives and decrypts (`loco_recv`)** LOCO messages, and how they are called. Then hooked those functions, found automatically at runtime, to decode live packets.

## Part 1. Finding the functions and verifying the call structure

### 1-1. Pinning addresses by walking the RTTI chain by hand
Starting from the class name `.?AVV2SLStage@libloco@@` (TypeDescriptor) in IDA Strings, I walked through the Complete Object Locator (COL) to the vtable manually, because x64 MSVC RTTI uses RVAs that IDA's automatic xrefs do not resolve.

| vtable offset | Slot address | Function | Identity |
|---|---|---|---|
| +0x00 | `0x142290CD88` | `sub_141BB4CE0` | Other member |
| +0x08 | `0x142290CD90` | `sub_141CF4720` | **loco_send** |
| +0x10 | `0x142290CD98` | `sub_141CF5A40` | **loco_recv** |

As virtual functions they are only reached through `call [vtable+offset]`, so static analysis alone could not show **who actually calls them**. Dynamic analysis filled that gap.

### 1-2. Switching to Frida when the debugger was blocked
Breakpoints in x64dbg repeatedly failed against Themida's anti-debugging (watchdog termination, hardware breakpoint detection, timing checks). I hooked `WSASend`, `WSARecv`, `loco_send` and `loco_recv` at once with Frida `Interceptor.attach` to reproduce the "breakpoint, then check the return site" procedure.

### 1-3. Filtering a false positive: real return addresses instead of backtrace
At first I collected call stacks with `Thread.backtrace`. Checking some frames (e.g. `0x141CF58A9`) in IDA showed they were not in `loco_recv` but in **the epilogue of a neighboring function (`sub_141CF5600`)**. Its large frame and non-standard unwinding made the backtracer mistake a jump target for a return address.

![Figure 1. Backtrace false positive](/assets/img/loco/fig1_backtrace_fp.png)
*Figure 1. The backtrace address was actually in the epilogue of sub_141CF5600*

I re-ran every measurement with **`this.returnAddress`**, the value the CPU pushed on `call`.

### 1-4. Send path
Measured over **three separate messages** in the "chat with myself" room; thread IDs and return addresses were identical all three times.

| Point | Return address | Caller | Call type |
|---|---|---|---|
| loco_send | `0x141BB70C4` | `sub_141BB6BB0` | Indirect call through a stored function pointer |
| WSASend | `0x141CE250E` | `sub_141CE2470` (socket send wrapper) | Direct call through the IAT |

![Figure 2. loco_send call site](/assets/img/loco/fig2_send_callsite.png)
*Figure 2. 0x141BB70C4 is right after an indirect call inside sub_141BB6BB0*

The path from `loco_send` to the send wrapper could not be found with xrefs. Part of `loco_send` jumps into the `.themida` section, where the code shows typical **Themida code virtualization (VM) handler** patterns: opaque arithmetic that subtracts and re-adds the same value, and meaningless push/pop. Unpacking restores compressed original code, while virtualization deletes the original instructions, so this region stays virtualized after unpacking. Devirtualization was out of scope, so static analysis stopped there.

### 1-5. Receive path
Receives were observed on two IOCP worker threads, again identical across three runs. Both call sites are inside `sub_141CD9D10` (likely an IOCP completion dispatcher).

- **Path B (fully verified)**: `mov rdi, [rax+10h]` followed by `call rdi`. The **+0x10 offset matches the loco_recv slot pinned in 1-1**: static and dynamic analysis agree, the strongest evidence in the report.
- **Path A (partially verified)**: same indirect pattern (`call rsi`), but the offset match was not confirmed.

![Figure 3. vtable+0x10 call on path B](/assets/img/loco/fig3_recv_vtable.png)
*Figure 3. vtable+0x10 loaded into rdi and called with call rdi (path B)*

### 1-6. Hypotheses I set and rejected

| Initial hypothesis | How it was checked | Result |
|---|---|---|
| loco_send tail-calls WSASend | Compared return addresses | **Rejected**: separate call frames |
| Backtrace frames are inside loco_recv | Checked owning function in IDA | **Rejected**: misread epilogue of another function |
| loco_recv re-arms WSARecv after processing | Re-measured return addresses, checked call sites | **Rejected**: sibling branches in the same dispatcher |
| loco_send calls the WSASend wrapper directly | Checked the wrapper's 7 xrefs | **Rejected**: at least one intermediate function |

### 1-7. Verification summary

| Item | Level |
|---|---|
| loco_send / loco_recv addresses (RTTI chain) | Confirmed (static) |
| loco_send call site | Confirmed (dynamic, reproduced 3 times) |
| loco_recv path B (vtable+0x10 match) | Confirmed (static and dynamic cross-check) |
| loco_recv path A | Partial (pattern match only) |
| WSASend call site | Confirmed (dynamic, reproduced 3 times) |
| Path between loco_send and the send wrapper | Unconfirmed (Themida virtualization) |
| Direct link between WSARecv and loco_recv | Unconfirmed (likely siblings) |

## Part 2. Live packet parser with runtime RTTI discovery

### 2-1. Finding addresses at runtime instead of hardcoding
Addresses change with every KakaoTalk update, so I moved the manual RTTI walk from Part 1 into a Frida script that **re-discovers the addresses from the class name on every run**.

1. Search memory for the TypeDescriptor string `.?AVV2SLStage@libloco@@`
2. Compute the start of the TypeDescriptor structure
3. Find the COL that points to that RVA (taking the first match can hit an unrelated 4-byte value, so signature and range checks were added)
4. Find vtable[-1], which points to the COL
5. Read function addresses at vtable +0x08 and +0x10

Runtime discovery reached **the same addresses as IDA (`0x141CF4720`, `0x141CF5A40`)**.

### 2-2. LOCO packet header (22 bytes)

| Offset | Size | Field | Note |
|---|---|---|---|
| 0 | 4B | packetId | uint32 LE |
| 4 | 2B | status | uint16 LE |
| 6 | 11B | method | ASCII, null-padded (e.g. `DECUNREAD`) |
| 17 | 1B | bodyType | |
| 18 | 4B | bodyLength | uint32 LE, BSON body size |
| 22 | variable | body | BSON |

### 2-3. Result
Hooks capture plaintext before encryption on send and after decryption on receive, then pass it to Python via Frida messages for BSON decoding. The hook fired the moment a real message arrived and decoded a `DECUNREAD` packet (79 bytes) correctly.

```text
[*] vtable base = 0x142290cd88
[*] loco_send (encrypt) = 0x141cf4720
[*] loco_recv (decrypt) = 0x141cf5a40
[*] hooks installed successfully
[RECV::DECUNREAD] size=79
{'chatId': <redacted>, 'userId': <redacted>, 'watermark': <redacted>, 'serviceId': None, 'status': 0}
```

(Account identifiers are redacted on this public page.)

This cross-checks Part 1 in three ways:

- Static analysis (IDA) and runtime discovery reached **the same addresses**
- Hooks at those addresses **fired on real send/receive events**
- The method name and bodyLength **matched the actual bytes**

## Limitations

- The path from `loco_send` to the socket send wrapper could not be reconstructed because of Themida code virtualization.
- vtable slot offsets (+0x08, +0x10) are still hardcoded and could break if an update reorders virtual functions; cross-checking with function prologue patterns would make this sturdier.
- RTTI discovery relies on byte-pattern matching and can still hit coincidental matches; validating more COL fields would help.

## Takeaways

- **When a tool is blocked, reproduce the procedure with another**: Frida's real return addresses gave the same confidence as debugger tracing.
- **Don't take tool output at face value**: cross-checking backtrace results in IDA exposed a false positive, and from then on only CPU-observed values were used as evidence.
- **Separate what is proven from what is inferred**: tables distinguishing confirmed, circumstantial and unverified points kept the report trustworthy.
