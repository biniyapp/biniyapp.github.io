---
title: "KakaoTalk LOCO Protocol Reverse Engineering"
summary: "Located KakaoTalk's LOCO send/receive functions with Frida and IDA, and built a BSON parser that decodes live packets"
role: "Solo"
tags: ["Reverse Engineering", "Frida", "IDA Pro", "Anti-debugging"]
cat: re
order: 6
period: "2026.07"
list_title: "KakaoTalk LOCO protocol reverse engineering"
kind: "report"
finding: "Bypassed Themida anti-debugging with Frida, pinned the send/receive functions via the RTTI chain, and built a BSON parser"
key_num: "31"
key_label: "report pages"
---

## Overview
Analyzed the send/receive structure of the LOCO protocol used by the KakaoTalk PC client (Windows x64), in two parts.

- **Part 1**: Traced the call chains of the send/receive functions (`loco_send` / `loco_recv`) and wrote a 31-page report
- **Part 2**: Built a BSON parser that locates those functions automatically and decodes packets

## Environment

- Windows x64 laptop (accessed from a MacBook via Tailscale + RDP)
- IDA Pro, x64dbg, Frida (remote instrumentation over Tailscale)
- Themida unpacking: `unlicense`

## Process

1. **Anti-debugging**: Themida protection blocked x64dbg, so I switched to Frida. Unpacked KakaoTalk.exe with `unlicense` for static analysis
2. **Call chain tracing**: Hooked `WSASend` / `WSARecv` and walked up through return addresses
   - `Thread.backtrace` produced false positives, so I replaced it with `this.returnAddress`
3. **Static confirmation**: Followed the RTTI chain in IDA (TypeDescriptor `.?AVV2SLStage@libloco@@` → COL → vtable)
   - `loco_send` = base + `0x1CF4720`
   - `loco_recv` = base + `0x1CF5A40`

## Results

- 31-page analysis report with IDA screenshots
- `get_packet_function()`: finds the send/receive functions by RTTI memory scanning, so offsets need not be re-found per version
- BSON parser (JS + Python): cross-checked against IDA static analysis; successfully decoded live `DECUNREAD` packets

## Takeaways
When dynamic analysis is blocked, switch tools; and a dynamic finding is only trustworthy once static analysis confirms it. Not trusting call-stack output blindly, and changing approach after finding the cause of false positives, became a lasting analysis habit.
