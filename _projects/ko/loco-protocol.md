---
title: "카카오톡 LOCO 프로토콜 리버싱"
summary: "Frida와 IDA로 카카오톡 LOCO 프로토콜의 송수신 함수를 찾아내고, 실시간 패킷을 해석하는 BSON 파서까지 구현"
role: "개인"
tags: ["리버싱", "Frida", "IDA Pro", "안티디버깅"]
cat: re
order: 6
period: "2026.07"
list_title: "카카오톡 LOCO 프로토콜 리버싱"
kind: "report"
finding: "Themida 안티디버깅을 Frida로 우회하고 RTTI 체인으로 송수신 함수를 특정, BSON 파서 구현"
key_num: "31"
key_label: "보고서 쪽수"
---

## 개요
카카오톡 PC 클라이언트(Windows x64)가 사용하는 LOCO 프로토콜의 송수신 구조를 분석했습니다. 2단계로 진행했습니다.

- **1단계**: 송수신 함수(`loco_send` / `loco_recv`)의 호출 경로를 추적하고 31쪽 보고서로 정리
- **2단계**: 송수신 함수를 자동으로 찾고 패킷을 해석하는 BSON 파서 구현

## 분석 환경

- Windows x64 노트북 (Tailscale + RDP로 맥북에서 원격 접속)
- IDA Pro, x64dbg, Frida (Tailscale 경유 원격 계측)
- Themida 언패킹: `unlicense`

## 분석 과정

1. **안티디버깅 대응**: Themida 보호로 x64dbg가 막혀 Frida로 전환. `unlicense`로 KakaoTalk.exe를 언패킹해 정적 분석 가능 상태로 만듦
2. **호출 경로 추적**: `WSASend` / `WSARecv`를 후킹하고 리턴 주소를 따라 상위 함수로 거슬러 올라감
   - `Thread.backtrace`는 오탐이 섞여 나와 `this.returnAddress`로 교체
3. **정적 분석으로 확정**: IDA에서 RTTI 체인(TypeDescriptor `.?AVV2SLStage@libloco@@` → COL → vtable)을 따라가 함수 위치 확인
   - `loco_send` = base + `0x1CF4720`
   - `loco_recv` = base + `0x1CF5A40`

## 결과

- 31쪽 분석 보고서 (IDA 화면 포함)
- `get_packet_function()`: RTTI 메모리 스캔으로 송수신 함수를 자동 탐색 (버전이 바뀌어도 오프셋을 다시 찾지 않도록)
- BSON 파서 (JS + Python): IDA 정적 분석 결과와 대조해 검증, 실시간 `DECUNREAD` 패킷 해석 성공

## 배운 점
동적 분석이 막히면 도구를 바꾸고, 동적으로 찾은 결과는 정적 분석으로 다시 확인해야 믿을 수 있다는 것을 배웠습니다. 호출 스택 결과를 그대로 믿지 않고 오탐 원인을 찾아 방식을 바꾼 경험이 이후 분석 습관이 됐습니다.
