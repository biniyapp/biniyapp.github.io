---
title: "카카오톡 LOCO 프로토콜 리버싱"
summary: "Themida로 보호된 카카오톡 PC에서 LOCO 송수신 함수의 호출 구조를 정적·동적 분석으로 규명하고, RTTI 자동탐색 기반 실시간 패킷 파서까지 구현"
type: personal
role: "개인"
tags: ["리버싱", "Frida", "IDA Pro", "Themida", "RTTI"]
cat: re
order: 6
period: "2026.07"
list_title: "카카오톡 LOCO 프로토콜 리버싱"
kind: "report"
finding: "Themida 안티디버깅을 Frida로 우회하고 RTTI 체인으로 송수신 함수를 특정, BSON 파서 구현"
key_num: "31"
key_label: "보고서 쪽수"
---

| 항목 | 내용 |
|---|---|
| 대상 | `KakaoTalk.exe` (Windows x64, Themida 보호, `unlicense`로 언패킹한 덤프 기준) |
| 정적 분석 | IDA Pro (Hex-Rays) |
| 동적 분석 | Frida (윈도우 노트북의 frida-server에 맥북에서 Tailscale로 원격 attach) |
| 파서 | Python (`frida`, `bson`) |
| 결과물 | 분석 보고서 31쪽 (1부: 호출 구조 검증, 2부: 패킷 파서 구현) |

## 개요
카카오톡 PC 클라이언트가 쓰는 LOCO 프로토콜에서 **메시지를 암호화해 보내는 함수(`loco_send`)와 받아서 복호화하는 함수(`loco_recv`)**가 어디에 있고 어떤 경로로 호출되는지 밝혔습니다. 이어서 그 함수들을 런타임에 자동으로 찾아 후킹하고, 오가는 패킷을 실시간으로 해석하는 파서를 만들었습니다.

## 1부. 송수신 함수 찾기와 호출 구조 검증

### 1-1. 함수 주소 확정: RTTI 체인 수동 역추적
IDA Strings에서 클래스 이름 `.?AVV2SLStage@libloco@@`(TypeDescriptor)를 찾고, Complete Object Locator(COL)를 거쳐 vtable까지 손으로 따라갔습니다. x64 MSVC의 RTTI는 RVA로 서로를 가리켜서 IDA의 자동 xref로는 역참조가 되지 않았기 때문입니다.

| vtable 오프셋 | 슬롯 주소 | 함수 | 식별 |
|---|---|---|---|
| +0x00 | `0x142290CD88` | `sub_141BB4CE0` | 기타 멤버 함수 |
| +0x08 | `0x142290CD90` | `sub_141CF4720` | **loco_send** |
| +0x10 | `0x142290CD98` | `sub_141CF5A40` | **loco_recv** |

다만 두 함수는 가상함수라 `call [vtable+오프셋]` 형태의 간접 호출로만 불립니다. 그래서 정적 분석만으로는 **누가 실제로 호출하는지** 알 수 없었고, 이 부분을 동적 분석으로 보완했습니다.

### 1-2. 디버거가 막혀서 Frida로 전환
x64dbg로 브레이크포인트를 거는 방식은 Themida의 안티디버깅(감시 프로세스의 강제 종료, 하드웨어 브레이크포인트 탐지, 타이밍 검사)에 반복해서 막혔습니다. 그래서 Frida `Interceptor.attach`로 `WSASend`, `WSARecv`, `loco_send`, `loco_recv` 네 곳을 동시에 후킹해 "브레이크포인트 → 반환 지점 확인" 절차를 재현했습니다.

### 1-3. 오탐을 걸러낸 과정: backtrace 대신 실제 반환주소
처음에는 `Thread.backtrace`로 콜스택을 수집했습니다. 그런데 결과에 나온 프레임 일부(`0x141CF58A9` 등)를 IDA로 대조해 보니, `loco_recv`가 아니라 **옆에 있는 다른 함수(`sub_141CF5600`)의 에필로그**였습니다. 스택 프레임이 크고 비표준 언와인딩을 쓰는 함수라 백트레이서가 점프 대상을 반환주소로 잘못 읽은 것입니다.

![그림 1. backtrace 오탐 확인](/assets/img/loco/fig1_backtrace_fp.png)
*그림 1. backtrace가 가리킨 주소가 실제로는 sub_141CF5600의 에필로그였음*

그래서 CPU가 `call` 때 스택에 넣은 값을 그대로 읽는 **`this.returnAddress`**로 바꿔 모든 측정을 다시 했습니다.

### 1-4. 송신 경로
"나에게 쓰기" 채팅방으로 메시지를 **3번 따로 보내** 측정했고, 3번 모두 스레드 ID와 반환주소가 완전히 같았습니다.

| 지점 | 반환주소 | 호출하는 쪽 | 호출 방식 |
|---|---|---|---|
| loco_send | `0x141BB70C4` | `sub_141BB6BB0` | 스택에 저장된 함수 포인터로 간접 호출 |
| WSASend | `0x141CE250E` | `sub_141CE2470` (소켓 송신 래퍼) | IAT 직접 호출 |

![그림 2. loco_send 호출부](/assets/img/loco/fig2_send_callsite.png)
*그림 2. 0x141BB70C4는 sub_141BB6BB0 안의 간접 호출 바로 다음 주소*

`loco_send`에서 `WSASend` 래퍼까지 사이의 경로는 xref로 찾을 수 없었습니다. 따라가 보니 `loco_send` 본문 일부가 `.themida` 섹션으로 점프하는데, 그 구간은 불투명 연산(같은 값을 빼고 다시 더하기), 의미 없는 push/pop 등 **Themida 코드 가상화(VM) 핸들러**의 전형적인 패턴이었습니다. 언패킹은 압축된 원본을 되살리는 것이고 코드 가상화는 원본 명령어 자체를 지워 버리는 것이라, 언패킹 후에도 이 구간은 복원되지 않습니다. 디버추얼라이저 작업은 범위 밖이라 판단해 여기서 정적 분석을 멈췄습니다.

### 1-5. 수신 경로
수신은 IOCP 워커 스레드 2개에서 관측됐고, 역시 3번 모두 같은 주소로 재현됐습니다. 두 호출 지점 모두 `sub_141CD9D10`(IOCP 완료 처리 함수로 추정) 안에 있습니다.

- **경로 B (완전 검증)**: `mov rdi, [rax+10h]` 뒤 `call rdi`. 여기서 쓰인 **오프셋 +0x10이 1-1에서 확정한 loco_recv 슬롯과 정확히 일치**합니다. 정적 분석과 동적 분석이 같은 결론에 닿은, 가장 강한 증거입니다.
- **경로 A (부분 검증)**: 같은 간접 호출 패턴(`call rsi`)이지만 오프셋 일치까지는 확인하지 못했습니다.

![그림 3. 경로 B의 vtable+0x10 호출](/assets/img/loco/fig3_recv_vtable.png)
*그림 3. vtable+0x10을 rdi에 읽어 call rdi로 호출하는 코드 (경로 B)*

### 1-6. 스스로 세웠다가 기각한 가설

| 처음 가설 | 확인 방법 | 결론 |
|---|---|---|
| loco_send가 WSASend로 바로 점프(tail call)한다 | 두 함수의 반환주소 비교 | **기각**: 서로 다른 호출 프레임 |
| backtrace 프레임이 loco_recv 내부 지점이다 | IDA로 소속 함수 확인 | **기각**: 다른 함수의 에필로그를 잘못 읽은 것 |
| loco_recv가 처리 후 WSARecv를 다시 부른다 | 반환주소 재측정, 호출부 확인 | **기각**: 같은 디스패처 안의 형제 분기로 정정 |
| loco_send가 WSASend 래퍼를 직접 부른다 | 래퍼의 xref 7곳 확인 | **기각**: 최소 한 단계 중간 함수 존재 |

### 1-7. 검증 수준 요약

| 항목 | 검증 수준 |
|---|---|
| loco_send / loco_recv 주소 (RTTI 체인) | 확정 (정적) |
| loco_send 호출부 | 확정 (동적, 3회 재현) |
| loco_recv 경로 B (vtable+0x10 일치) | 확정 (정적 + 동적 교차검증) |
| loco_recv 경로 A | 부분 검증 (패턴만 일치) |
| WSASend 호출부 | 확정 (동적, 3회 재현) |
| loco_send ↔ WSASend 래퍼 사이 경로 | 미확정 (Themida 코드 가상화) |
| WSARecv와 loco_recv의 직접 관계 | 미확정 (형제 관계로 추정) |

## 2부. RTTI 자동탐색 기반 실시간 패킷 파서

### 2-1. 주소를 하드코딩하지 않고 런타임에 찾기
카카오톡이 업데이트되면 함수 주소가 바뀝니다. 그래서 1부에서 손으로 따라간 RTTI 체인을 Frida 스크립트로 옮겨, **실행할 때마다 클래스 이름에서 출발해 주소를 다시 찾게** 했습니다.

1. 메모리에서 TypeDescriptor 문자열 `.?AVV2SLStage@libloco@@` 탐색
2. TypeDescriptor 구조체 시작 주소 계산
3. 그 RVA를 가리키는 COL 탐색 (첫 일치만 쓰면 같은 4바이트 값을 가진 엉뚱한 위치를 잡을 수 있어, 시그니처와 범위 검증을 추가)
4. COL을 가리키는 vtable[-1] 탐색
5. vtable +0x08, +0x10에서 함수 주소 추출

런타임 탐색 결과는 IDA 정적 분석과 **같은 주소(`0x141CF4720`, `0x141CF5A40`)**에 도달했습니다.

### 2-2. LOCO 패킷 헤더 (22바이트)

| 오프셋 | 길이 | 필드 | 비고 |
|---|---|---|---|
| 0 | 4B | packetId | uint32 LE |
| 4 | 2B | status | uint16 LE |
| 6 | 11B | method | ASCII, null 패딩 (예: `DECUNREAD`) |
| 17 | 1B | bodyType | |
| 18 | 4B | bodyLength | uint32 LE, BSON 바디 크기 |
| 22 | 가변 | body | BSON |

### 2-3. 실행 결과
송신은 암호화 전 평문을, 수신은 복호화 후 평문을 잡도록 후킹 시점을 다르게 두었고, Frida 메시지로 Python에 넘겨 BSON을 디코딩했습니다. 실제 메시지 수신 순간 훅이 반응해 `DECUNREAD` 패킷(79바이트)을 정상적으로 해석했습니다.

```text
[*] vtable base = 0x142290cd88
[*] loco_send (encrypt) = 0x141cf4720
[*] loco_recv (decrypt) = 0x141cf5a40
[*] hooks installed successfully
[RECV::DECUNREAD] size=79
{'chatId': <비공개>, 'userId': <비공개>, 'watermark': <비공개>, 'serviceId': None, 'status': 0}
```

(계정 식별자는 공개 페이지에서 가렸습니다.)

이 결과는 1부의 결론을 세 가지 면에서 교차검증합니다.

- 정적 분석(IDA)과 런타임 자동탐색이 **같은 주소**에 도달
- 그 주소의 훅이 **실제 송수신 순간에 반응**
- method 이름과 bodyLength가 **실제 바이트와 정확히 맞음**

## 한계

- `loco_send`에서 소켓 송신 래퍼까지의 중간 경로는 Themida 코드 가상화 때문에 재구성하지 못했습니다.
- vtable 슬롯 오프셋(+0x08, +0x10)은 아직 하드코딩입니다. 업데이트로 가상함수 순서가 바뀌면 깨질 수 있어, 함수 프롤로그 패턴으로 교차검증하는 개선이 필요합니다.
- RTTI 탐색은 바이트 패턴 매칭이라 우연 일치 가능성이 남습니다. COL의 다른 필드까지 검증하면 더 견고해집니다.

## 배운 점

- **도구가 막히면 같은 절차를 다른 도구로 재현**: x64dbg가 막힌 상황에서도 Frida의 실제 반환주소로 같은 신뢰도의 추적을 할 수 있었습니다.
- **도구 출력을 그대로 믿지 않기**: backtrace 결과를 IDA로 대조해 오탐을 찾았고, 이후 CPU가 직접 관측한 값만 근거로 썼습니다.
- **확정과 추정을 나눠 적기**: 증명된 것, 정황만 있는 것, 확인하지 못한 것을 표로 구분해 보고서의 신뢰도를 지켰습니다.
