---
title: "지뢰게임 리버싱 - 지뢰 배치 코드 추적과 바이너리 패치"
summary: "윈도우 지뢰찾기(winmine.exe)에서 지뢰를 배치하는 코드를 rand 호출부터 역추적해 찾고, 명령어 하나를 패치해 지뢰가 생기지 않게 만들기"
type: personal
role: "개인"
period: "2026.07"
tags: ["리버싱", "IDA Pro", "x32dbg", "바이너리 패치"]
list_title: "지뢰게임 리버싱 (바이너리 패치)"
kind: "report"
finding: "지뢰 배치 코드를 rand 호출부터 역추적해 찾고, 명령어 3바이트 NOP 패치로 지뢰 0개"
key_num: "3"
key_label: "패치 바이트"
cat: re
order: 7
---

## 개요
윈도우 XP 지뢰찾기(`winmine.exe`, 32비트)에서 **지뢰를 배치하는 코드**를 찾아내고, 그 코드를 패치해 판에 지뢰가 하나도 생기지 않게 만들었습니다.

| 항목 | 내용 |
|---|---|
| 대상 | `winmine.exe` (32비트 PE) |
| 정적 분석 | IDA Pro |
| 동적 분석·패치 | x32dbg |
| 핵심 결과 | `0x010036FA`의 3바이트 패치로 지뢰 0개 |

## 1. 가설: 지뢰는 무작위니까 rand를 쓸 것이다
지뢰 위치는 매 판 달라지므로, 프로그램이 C 런타임의 난수 함수를 쓸 거라고 가정했습니다. IDA의 Imports 탭에서 `msvcrt`의 `srand`, `rand`가 가져와져 있는 것을 확인했습니다.

![그림 1. Imports 탭의 srand, rand](/assets/img/winmine/fig1_imports.png)
*그림 1. IDA Imports 탭에서 msvcrt의 srand, rand 확인*

## 2. rand를 부르는 함수 찾기
`rand`의 xref를 따라가면, 이를 직접 호출하는 함수는 `sub_1003940` 하나입니다. 이 함수는 `rand()` 결과를 인자로 나눈 나머지(`idiv` 후 `edx`)를 돌려주는, 즉 **`rand() % n`** 래퍼입니다.

다시 `sub_1003940`의 xref를 따라가면 호출부는 `sub_100367A` 안의 두 곳뿐입니다.

![그림 2. sub_1003940의 xref](/assets/img/winmine/fig2_xref.png)
*그림 2. sub_1003940을 부르는 곳은 sub_100367A 안의 두 곳*

## 3. 지뢰 배치 루프 해석
두 번의 호출이 각각 판의 가로·세로를 인자로 받아 **x, y 좌표를 뽑는** 구조여서, 이 부분을 지뢰 배치 루프로 판단했습니다.

![그림 3. 지뢰 배치 루프](/assets/img/winmine/fig3_place.png)
*그림 3. sub_100367A의 지뢰 배치 루프 (loc_10036C7)*

```nasm
push dword_1005334              ; 가로(width)
call sub_1003940                ; x = rand() % width
push dword_1005338              ; 세로(height)
mov  esi, eax / inc esi
call sub_1003940                ; y = rand() % height
inc  eax
mov  ecx, eax / shl ecx, 5      ; 한 행 = 32바이트
test byte_1005340[ecx+esi], 80h ; 이미 지뢰가 있으면
jnz  short loc_10036C7          ;   좌표를 다시 뽑음
or   byte ptr [eax], 80h        ; ★ 해당 칸에 지뢰 비트(0x80) 설정
dec  dword_1005330              ; 남은 지뢰 개수 감소
jnz  short loc_10036C7          ; 다 놓을 때까지 반복
```

이 코드에서 알아낸 판의 메모리 구조는 이렇습니다.

- 판은 `0x1005340`부터 시작하는 바이트 배열이고, 한 행은 32바이트입니다.
- 칸의 최상위 비트 `0x80`이 지뢰 여부입니다.
- 같은 칸이 두 번 뽑히면 좌표를 다시 뽑아, 지정한 개수만큼 지뢰를 놓습니다.

## 4. 패치: 지뢰 비트를 세우지 않게 만들기
지뢰를 표시하는 명령어 `or byte ptr [eax], 80h`(`0x010036FA`, 바이트 `80 08 80`)를 x32dbg에서 `90 90 90`(NOP 3개)으로 바꿨습니다. 개수를 세는 `dec`는 그대로 두었기 때문에 루프는 정상적으로 끝나고, 판에는 지뢰 비트가 하나도 남지 않습니다.

![그림 4. x32dbg에서 NOP 패치](/assets/img/winmine/fig4_patch.png)
*그림 4. 0x010036FA의 3바이트를 NOP으로 패치*

![그림 5. 패치 결과](/assets/img/winmine/fig5_result.png)
*그림 5. 칸 하나만 눌러도 판 전체가 열림 (지뢰 0개)*

## 배운 점

- **가설 → Imports → xref 역추적**: 기능("무작위 배치")에서 출발해 그 기능이 반드시 쓰는 API를 찾고, 호출 관계를 거꾸로 따라가는 방식이 큰 바이너리에서도 목표 코드를 빨리 좁혀 줍니다.
- **데이터 구조까지 읽기**: 명령어만이 아니라 판의 메모리 배치(행 32바이트, 0x80 비트)를 이해해야 어디를 고칠지 정확히 고를 수 있었습니다.
- **최소 패치**: 루프 조건(`dec`, `jnz`)은 건드리지 않고 표시 명령어 하나만 바꿔, 프로그램의 다른 흐름이 깨지지 않게 했습니다.
