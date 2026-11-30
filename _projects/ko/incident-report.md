---
type: personal
title: "침해사고 분석 보고서 - 메모리 덤프 기반 악성 프로세스 추적"
summary: "Windows 10 메모리 덤프에서 Temp 폴더 실행 악성 프로세스, C2 통신, 예약 작업 기반 재실행 정황을 찾아 타임라인과 IOC로 정리"
role: "개인"
period: "2026.11"
tags: ["DFIR", "메모리 포렌식", "Volatility 3", "타임라인", "IOC"]
cat: dfir
order: 1
list_title: "메모리 덤프 기반 침해사고 분석"
kind: "report"
finding: "Temp 폴더 실행 악성 프로세스의 C2 통신과 재실행 정황을 추적하고, 경보 3건 중 2건을 오탐으로 제외"
key_num: "6"
key_label: "IOC"
---

| 항목 | 내용 |
|---|---|
| 문서 | 침해사고 분석 보고서 v1.0 |
| 작성일 | 2026-11-29 |
| 작성자 | 호서빈 |
| 심각도 | **High** (악성코드 실행, 외부 C2 통신, 재실행 정황) |
| 분석 대상 | 메모리 덤프 1건 (Windows 10 x64, VMware 가상머신) |

> 이 보고서의 모든 시각은 UTC 기준입니다.

## 1. 요약

- **결론**: 사용자 Tammam의 Temp 폴더에서 실행된 `oneetx.exe`가 메모리에 실행 코드를 풀어 놓고, 외부 서버 `77.91.124.20`과 HTTP로 통신한 정황을 확인했습니다.
- **지속성**: 같은 파일이 작업 스케줄러 서비스 아래에서 다시 실행되어, 예약 작업으로 재실행되는 것으로 판단됩니다 (직접 근거는 미확보).
- **악성코드 종류**: 실행 경로와 행위가 공개 샌드박스의 Amadey 로더 보고서와 일치합니다. 이 덤프만으로는 확정하지 않았습니다.

## 2. 분석 환경

| 항목 | 값 |
|---|---|
| 분석 도구 | Volatility 3 Framework 2.28.2, grep, shasum (macOS) |
| 증거 | `MemoryDump.mem` |
| 증거 SHA256 | `2b3cedfd0b0573e174ab97d38f8cde09fa7c8d3154205cde514aee6e7cc4c9d2` |
| 자동화 | 플러그인 결과를 마크다운 보고서로 모으는 셸 스크립트 직접 작성 |

## 3. 대상 시스템

| 항목 | 값 | 근거 |
|---|---|---|
| OS | Windows 10 x64 (빌드 19041) | windows.info |
| 메모리 수집 시각 | 2023-05-21 23:02:39 UTC | windows.info SystemTime |
| 환경 | VMware 가상머신 | vmtoolsd.exe 실행 |
| 사용자 | Tammam | 실행 파일 경로 |
| IP | 192.168.190.141 (내부망), 10.0.85.2 (VPN 터널) | windows.netscan |

## 4. 타임라인 (UTC)

![그림 1. 프로세스 관계도](/assets/img/incident/fig1_process_tree.png)
*그림 1. 프로세스 관계도*

| 시각 | 행위 | 근거 |
|---|---|---|
| 22:27:10 | 시스템 부팅 | pslist: System 생성 시각 |
| 22:30:28 | 사용자 로그온 (explorer.exe 실행) | pstree: userinit → explorer |
| **22:30:56** | **`oneetx.exe`(PID 5896) 실행.** 부모 PID 8844는 프로세스 목록에 없음 | pslist, pstree |
| **22:31:53** | **`oneetx.exe`가 `rundll32.exe`(PID 7732, SysWOW64) 생성** | pstree |
| 22:36:09 | Outline VPN 실행 (정상 프로그램) | pstree: Program Files (x86)\Outline |
| 22:43:56 | FTK Imager 실행 (대응자의 수집 도구로 추정) | pslist |
| **23:01:22** | **`oneetx.exe`(5896) → `77.91.124.20:80` TCP 연결** | netscan |
| 23:02:28 | FTK Imager 재실행 | pslist |
| 23:02:39 | 메모리 수집 시점 | windows.info |
| **23:03:00** | **`oneetx.exe`(PID 5480) 재실행.** 부모는 `svchost.exe -k netsvcs`(PID 448) | pstree, cmdline |

> 23:03:00은 수집 시점보다 늦은 시각으로 기록되어 있습니다. 시각 정보의 신뢰도는 한계 항목을 참고하세요.

## 5. 상세 분석

### 5-1. 프로세스: 왜 oneetx.exe인가

| 관찰 | 의미 |
|---|---|
| 경로 `C:\Users\Tammam\AppData\Local\Temp\c3912af058\oneetx.exe` | 정상 프로그램이 설치되지 않는 Temp 하위의 무작위 이름 폴더 |
| Wow64 = True | 64비트 OS에서 32비트로 실행 |
| 부모 PID 8844가 목록에 없음 | 실행한 프로세스(드로퍼로 추정)는 이미 종료됨 |
| 자식 `rundll32.exe`, 명령줄 인자 없음 | 악성코드가 DLL이나 코드를 실행할 때 자주 쓰는 정상 바이너리 |

![그림 2. windows.pstree — oneetx.exe 2개와 자식 rundll32.exe (전체 경로는 pstree의 Audit 열에서 확인)](/assets/img/incident/fig2_pstree.png)
*그림 2. windows.pstree — oneetx.exe 2개와 자식 rundll32.exe (전체 경로는 pstree의 Audit 열에서 확인)*

### 5-2. 메모리: 언패킹 흔적
`windows.malware.malfind` 결과, PID 5896의 `0x400000~0x437fff` 영역이 다음 조건을 모두 만족했습니다.

- 보호 속성 `PAGE_EXECUTE_READWRITE` (쓰기와 실행이 동시에 가능)
- 파일과 연결되지 않은 private 메모리 (VadS)
- 시작 바이트가 `4D 5A` (MZ 헤더)

![그림 3. windows.malware.malfind — PID 5896의 RWX 영역과 MZ 헤더](/assets/img/incident/fig3_malfind.png)
*그림 3. windows.malware.malfind — PID 5896의 RWX 영역과 MZ 헤더*

즉 파일에서 그대로 로드된 코드가 아니라, **실행 중에 메모리에서 PE를 풀어 놓은 것**으로 판단합니다 (패킹·언패킹 기법).

### 5-3. 네트워크: C2 통신

| 항목 | 값 | 근거 |
|---|---|---|
| 연결 | 10.0.85.2:55462 → 77.91.124.20:80 (CLOSED) | netscan, Owner = oneetx.exe(5896) |
| URL | `http://77.91.124.20/store/games/index.php` (3회) | 메모리 문자열 검색 |
| 추가 경로 | `http://77.91.124.20/DSC01491/` (2회, 용도 미확인) | 메모리 문자열 검색 |

![그림 4. windows.netscan — oneetx.exe(5896)의 77.91.124.20:80 연결](/assets/img/incident/fig4_netscan.png)
*그림 4. windows.netscan — oneetx.exe(5896)의 77.91.124.20:80 연결*

![그림 5. 메모리 문자열 검색 — C2 URL 출현 횟수](/assets/img/incident/fig5_url.png)
*그림 5. 메모리 문자열 검색 — C2 URL 출현 횟수*

평문 HTTP(80)로 PHP 페이지에 접속한 것은 로더형 악성코드가 C2에 감염 정보를 보내고 명령을 받는 전형적인 형태입니다.

### 5-4. 지속성: 예약 작업 재실행 정황

- 두 번째 `oneetx.exe`(5480)의 부모가 `svchost.exe -k netsvcs`입니다. 이 그룹에는 작업 스케줄러(Schedule) 서비스가 포함됩니다.
- 공개 샌드박스 분석에서 같은 경로의 `oneetx.exe`는 `schtasks /Create /SC MINUTE /MO 1 /TN oneetx.exe`로 1분마다 자신을 실행하는 작업을 만들었습니다.
- Run 레지스트리 키에서는 관련 값이 발견되지 않았습니다.

→ **예약 작업 기반 지속성으로 판단하지만, 덤프 안에서 schtasks 명령이나 작업 파일을 직접 찾지는 못했습니다.**

### 5-5. 오탐으로 판단한 항목

| 대상 | 의심 이유 | 판단 |
|---|---|---|
| malfind: RuntimeBroker.exe (5704) | 실행 가능 private 영역 | 영역 전체가 0. 코드나 PE 흔적이 없어 **오탐** |
| malfind: smartscreen.exe (7540) | RWX 영역 | 정상 경로, 수집 직전 실행, 레지스터를 저장하는 트램펄린 코드 → **오탐 가능성 높음** |
| Outline.exe / tun2socks.exe | 외부 443 통신, 32비트 | 정상 설치 경로의 VPN 클라이언트. 사용자 VPN으로 **정상** |
| FTK Imager.exe | 수집 직전 실행 | 메모리 수집 도구. **대응자 행위** |

## 6. IOC

| 유형 | 값 | 비고 |
|---|---|---|
| IP | `77.91.124.20` | C2 |
| URL | `http://77.91.124.20/store/games/index.php` | C2 |
| URL | `http://77.91.124.20/DSC01491/` | 용도 미확인 |
| 파일 경로 | `C:\Users\Tammam\AppData\Local\Temp\c3912af058\oneetx.exe` | |
| SHA256 | `8d5d5bbdccb82a10ac28e2779ba0821f12da3e1f08f03ec467ce213a6fccf38c` | 메모리 매핑 이미지(ImageSectionObject) 기준. **디스크 원본 해시와 다름** |
| SHA256 | `0c4f8505f12acae6e1598a2f73e64cfa8c1d0ee19841f441e77c2d7d39711f77` | malfind로 추출한 언패킹 영역 |

## 7. MITRE ATT&CK

| 기법 | ID | 근거 수준 |
|---|---|---|
| Obfuscated Files: Software Packing | T1027.002 | 직접 근거 (malfind) |
| System Binary Proxy Execution: Rundll32 | T1218.011 | 직접 근거 (pstree) |
| Application Layer Protocol: Web Protocols | T1071.001 | 직접 근거 (netscan, 문자열) |
| Scheduled Task | T1053.005 | 정황 (부모 프로세스 + 공개 분석) |

## 8. 대응 권고

1. **격리**: 해당 단말을 네트워크에서 분리
2. **차단**: 방화벽·프록시에서 `77.91.124.20` 차단, 같은 IP로 통신한 다른 단말 조회
3. **제거**: `oneetx` 예약 작업과 `c3912af058` 폴더 삭제 후 재실행 여부 확인
4. **자격 증명 교체**: 로더가 정보 탈취형 악성코드를 추가로 내려받는 경우가 많으므로, 브라우저에 저장된 계정 비밀번호 변경을 권고
5. **추가 수집**: 디스크 이미지를 확보해 최초 유입 경로(드로퍼, PID 8844)와 작업 파일을 확인

## 9. 탐지 룰

분석에서 확인한 행위 3가지를 Sigma 룰로 옮겼습니다. 저장소: [biniyapp/detection-rules](https://github.com/biniyapp/detection-rules)

| 룰 | 로그 | 잡는 행위 | 근거 |
|---|---|---|---|
| Temp 실행 파일의 1분 간격 예약 작업 등록 | Sysmon EID 1 | `schtasks /create ... minute`, 대상이 `\AppData\Local\Temp\` | 5-4 (공개 분석 기반) |
| Temp 실행 파일이 인자 없는 rundll32 실행 | Sysmon EID 1 | 부모가 Temp 경로, `rundll32.exe`에 `,` 인자 없음 | 5-1 (pstree) |
| Temp 실행 파일의 외부 80 포트 연결 | Sysmon EID 3 | Temp 경로 실행 파일, 사설 대역 제외, 목적지 포트 80 | 5-3 (netscan) |

`sigma check`로 문법을 검증하고 Splunk 쿼리로 변환되는 것까지 확인했습니다. **실제 이벤트 로그로 탐지율·오탐률을 측정하지는 않았으므로**, 임계값과 제외 조건은 이 사례에서 추론한 초안입니다.

## 10. 한계

- **메모리만 분석**: 최초 유입 경로(PID 8844)와 디스크의 작업 파일은 확인하지 못했습니다.
- **시각 불일치**: 부팅보다 먼저 생성된 프로세스, 수집 시점보다 늦은 프로세스(5480), 프로세스보다 먼저 생성된 소켓이 있습니다. 시각만으로 순서를 단정하지 않았습니다.
- **지속성 직접 근거 없음**: schtasks 문자열은 ASCII로만 검색했고, UTF-16 검색은 하지 않았습니다.
- **일부 플러그인 결과 없음**: rundll32(7732)의 DLL 목록이 비어 있었고, 프로세스 덤프(pslist --dump)는 0바이트로 실패했습니다.
- **악성코드 종류 미확정**: Amadey 판단은 실행 경로와 행위가 공개 분석과 같다는 데 근거합니다. 해시 일치나 RedLine Stealer 본체는 확인하지 못했습니다.

## 배운 점
경보 하나를 근거로 결론을 내리지 않고, 프로세스·메모리·네트워크 세 근거가 같은 프로세스를 가리킬 때 판단했습니다. malfind 결과 3건 중 2건은 오탐이었는데, 오탐을 걸러낸 이유까지 남기는 것이 관제 보고서의 신뢰도를 만든다는 것을 확인했습니다.

<p class="src">분석에 사용한 메모리 덤프는 CyberDefenders <a href="https://cyberdefenders.org/blueteam-ctf-challenges/redline/">RedLine Lab</a>의 공개 실습 자료입니다.</p>
