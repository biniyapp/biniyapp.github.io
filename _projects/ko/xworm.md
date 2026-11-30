---
title: "XWorm RAT 악성코드 분석 (진행 중)"
summary: "Adobe 설치 파일로 위장한 실제 XWorm RAT 샘플을 dnSpy로 정적·동적 분석해 안티 분석 검사, 예약 작업 지속성, 설정 암호화 방식을 확인"
type: personal
role: "개인"
period: "2026.11 ~ 진행 중"
tags: ["악성코드 분석", ".NET", "dnSpy", "RAT", "FLARE-VM"]
cat: malware
order: 2
list_title: "XWorm RAT 악성코드 분석 (진행 중)"
kind: "malware"
finding: "안티 분석 검사 5개를 디버거로 우회해 예약 작업 지속성을 확인하고, AES-256 설정 암호화 방식을 파악"
key_num: "5"
key_label: "안티 분석 검사"
---

> 분석 대상: Adobe 설치 파일로 위장한 XWorm RAT 샘플(SHA256은 아래 표). 실제로 유포된 샘플이며, 분석은 네트워크를 격리한 VM에서만 했습니다. **설정값 복호화(C2 주소 등)는 아직 진행 중입니다.**

| 항목 | 내용 |
|---|---|
| SHA256 | `ced525930c76834184b4e194077c8c4e7342b3323544365b714943519a0f92af` |
| 내부 이름 | `xWmDDA.exe` (버전 2.12.0.20) |
| 크기·형식 | 85.50 KiB, PE32, VB.NET (.NET Framework 4.0) |
| VirusTotal | 71개 엔진 중 61개 탐지, 패밀리 라벨 `xworm` |
| 분석 환경 | VirtualBox FLARE-VM (Windows 11), Host-only 네트워크, 분석 전 스냅샷 |
| 도구 | Detect It Easy, dnSpyEx (정적 분석 32비트, 디버깅 64비트), VirusTotal |

## 1. 1차 식별 (Detect It Easy)

| 결과 | 의미 |
|---|---|
| VB.NET, .NET Framework 4.0 | IL로 컴파일된 관리형 코드라 dnSpy로 소스에 가깝게 디컴파일 가능 |
| `Malware: XWorm (3.0-5.0) [Obfuscated]` | DIE 시그니처와 일치 |
| `Obfuscation [Modified EP + Bad namings]` | 진입점 변경, 클래스·메서드 이름 난독화 |
| `Anti analysis [Anti-debug + Anti-SandBoxie + Anti-VM]` | 디버거, 샌드박스, VM 탐지 코드 추정 (휴리스틱이라 코드로 재확인 필요) |

![그림 1. Detect It Easy 결과](/assets/img/xworm/xworm-1-die.png)
*그림 1. DIE 결과. VB.NET, .NET Framework(CLR 4.0.30319), 그리고 `(Heur)` 휴리스틱으로 잡힌 XWorm 시그니처, 난독화, 안티 분석*

VirusTotal에서는 업체마다 라벨이 갈렸습니다(XWorm, AsyncRAT, njRAT, CoinMiner 등). 비슷한 .NET RAT끼리 코드가 닮아 생기는 현상으로 추정하며(확인하지는 못했습니다), **한 업체의 이름만 믿지 않고 코드로 직접 확인**하는 방향으로 진행했습니다.

![그림 2. VirusTotal 탐지 결과](/assets/img/xworm/xworm-1-virustotal.png)
*그림 2. 71개 엔진 중 61개가 악성으로 분류. 업체별 라벨이 XWorm, AsyncRAT, njRAT, CoinMiner로 갈림*

## 2. 위장과 컴파일 정보

- **위장**: 어셈블리 속성에 `Adobe Installer`, `Adobe Inc.`가 적혀 있습니다. 파일 속성의 이름표일 뿐, 크기(85KB)와 서명 부재로 보아 실제 Adobe 파일이 아닙니다.
- **컴파일 시각**: PE 헤더 타임스탬프 `0x65DBC4F4` = **2024-02-25 22:53:40 UTC**. dnSpy는 이 값을 VM의 시간대(KST)로 바꿔 `2024-02-26 07:53:40`으로 보여 주므로, 9시간을 빼서 UTC로 맞췄습니다.

![그림 3. dnSpy의 모듈 헤더](/assets/img/xworm/xworm-2-header.png)
*그림 3. 진입점(Entry point)과 타임스탬프 `65DBC4F4 (2024-02-26 07:53:40, VM 시간대)`*

## 3. 안티 분석: FailFast 직전의 검사 5개
난독화로 이름은 읽을 수 없어서, **결과를 처리하는 곳**부터 찾았습니다. 검사에 걸리면 프로그램을 즉시 종료하는 `Environment.FailFast`를 검색하자, 바로 위에 검사 호출이 모여 있었습니다.

```text
if (!검사A() && !검사B())     ← 한 줄에 검사 2개
  if (!검사C())
    if (!검사D())
      if (!검사E())
        return;               ← 모두 통과하면 정상 진행
Environment.FailFast(null);   ← 하나라도 걸리면 즉시 종료
```

`if` 문은 4개지만 **서로 다른 검사 메서드는 5개**입니다. 이 중 내용을 열어 확인한 검사는 하나로, `http://ip-api.com/line/?fields=hosting`을 조회해 응답에 `true`가 있으면 호스팅(데이터센터) IP로 보는 검사입니다. 인터넷이 막힌 VM에서는 예외가 나 `false`를 돌려주므로, 이 VM에서 `FailFast`에 도달시킨 검사는 이것이 아니었을 가능성이 큽니다(추정). 어느 검사가 걸렸는지는 특정하지 못했습니다.

![그림 4. FailFast 직전의 검사와 ip-api 검사](/assets/img/xworm/xworm-3-failfast.png)
*그림 4. 중첩된 `if (!검사())`와 `Environment.FailFast(null)`(201행)에서 멈춘 화면. 아래는 `ip-api.com`으로 호스팅 IP를 조회하는 검사 메서드*

진입점 메서드는 시작 직후 `Thread.Sleep(설정값 * 1000)`으로 대기합니다. 실행 시간이 짧은 샌드박스를 피하려는 의도로 보이며, 대기 시간은 설정 클래스의 정수 필드(`3`)에서 오는 것으로 보이지만 이 필드가 맞는지는 확인하지 못했습니다.

![그림 5. 진입점의 Thread.Sleep](/assets/img/xworm/xworm-3-sleep.png)
*그림 5. 진입점 메서드의 `Thread.Sleep` 줄(24행). 이 아래에서 암호화된 설정값을 복호화 함수에 통과시킴*

## 4. 지속성: 예약 작업 (디버거로 확인)
`schtasks`를 쓰는 코드(`new ProcessStartInfo("schtasks.exe")`, `/create ... /tn ... /tr`)를 찾았지만, 작업 이름과 경로는 **암호화된 설정 필드**에서 가져와 코드만으로는 값이 보이지 않았습니다. 창을 숨기고(`WindowStyle = Hidden`) 실행하며, 관리자 권한 여부에 따라 `/RL HIGHEST`가 붙는 분기와 붙지 않는 분기로 나뉩니다.

![그림 6. schtasks 명령을 만드는 코드](/assets/img/xworm/xworm-4-schtasks-code.png)
*그림 6. `/tn` 자리에 암호화된 필드의 값(`GetFileNameWithoutExtension`)이 들어감. 하단 검색은 `Number/String` 모드*

그래서 샘플이 스스로 복호화한 결과를 읽기로 했습니다.

1. `Process.Start` 직전 줄에 중단점 설정
2. 실행하면 안티 분석 검사에 걸려 `FailFast` 줄(201행)로 떨어지므로, 그 줄에도 중단점을 걸어 멈춘 뒤 **Set Next Statement로 바로 아래의 `}`로 실행 위치를 옮겨 건너뜀**
3. 중단점에서 `Locals` 창의 `Arguments` 확인
4. 예약 작업이 실제로 만들어지기 전에 **`Shift+F5`로 중지**하고, 스냅샷으로 VM 복원

| 항목 | 값 |
|---|---|
| 예약 작업 이름 (`/tn`) | `WmiPrvSE` |
| 실행 파일 (`/tr`) | `C:\Users\<사용자>\AppData\Roaming\WmiPrvSE.exe` |
| 반복 주기 | 1분마다 (`/sc minute /mo 1`) |

`WmiPrvSE`는 정상 Windows 프로세스(WMI Provider Host)와 같은 이름이라, **정상 프로세스로 위장**하려는 선택으로 보입니다. 이 실행에서는 `/RL HIGHEST`가 없는 분기로 진행됐고, 작업 이름은 두 분기 모두 같은 필드에서 옵니다.

![그림 7. 중단점에서 읽은 Arguments](/assets/img/xworm/xworm-4-arguments.png)
*그림 7. `Process.Start` 직전의 `Locals` 창. `FileName`은 `schtasks.exe`, `Arguments`에 `/tn "WmiPrvSE"`가 보임(`/tr` 뒤는 창에서 잘려 값 칸에서 따로 확인)*

같은 메서드의 아래쪽에는 `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`에 같은 이름으로 값을 쓰는 코드(시작 프로그램 등록)가 있고, 위쪽에는 읽은 바이트를 `/tr`에 쓰이는 경로(`text`)에 `File.WriteAllBytes`로 기록하는 코드가 있습니다. 둘 다 **코드를 읽어서 확인한 것이며 실행으로 검증하지는 않았습니다.** 읽는 대상이 샘플 자신인지도 확인하지 못했습니다.

![그림 8. 중단점과 Run 키 등록 코드](/assets/img/xworm/xworm-4-runkey.png)
*그림 8. `Process.Start`(100행)에서 멈춘 화면과, 아래쪽(108행)의 `Registry...OpenSubKey("...\Run").SetValue(...)` 코드*

**막혔던 점과 해결**

| 증상 | 원인 | 해결 |
|---|---|---|
| `schtasks` 검색 결과 0개 | 검색 대상이 이름(식별자) 모드였던 것으로 **추정** | `Number/String` 모드로 바꿔 메서드 안의 문자열 상수 검색 |
| 디버깅 시작 시 파일 사용 중 오류 | 정적 분석용으로 연 파일과 충돌한 것으로 **추정** (`.malware` 확장자 영향 가능) | `.exe` 복사본으로 분리 (해시는 동일) |
| 비트니스 불일치 경고 | 32비트 dnSpy로 64비트 프로세스를 디버깅하려 함 | 64비트 dnSpy로 실행 |

두 번째 문제는 분석 전에 샘플 이름을 `.exe`로 바꿔 두었다면 피했을 수 있는 환경 문제로 보입니다. 나중에 알게 됐습니다.

![그림 9. 검색 모드에 따른 결과 차이](/assets/img/xworm/xworm-4-search-modes.png)
*그림 9. `Search For`가 `All of the above`일 때 `schtasks` 검색 결과가 비어 있음. 같은 검색어를 `Number/String`으로 바꾸면 그림 6처럼 메서드 본문 안의 `schtasks`가 잡힘*
![그림 10. 비트니스 불일치 경고](/assets/img/xworm/xworm-4-bitness.png)
*그림 10. 32비트 dnSpy에서 디버깅을 시작할 때의 경고*

## 5. 설정 암호화 방식
설정값(파일명, C2 주소 등)을 푸는 복호화 함수를 읽어 다음 구조를 확인했습니다.

- 알고리즘: **Rijndael (AES-256), ECB 모드**
- 키: 하드코딩된 문자열의 **MD5 해시(16바이트)를 32바이트 배열의 0번 위치와 15번 위치에 각각 복사**해 만든 값. 두 구간이 15~16번에서 겹치고, 마지막(31번) 바이트는 0으로 남음
- 암호문: Base64로 인코딩된 문자열 필드

![그림 11. 설정 복호화 함수](/assets/img/xworm/xworm-5-decrypt-func.png)
*그림 11. `RijndaelManaged`, `MD5CryptoServiceProvider`, `Array.Copy` 2회, `CipherMode.ECB`, `FromBase64String`으로 이어지는 복호화 함수*

이 구조를 Python으로 재현하면 디버거 없이 모든 설정값을 한 번에 풀 수 있어, 다음 단계로 진행 중입니다.

## 6. 현재까지의 IOC

| 유형 | 값 |
|---|---|
| SHA256 | `ced525930c76834184b4e194077c8c4e7342b3323544365b714943519a0f92af` |
| 예약 작업 | `WmiPrvSE` |
| 드롭 파일 | `%APPDATA%\WmiPrvSE.exe` (Roaming) |
| 시작 프로그램 | `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`에 쓰는 코드 확인 (실행 검증 전) |
| 위장 정보 | Company `Adobe Inc.`, Product `Adobe Installer` |

## 지금까지 배운 점

- **난독화는 이름만 가립니다.** 클래스·메서드 이름은 읽을 수 없었지만 `Environment.FailFast`, `ProcessStartInfo("schtasks.exe")`, `RijndaelManaged` 같은 .NET 내장 API는 그대로 남아 있었습니다. 이름을 해독하기보다 `FailFast`처럼 **결과가 모이는 지점에서 거꾸로 올라가는 편**이 효율적이었고, 안티 분석 검사 5개도 그렇게 찾았습니다.
- **도구의 검색 모드가 결과를 좌우합니다.** 같은 `schtasks`가 한 모드에서는 0건, 다른 모드에서는 2건이었습니다. 결과가 없다고 코드에 없는 것은 아니며, 먼저 검색 설정을 의심해야 합니다. 정확한 내부 원인은 확인하지 못했습니다.
- **같은 값을 얻는 길이 둘입니다.** 이번에는 디버거로 샘플이 복호화한 결과를 읽었습니다. 빠르지만 실행이 필요합니다. 복호화 로직을 직접 재현하면 안전하고 다른 설정값에도 재사용할 수 있어, 다음 단계로 잡았습니다. 위험도와 재사용성으로 방식을 고르는 기준이 생겼습니다.
- **분석 시간의 상당 부분이 환경 문제였습니다.** 확장자(`.malware`), 파일 점유, 32/64비트 불일치로 디버깅이 몇 차례 막혔습니다. 시작 전에 도구별 환경 요건(확장자, 비트니스)부터 확인하는 습관이 필요합니다.
- **실행하는 분석에는 절차가 필요합니다.** 네트워크 격리와 스냅샷을 준비하고, 위험한 동작 직전(`Process.Start`)의 중단점에서 값만 읽은 뒤 즉시 중지하고 복원했습니다. "어디까지 실행해도 되는가"를 먼저 정하는 것이 동적 분석의 핵심이라고 느꼈습니다.
- **탐지 라벨은 참고 자료입니다.** 같은 해시에 업체별 라벨이 갈려, 최종 판단은 코드로 해야 합니다.

## 한계

**분석 범위**

- 설정 복호화를 끝내지 못해 **C2 주소, 포트, USB 전파 파일명을 확보하지 못했습니다.** 따라서 네트워크 IOC가 없습니다.
- 안티 분석 검사 5개 중 내용을 확인한 것은 `ip-api.com` 조회 1개뿐이며, 이 VM에서 **어느 검사가 걸려 `FailFast`에 도달했는지는 특정하지 못했습니다.**
- 동적 분석은 `Process.Start` 직전까지입니다. 파일 드롭, 레지스트리 변경, 네트워크 통신 등 **실제 행위는 관찰하지 않았습니다.** 시작 프로그램 등록 등은 코드를 읽은 수준의 근거입니다.
- `Set Next Statement`로 안티 분석을 건너뛴 것은 분석용 조작이라, 실제 감염 환경의 흐름과 다를 수 있습니다.

**방법**

- 한 개의 샘플입니다. .NET, 표준 AES, 단순한 안티 분석이라 난이도가 낮은 편이며, 네이티브·패킹된 샘플로 일반화할 수 없습니다.
- 네트워크를 격리해 C2 통신 동작은 확인하지 못했습니다.
- 원인을 확정하지 못한 항목이 있습니다(검색 0건의 내부 원인, 파일 점유 오류의 원인).
- 탐지 룰(YARA)과 오탐 검증은 아직 하지 않았습니다.

**학습 과정**

- 처음 쓰는 도구가 많아 AI 어시스턴트와 대화하며 진행했고, 도구 조작과 힌트 해석에서 도움을 받았습니다.

## 다음 단계

1. Python으로 설정을 복호화해 C2, 포트, 파일명을 확보하고, 디버거로 읽은 값(`WmiPrvSE`)과 교차 검증
2. 시작 프로그램 등록, 샌드박스 탐지 DLL, 숨김 레지스트리, 프로세스 보호, 키보드 후킹 기능을 코드에서 확인
3. ProcMon, RegShot으로 실제 행위(파일, 레지스트리) 관찰
4. 확인한 IOC로 YARA 룰을 작성하고 정상 파일 대상 오탐 검증
5. 네이티브·패킹된 샘플로 난이도 올리기
