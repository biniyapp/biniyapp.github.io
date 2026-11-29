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

> 분석 대상: CyberDefenders [XWorm Lab](https://cyberdefenders.org/blueteam-ctf-challenges/xworm/). 실제로 유포된 샘플이며, 분석은 네트워크를 격리한 VM에서만 했습니다. **설정값 복호화(C2 주소 등)는 아직 진행 중입니다.**

| 항목 | 내용 |
|---|---|
| SHA256 | `ced525930c76834184b4e194077c8c4e7342b3323544365b714943519a0f92af` |
| 내부 이름 | `xWmDDA.exe` (버전 2.12.0.20) |
| 크기·형식 | 85.50 KiB, PE32, VB.NET (.NET Framework 4.0) |
| VirusTotal | 71개 엔진 중 61개 탐지, 패밀리 라벨 `xworm` |
| 분석 환경 | VirtualBox FLARE-VM (Windows 11), Host-only 네트워크, 분석 전 스냅샷 |
| 도구 | Detect It Easy, dnSpyEx (64비트), VirusTotal |

## 1. 1차 식별 (Detect It Easy)

| 결과 | 의미 |
|---|---|
| VB.NET, .NET Framework 4.0 | IL로 컴파일된 관리형 코드라 dnSpy로 소스에 가깝게 디컴파일 가능 |
| `Malware: XWorm (3.0-5.0) [Obfuscated]` | DIE 시그니처와 일치 |
| `Obfuscation [Modified EP + Bad namings]` | 진입점 변경, 클래스·메서드 이름 난독화 |
| `Anti analysis [Anti-debug + Anti-SandBoxie + Anti-VM]` | 디버거, 샌드박스, VM 탐지 코드 추정 (휴리스틱이라 코드로 재확인 필요) |

VirusTotal에서는 업체마다 라벨이 갈렸습니다(XWorm, AsyncRAT, njRAT, CoinMiner 등). 비슷한 .NET RAT끼리 코드가 닮아 생기는 현상으로 보고, **한 업체의 이름만 믿지 않고 코드로 직접 확인**하는 방향으로 진행했습니다.

## 2. 위장과 컴파일 정보

- **위장**: 어셈블리 속성에 `Adobe Installer`, `Adobe Inc.`가 적혀 있습니다. 파일 속성의 이름표일 뿐, 크기(85KB)와 서명 부재로 보아 실제 Adobe 파일이 아닙니다.
- **컴파일 시각**: PE 헤더 타임스탬프 `0x65DBC4F4` = **2024-02-25 22:53:40 UTC**. dnSpy는 이 값을 VM의 시간대(KST)로 바꿔 `2024-02-26 07:53:40`으로 보여 주므로, 9시간을 빼서 UTC로 맞췄습니다.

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

`if` 문은 4개지만 **서로 다른 검사 메서드는 5개**입니다. 시작 직후 `Thread.Sleep`으로 일정 시간을 기다리는 코드도 있어, 실행 시간이 짧은 샌드박스를 피하려는 의도로 보입니다.

## 4. 지속성: 예약 작업 (디버거로 확인)
`schtasks`를 쓰는 코드(`new ProcessStartInfo("schtasks.exe")`, `/create ... /tn ... /tr`)를 찾았지만, 작업 이름과 경로는 **암호화된 설정 필드**에서 가져와 코드만으로는 값이 보이지 않았습니다.

그래서 샘플이 스스로 복호화한 결과를 읽기로 했습니다.

1. `Process.Start` 직전 줄에 중단점 설정
2. 실행 직후 안티 분석 검사에 걸려 종료되지 않도록, 검사 메서드에서 멈춘 뒤 **Set Next Statement로 `return`으로 건너뜀**
3. 중단점에서 `Locals` 창의 `Arguments` 확인
4. 예약 작업이 실제로 만들어지기 전에 **`Shift+F5`로 중지**하고, 스냅샷으로 VM 복원

| 항목 | 값 |
|---|---|
| 예약 작업 이름 (`/tn`) | `WmiPrvSE` |
| 실행 파일 (`/tr`) | AppData 아래의 `WmiPrvSE.exe` |

`WmiPrvSE`는 정상 Windows 프로세스(WMI Provider Host)와 같은 이름이라, **정상 프로세스로 위장**하려는 선택으로 보입니다. 코드상 관리자 권한일 때는 `/RL HIGHEST`가 붙는 다른 분기가 있지만, 작업 이름은 같은 필드에서 옵니다.

**막혔던 점과 해결**

| 증상 | 원인 | 해결 |
|---|---|---|
| `schtasks` 검색 결과 0개 | 검색 대상이 이름(식별자)으로 설정됨 | `Number/String` 모드로 바꿔 메서드 안의 문자열 상수 검색 |
| 디버깅 시작 시 파일 사용 중 오류 | 정적 분석용으로 연 파일과 충돌 | `.exe` 복사본으로 분리 (해시는 동일) |
| 비트니스 불일치 경고 | 32비트 dnSpy 사용 | 64비트 dnSpy로 실행 |

## 5. 설정 암호화 방식
설정값(파일명, C2 주소 등)을 푸는 복호화 함수를 읽어 다음 구조를 확인했습니다.

- 알고리즘: **Rijndael (AES-256), ECB 모드**
- 키: 하드코딩된 문자열의 **MD5 해시(16바이트)를 32바이트 배열의 0번, 15번 위치에 겹쳐 복사**해 만든 값
- 암호문: Base64로 인코딩된 문자열 필드

이 구조를 Python으로 재현하면 디버거 없이 모든 설정값을 한 번에 풀 수 있어, 다음 단계로 진행 중입니다.

## 6. 현재까지의 IOC

| 유형 | 값 |
|---|---|
| SHA256 | `ced525930c76834184b4e194077c8c4e7342b3323544365b714943519a0f92af` |
| 예약 작업 | `WmiPrvSE` |
| 드롭 파일 | `%AppData%` 아래 `WmiPrvSE.exe` |
| 위장 정보 | Company `Adobe Inc.`, Product `Adobe Installer` |

## 남은 작업

- Python으로 설정 복호화 → **C2 IP, 포트, USB 전파용 파일명** 확보
- 시작 프로그램 등록, 샌드박스 탐지 DLL, 숨김 레지스트리, 프로세스 보호, 키보드 후킹 기능 확인
- YARA 룰 작성과 정상 파일 대상 오탐 검증

## 지금까지 배운 점

- **결과가 모이는 곳부터 찾기**: 난독화로 이름을 못 읽어도, `FailFast`처럼 결과를 처리하는 지점에서 거꾸로 올라가면 검사 목록이 한 곳에 모여 있었습니다.
- **정적으로 막히면 샘플이 직접 풀게 하기**: 암호화된 값은 실행 중 메모리에서 읽고, 위험한 동작 직전에 멈추고, 스냅샷으로 되돌리는 순서를 지켰습니다.
- **탐지 라벨은 참고만**: 같은 해시에 업체별 라벨이 갈려, 최종 판단은 코드로 해야 한다는 것을 확인했습니다.
