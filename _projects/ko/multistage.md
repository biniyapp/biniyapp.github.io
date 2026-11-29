---
title: "MalwareTech Labs: Multistage - 다단계 드로퍼 분석"
summary: "C2에서 암호화된 2단계 페이로드를 받아 복호화·무결성 검증 후 사진 파일로 위장해 DLL로 로드하는 드로퍼를 Ghidra로 분석하고, 같은 복호화를 Python으로 재현"
type: personal
role: "개인"
period: "2026.10"
tags: ["악성코드 분석", "Ghidra", "드로퍼", "Python"]
cat: malware
order: 3
list_title: "MalwareTech Labs: Multistage 드로퍼 분석"
kind: "malware"
finding: "User-Agent 검사를 정적 분석으로 우회해 페이로드를 받고, 응답에 담긴 32바이트 XOR 키로 DLL을 복원"
key_num: "6"
key_label: "단계 감염 흐름"
---

| 항목 | 내용 |
|---|---|
| 대상 | MalwareTech Labs Multistage 문제 (64비트 Windows 실행 파일) |
| 정적 분석 | Ghidra (맥북) |
| 재현 | `curl`, Python 복호화 스크립트 |
| 결과 | 2단계 페이로드 DLL 복원 (MZ 헤더 확인) |

## 개요
첫 번째 실행 파일은 스스로 악성 행위를 하지 않고, **서버에서 두 번째 단계 코드를 내려받아 실행하는 드로퍼**입니다. Ghidra로 감염 흐름 전체를 읽고, 서버가 요구하는 조건과 복호화 방식을 찾아 같은 과정을 직접 재현했습니다.

## 1. 전체 감염 흐름
메인 함수(`FUN_140001c70`)를 읽어 정리한 흐름입니다.

```text
1. https://malware.vip/3/get_payload 에서 데이터 다운로드   (FUN_140001860)
2. 받은 데이터를 XOR로 복호화                                (FUN_140001b50)
3. SHA-256 해시를 하드코딩된 32바이트 값과 비교해 무결성 검증 (FUN_140001f80)
4. 앞 2바이트가 'MZ'인지 확인 (PE 파일인지)
5. %TEMP%\photo.jpg 로 저장한 뒤 LoadLibraryA로 DLL처럼 로드
6. GetProcAddress로 GetFlag를 찾아 실행 → 결과의 MD5를 메시지 박스로 출력
7. photo.jpg 삭제 (흔적 제거)
```

눈여겨볼 기법은 두 가지입니다.

- **확장자 위장**: 파일 이름은 `photo.jpg`지만 `LoadLibraryA`는 확장자가 아니라 PE 구조를 보고 로드하므로 DLL로 실행됩니다. 사용자나 단순 검사에는 사진 파일처럼 보입니다.
- **실행 후 삭제**: 로드가 끝나면 디스크에서 파일을 지워 흔적을 줄입니다.

## 2. 함수 역할을 잘못 짚었다가 바로잡은 과정
처음에는 하드코딩된 32바이트 배열과 그것을 쓰는 `FUN_140001f80`을 **복호화 키와 복호화 함수**로 추정했습니다. 그런데 함수 본문을 보니 Windows CryptoAPI로 해시를 계산하고 있었습니다.

```c
CryptCreateHash(prov, 0x800c, ...);   // 0x800c = CALG_SHA_256
CryptHashData(hash, data, len, 0);    // 받은 데이터의 SHA-256 계산
CryptGetHashParam(hash, 2, out, ...); // 해시값 32바이트 추출
FUN_140001ef0(expected, out, len);    // 하드코딩 값과 비교 (memcmp 역할)
```

즉 32바이트 배열은 키가 아니라 **"받아야 할 파일의 기대 해시값"**이었고, 이 함수는 복호화가 아니라 **무결성 검증**이었습니다. 실제 복호화는 그 앞에서 호출되는 `FUN_140001b50`이었습니다.

```c
for (i = 0; i < len; i++)
    data[i] = data[i] ^ key[i % 0x20];   // 32바이트 키를 반복하는 XOR
```

## 3. 서버의 안티 분석: User-Agent 검사
페이로드 주소로 그냥 요청하면 서버가 `Unauthorized: invalid useragent`로 거부했습니다. 자동화 도구나 분석가의 접근을 막고, **진짜 드로퍼가 보내는 요청만 받아 주는** 구조입니다.

다운로드 함수(`FUN_140001860`)를 열어 보니 WinINet의 `InternetOpenA`를 쓰고, 첫 번째 인자인 User-Agent로 하드코딩 문자열 **`MDropper`**를 넘기고 있었습니다. 같은 값으로 요청하자 데이터를 받을 수 있었습니다.

```bash
curl -A "MDropper" -sL https://malware.vip/3/get_payload -o payload.bin
```

## 4. 응답 구조와 복호화 재현
받은 파일은 `file` 명령에서 `data`로만 나왔고, 앞부분이 무작위 바이트처럼 보여 암호화된 상태임을 확인했습니다. 복호화 함수와 응답 바이트를 맞춰 보니 **키가 응답 안에 같이 들어 있는 구조**였습니다.

| 오프셋 | 길이 | 내용 |
|---|---|---|
| 0 | 4B | 페이로드 길이 (리틀 엔디언, 이번 응답은 17,408) |
| 4 | 32B | XOR 키 |
| 36 | 길이만큼 | 암호화된 페이로드 |

이 구조대로 Python 스크립트(`decrypt_payload.py`)를 작성해 복호화하고, 결과를 마크다운 보고서로 남기게 했습니다.

```python
length = struct.unpack("<I", data[0:4])[0]
key = data[4:36]
ciphertext = data[36:36 + length]
decoded = bytes(c ^ key[i % 32] for i, c in enumerate(ciphertext))
```

```text
- 길이 필드: 17408
- 추출된 암호문 길이: 17408
- MZ 헤더 확인: True
- 첫 16바이트(hex): 4d5a90000300000004000000ffff0000
```

첫 2바이트가 `4D 5A`(MZ)이고 뒤따르는 바이트도 전형적인 DOS 헤더 패턴이라, 복호화가 정확하다고 판단했습니다.

## 5. 분석 환경

- 정적 분석과 복호화는 **맥북**에서만 했습니다. 이 DLL은 Windows x64용 PE라 맥(Apple Silicon)에서는 실행되지 않습니다.
- 복원한 DLL의 실행(`GetFlag` 호출)은 **격리된 FLARE-VM**에서 스냅샷을 찍은 뒤 하도록 분리했습니다.

## 한계

- 복원한 DLL 내부(`GetFlag`가 하는 일)는 이 페이지에서 정적으로 분석하지 않았습니다.
- 복호화 후 SHA-256 무결성 검증(3단계)을 직접 재현해 확인하지는 않았고, MZ 헤더와 DOS 헤더 패턴으로 정확성을 판단했습니다.

## 배운 점

- **이름이 아니라 쓰는 API로 함수 역할 판단하기**: "32바이트 배열 = 키"라는 첫 추측이 `CALG_SHA_256` 상수 하나로 뒤집혔습니다. 추측은 코드로 확인하기 전까지 가설로 둬야 한다는 것을 배웠습니다.
- **서버 쪽 조건도 분석 대상**: 바이너리 안의 User-Agent 문자열이 C2 접근의 열쇠였습니다. 네트워크 IOC는 IP나 URL뿐 아니라 User-Agent 같은 요청 특성도 포함됩니다.
- **실제 악성코드에서 흔한 패턴**: 다단계 다운로드, 확장자 위장, 실행 후 삭제는 실제 드로퍼에서 자주 보이는 조합입니다.
