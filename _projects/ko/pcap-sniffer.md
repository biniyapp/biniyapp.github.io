---
title: "libpcap TCP/HTTP 스니퍼 (C)"
summary: "libpcap으로 TCP 패킷을 캡처해 이더넷·IP·TCP 헤더와 HTTP 메시지를 출력하는 스니퍼를 C로 구현. 가변 길이 헤더 오프셋 계산과 구조체 캐스팅이 핵심"
type: other
role: "개인"
period: "2026"
tags: ["C", "libpcap", "네트워크", "TCP/IP"]
cat: re
order: 10
list_title: "libpcap TCP/HTTP 스니퍼 (C)"
kind: "tool"
finding: "IP/TCP 헤더의 가변 길이 필드로 다음 헤더 오프셋을 계산해 HTTP 페이로드를 정확히 추출"
key_num: "4"
key_label: "출력 계층"
---

| 항목 | 내용 |
|---|---|
| 언어 | C (libpcap) |
| 대상 | TCP 패킷 (IPv4) |
| 출력 | 이더넷 MAC, IP 주소, TCP 포트, HTTP 메시지 |
| 환경 | 리눅스 VM (`enp0s1` 인터페이스) |

## 개요
기존 예제(`sniff_improved.c`)는 IP 주소와 프로토콜 종류(TCP/UDP/ICMP)만 출력했습니다. 이를 바탕으로 **TCP만 대상으로, 이더넷/IP/TCP 헤더와 HTTP 메시지까지** 출력하도록 확장했습니다. 핵심은 옵션 때문에 길이가 변하는 IP·TCP 헤더의 오프셋을 **헤더 내부의 길이 필드로 계산**하는 것입니다.

## 1. 캡처 대상과 필터 변경
```c
char filter_exp[] = "tcp";                  // icmp → tcp
handle = pcap_open_live("enp0s1", BUFSIZ, 1, 1000, errbuf);
// ...
if (ip->iph_protocol != IPPROTO_TCP) return;  // TCP만 처리
```
인터페이스명은 환경에 따라 다르므로(`ens3`, `enp0s3` 등) 실제 이름으로 바꿔야 합니다.

## 2. TCP 헤더 구조체
패킷 메모리 위에 구조체를 그대로 캐스팅해 읽기 때문에, **필드 순서가 실제 TCP 헤더 배치와 정확히 일치**해야 합니다.

```c
struct tcpheader {
    u_short tcp_sourceport;
    u_short tcp_destport;
    u_int   tcp_seq;
    u_int   tcp_ack;
    u_char  tcp_offx2;
    u_char  tcp_flags;
    u_short tcp_win;
    u_short tcp_sum;
    u_short tcp_urp;
};
```

## 3. 가변 길이 오프셋 계산
IP·TCP 헤더는 옵션 필드 때문에 길이가 가변적이라, 고정 크기 대신 길이 필드로 다음 헤더 위치를 계산합니다.

```c
int ip_header_len = ip->iph_ihl * 4;        // IHL은 32비트 워드 단위 → ×4
struct tcpheader *tcp = (struct tcpheader *)((u_char *)ip + ip_header_len);
int tcp_header_len = TH_OFF(tcp) * 4;        // Data offset도 32비트 워드 단위
```

예를 들어 옵션 없는 TCP 헤더는 `tcp_offx2`가 `0x50`입니다. `& 0xf0`으로 하위 4비트를 지우고 `>> 4`로 옮기면 `5`(= 32비트 워드 5개)가 되고, `×4`를 하면 실제 바이트 길이 20이 나옵니다. 옵션이 붙으면 7, 8이 되어 28, 32바이트로 늘어납니다.

## 4. HTTP 페이로드 추출
IP 전체 길이에서 두 헤더 길이를 빼면 순수 데이터 길이가 됩니다.

```c
int ip_total_len = ntohs(ip->iph_len);
int payload_len  = ip_total_len - ip_header_len - tcp_header_len;
u_char *payload  = (u_char *)tcp + tcp_header_len;
```

## 5. 겪은 오류와 해결
`tcpheader` 구조체에서 `tcp_win`을 앞쪽에 배치했더니 컴파일은 됐지만 포트와 시퀀스 번호가 엉뚱하게 출력됐습니다. 구조체를 패킷 메모리에 그대로 캐스팅해 읽기 때문에 **필드 순서가 실제 헤더 배치와 어긋나면 잘못된 값을 읽습니다.** `sport → dport → seq → ack → offx2 → flags → win → sum → urp` 순서로 되돌려 해결했습니다.

## 6. 검증
```bash
gcc -o sniffer sniff_improved.c -lpcap
sudo ./sniffer      # raw socket 접근이 필요해 sudo 필요
curl http://example.com
```

- 요청: `srcPort 37790 → dstPort 80`, `GET / HTTP/1.1`
- 응답: `srcPort 80 → dstPort 37790`, `HTTP/1.1 200 OK`
- 3-way handshake(SYN, SYN/ACK, ACK) 패킷 3개는 "message: payload 없음"으로 출력됐습니다. 연결 설정만 교환하고 실제 데이터는 싣지 않기 때문입니다. 실제 HTTP 요청은 handshake 이후 PSH/ACK 패킷에서 전송되고, 그 패킷에서 `GET / HTTP/1.1`이 정상 출력되는 것을 확인했습니다.

## 배운 점

- **가변 길이 헤더는 길이 필드로 오프셋을 계산**해야 합니다. 고정 크기를 가정하면 옵션이 붙은 패킷에서 어긋납니다.
- **구조체 캐스팅은 필드 순서가 곧 해석**입니다. 바이트 배치와 1:1로 맞지 않으면 엉뚱한 값을 읽습니다.
- 3-way handshake에 페이로드가 없다는 것을 캡처 결과로 직접 확인하며 TCP 연결 과정을 이해했습니다.
