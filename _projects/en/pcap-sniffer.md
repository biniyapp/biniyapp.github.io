---
title: "libpcap TCP/HTTP Sniffer (C)"
summary: "A C sniffer built on libpcap that captures TCP packets and prints Ethernet, IP and TCP headers plus the HTTP message, with variable-length header offset math and struct casting"
type: other
role: "Solo"
period: "2026"
tags: ["C", "libpcap", "Networking", "TCP/IP"]
cat: re
order: 10
list_title: "libpcap TCP/HTTP sniffer (C)"
kind: "tool"
finding: "Computed next-header offsets from the variable-length fields in IP/TCP headers to extract the HTTP payload correctly"
key_num: "4"
key_label: "output layers"
---

| Item | Detail |
|---|---|
| Language | C (libpcap) |
| Target | TCP packets (IPv4) |
| Output | Ethernet MAC, IP addresses, TCP ports, HTTP message |
| Environment | Linux VM (`enp0s1` interface) |

## Overview
The starting example (`sniff_improved.c`) printed only IP addresses and the protocol type. I extended it to handle **TCP only, printing Ethernet/IP/TCP headers and the HTTP message**. The key is computing the offsets of the variable-length IP and TCP headers **from their own length fields**.

## 1. Capture target and filter
```c
char filter_exp[] = "tcp";                  // icmp → tcp
handle = pcap_open_live("enp0s1", BUFSIZ, 1, 1000, errbuf);
// ...
if (ip->iph_protocol != IPPROTO_TCP) return;  // TCP only
```
The interface name varies by environment (`ens3`, `enp0s3`, etc.) and must be changed to the real one.

## 2. TCP header struct
Because the struct is cast directly over packet memory, **the field order must exactly match the real TCP header layout**.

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

## 3. Variable-length offset math
IP and TCP headers vary in length due to options, so the next header's position is computed from length fields.

```c
int ip_header_len = ip->iph_ihl * 4;        // IHL is in 32-bit words → ×4
struct tcpheader *tcp = (struct tcpheader *)((u_char *)ip + ip_header_len);
int tcp_header_len = TH_OFF(tcp) * 4;        // Data offset is also in 32-bit words
```

For example, a TCP header with no options has `tcp_offx2` = `0x50`. Masking the low nibble (`& 0xf0`) and shifting (`>> 4`) gives `5` (five 32-bit words); `×4` yields the real length of 20 bytes. With options it becomes 7 or 8, i.e. 28 or 32 bytes.

## 4. Extracting the HTTP payload
Subtracting both header lengths from the total IP length gives the payload length.

```c
int ip_total_len = ntohs(ip->iph_len);
int payload_len  = ip_total_len - ip_header_len - tcp_header_len;
u_char *payload  = (u_char *)tcp + tcp_header_len;
```

## 5. A bug and its fix
Placing `tcp_win` early in the `tcpheader` struct compiled fine but printed wrong ports and sequence numbers. Since the struct is cast over packet memory, **a field order that does not match the real layout reads wrong values**. Restoring `sport → dport → seq → ack → offx2 → flags → win → sum → urp` fixed it.

## 6. Verification
```bash
gcc -o sniffer sniff_improved.c -lpcap
sudo ./sniffer      # raw socket access needs sudo
curl http://example.com
```

- Request: `srcPort 37790 → dstPort 80`, `GET / HTTP/1.1`
- Response: `srcPort 80 → dstPort 37790`, `HTTP/1.1 200 OK`
- The three handshake packets (SYN, SYN/ACK, ACK) printed "message: no payload", because they only set up the connection and carry no data. The actual HTTP request arrives in a later PSH/ACK packet, where `GET / HTTP/1.1` printed correctly.

## Takeaways

- **Variable-length headers need offsets computed from length fields**; assuming fixed sizes breaks on packets with options.
- **With struct casting, field order is interpretation**: if it does not map 1:1 to the byte layout, you read garbage.
- Confirming from the capture that the 3-way handshake carries no payload grounded my understanding of TCP connection setup.
