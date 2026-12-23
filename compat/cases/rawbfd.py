"""最小的 BFD 对端(RFC 5880 异步方式),看被测方的每个控制报文,按剧本改自己的状态。

python3 rawbfd.py 本地地址 对端地址 接口 剧本 输出。剧本逐步:
  {"for": 秒, "state": 1|0|2|3, "tx": 毫秒, "rx": 毫秒, "mult": N, "ttl": 255, "send": true, "diag": 0, "poll": false}
state 缺省按握手走(Down→Init→Up)。输出:每收到一个报文一行 JSON:时刻、源端口、TTL、各字段。
"""
import json
import socket
import struct
import sys
import time


def main():
    local, peer, dev, script, out = sys.argv[1:6]
    with open(script) as f:
        steps = json.load(f)
    fam = socket.AF_INET6 if ":" in local else socket.AF_INET
    scope = socket.if_nametoindex(dev)
    addr = lambda ip, port: (ip, port, 0, scope) if fam == socket.AF_INET6 else (ip, port)
    rx = socket.socket(fam, socket.SOCK_DGRAM)
    rx.bind(addr(local, 3784))
    if fam == socket.AF_INET:
        rx.setsockopt(socket.IPPROTO_IP, 12, 1)  # IP_RECVTTL
    else:
        rx.setsockopt(socket.IPPROTO_IPV6, 51, 1)  # IPV6_RECVHOPLIMIT
    tx = socket.socket(fam, socket.SOCK_DGRAM)
    tx.bind(addr(local, 49300))
    mine, theirs, state, remote, final = 0x1234, 0, 1, 1, False
    t0 = time.monotonic()
    with open(out, "w", buffering=1) as o:
        for n, st in enumerate(steps):
            o.write(json.dumps({"step": n, "t": time.monotonic() - t0}) + "\n")
            tx.setsockopt(*((socket.IPPROTO_IP, socket.IP_TTL) if fam == socket.AF_INET else (socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS)), st.get("ttl", 255))
            end, nxt = time.monotonic() + st["for"], 0.0
            if "state" in st:
                state = st["state"]
            polled = False
            while (now := time.monotonic()) < end:
                if st.get("send", True) and now >= nxt:
                    flags = (state << 6) | (0x20 if st.get("poll") and not polled else 0) | (0x10 if final else 0)
                    final = False
                    b = struct.pack("!BBBBIIIII", 0x20 | st.get("diag", 0), flags, st.get("mult", 3), 24, mine, theirs, st.get("tx", 100) * 1000, st.get("rx", 100) * 1000, 0)
                    try:
                        tx.sendto(b, addr(peer, 3784))
                    except OSError:
                        pass
                    nxt = now + (st.get("tx", 100) / 1000 * 0.9 if state == 3 else st.get("slow", 0.15))
                rx.settimeout(max(0.002, min(nxt, end) - time.monotonic()) if st.get("send", True) else max(0.002, end - time.monotonic()))
                try:
                    d, anc, _, src = rx.recvmsg(256, 256)
                except OSError:
                    continue
                ttl = next((struct.unpack("i", x[2][:4])[0] for x in anc), None)
                v, f, mult, ln, my, your, dtx, drx, echo = struct.unpack("!BBBBIIIII", d[:24])
                o.write(json.dumps({"t": time.monotonic() - t0, "port": src[1], "ttl": ttl, "ver": v >> 5, "diag": v & 31, "state": f >> 6, "P": f >> 5 & 1, "F": f >> 4 & 1, "low": f & 15, "mult": mult, "len": ln, "your": your == mine, "tx": dtx // 1000, "rx": drx // 1000, "echo": echo}) + "\n")
                theirs, remote = my, f >> 6
                if f & 0x20:
                    final, nxt = True, 0.0
                if "state" not in st and st.get("send", True):
                    if state == 1:
                        state = 2 if remote == 1 else 3 if remote == 2 else 1
                        nxt = 0.0
                    elif state == 2 and remote in (2, 3):
                        state, nxt = 3, 0.0
                    elif state == 3 and remote == 1:
                        state = 1


main()
