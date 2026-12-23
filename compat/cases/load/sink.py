"""最小的 BGP 接收端:收全表,数出有多少个 /24 的最新属性带着指定的两个大团体。只为压力用例。

sink.py 本地地址 本地AS 对端地址 状态文件
往 状态文件 + ".want" 写两个数(导入版本 导出版本);状态文件(JSON,每 0.2 秒):总数、符合的数、收到的字节、最近一次数目变化的时刻。
"""
import json
import os
import select
import socket
import struct
import sys
import time

LOCAL, ASN, PEER, STATE = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]


def msg(t, b=b""):
    return b"\xff" * 16 + struct.pack("!HB", 19 + len(b), t) + b


def session():
    s = socket.create_connection((PEER, 179), source_address=(LOCAL, 0))
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    caps = b"\x01\x04\x00\x01\x00\x01" + b"\x02\x00" + b"\x41\x04" + struct.pack("!I", ASN)
    s.sendall(msg(1, struct.pack("!BHH", 4, ASN, 240) + socket.inet_aton(LOCAL) + bytes([len(caps) + 2, 2, len(caps)]) + caps))
    ver = [None] * (1 << 24)  # 每个 /24 现在的(导入版本, 导出版本);没有路由是 None
    count, want, got, ka, save, seen, rx = {}, None, 0, 0.0, 0.0, {}, bytearray()
    while True:
        now = time.monotonic()
        if now - ka > 30:
            s.sendall(msg(4))
            ka = now
        if now - save > 0.2:
            save = now
            try:
                want = tuple(map(int, open(STATE + ".want").read().split()))
            except (OSError, ValueError):
                pass
            with open(STATE + ".new", "w") as f:
                json.dump({"total": sum(count.values()), "match": count.get(want, 0), "want": want, "mb": round(got / 1e6, 1), "at": time.time()}, f)
            os.rename(STATE + ".new", STATE)
        if not select.select([s], [], [], 0.1)[0]:
            continue
        d = s.recv(1 << 20)
        if not d:
            raise OSError("closed")
        got += len(d)
        rx += d
        at = 0
        while len(rx) - at >= 19:
            ln, t = struct.unpack_from("!HB", rx, at + 16)
            if len(rx) - at < ln:
                break
            if t == 2:
                p, end = at + 19, at + ln
                wl, = struct.unpack_from("!H", rx, p)
                we = p + 2 + wl
                al, = struct.unpack_from("!H", rx, we)
                a = bytes(rx[we + 2:we + 2 + al])
                v = seen.get(a)
                if v is None and al:
                    i, j = a.find(TAG_IN), a.find(TAG_OUT)
                    v = seen[a] = (struct.unpack_from("!I", a, i + 8)[0] if i >= 0 else -1, struct.unpack_from("!I", a, j + 8)[0] if j >= 0 else -1)
                    if len(seen) > 100000:
                        seen.clear()
                for q, e, new in ((p + 2, we, None), (we + 2 + al, end, v)):
                    while q < e:
                        n = (rx[q] + 7) // 8
                        if rx[q] == 24:
                            k = int.from_bytes(rx[q + 1:q + 4], "big")
                            o = ver[k]
                            if o is not None:
                                count[o] -= 1
                            if new is not None:
                                count[new] = count.get(new, 0) + 1
                            ver[k] = new
                        q += 1 + n
            at += ln
        del rx[:at]


TAG_IN, TAG_OUT = struct.pack("!II", 64500, 101), struct.pack("!II", 64500, 102)
while True:
    try:
        session()
    except OSError:
        time.sleep(1)
