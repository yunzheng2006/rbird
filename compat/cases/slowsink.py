"""收得慢的 BGP 对端:每秒只读这么多字节。数每个 /24 收到几遍宣告、几遍撤销,有没有 End-of-RIB。只为压力用例。

slowsink.py 本地地址 本地AS 对端地址 每秒字节 状态文件 [paths] [gr]
状态文件(JSON,每 0.5 秒):累计宣告、撤销、End-of-RIB 次数、最后一次收到 UPDATE 的时刻。
往 状态文件 + ".dump" 写任意内容:把每个前缀现在的末尾 AS(没有路由是 null)写进 状态文件 + ".table"。
往 状态文件 + ".rate" 写数字:改成每秒读这么多;0 是先不读(KEEPALIVE 照发)。hist:每 0.05 秒记一次 [时刻, 累计宣告]。bytes:收到的 UPDATE 共多少字节。
eors:每次收到 End-of-RIB 时的 [时刻, 累计宣告, 收到过多少条不同的路由]。
写了 paths 就用 add-path 收,每个前缀给出它各条路径的末尾 AS,从小到大。写了 gr 就声明会平滑重启。
"""
import json
import os
import select
import socket
import struct
import sys
import time

LOCAL, ASN, PEER, RATE, STATE = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4]), sys.argv[5]
PATHS = "paths" in sys.argv[6:]
st = dict(ann=0, wd=0, eor=0, last=0.0, up=False, most=0, bytes=0, hist=[], eors=[])


def msg(t, b=b""):
    return b"\xff" * 16 + struct.pack("!HB", 19 + len(b), t) + b


def write(name, x):
    with open(name + ".new", "w") as f:
        json.dump(x, f)
    os.rename(name + ".new", name)


def nlri(b):
    """只有 /24。带路径号时把它放在高位。"""
    if PATHS:
        if len(b) % 8 or any(x != 24 for x in b[4::8]):
            raise SystemExit("收到不是 /24 的前缀")
        return [int.from_bytes(b[k:k + 4], "big") << 24 | int.from_bytes(b[k + 5:k + 8], "big") for k in range(0, len(b), 8)]
    if len(b) % 4 or any(x != 24 for x in b[::4]):
        raise SystemExit("收到不是 /24 的前缀")
    return [int.from_bytes(b[k + 1:k + 4], "big") for k in range(0, len(b), 4)]


def origin(a):
    k = 0
    while k < len(a):
        ext = a[k] & 16
        n = int.from_bytes(a[k + 2:k + (4 if ext else 3)], "big")
        v = k + (4 if ext else 3)
        if a[k + 1] == 2:
            return int.from_bytes(a[v + n - 4:v + n], "big")
        k = v + n
    return 0


def now_has(table):
    if not PATHS:
        return dict(table)
    out = {}
    for k, v in table.items():
        if v is not None:
            out.setdefault(k & 0xFFFFFF, []).append(v)
    return {k: sorted(v) for k, v in out.items()}


def main():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 64 << 10)
    s.bind((LOCAL, 0))
    s.connect((PEER, 179))
    caps = b"\x01\x04\x00\x01\x00\x01" + b"\x02\x00" + b"\x41\x04" + struct.pack("!I", ASN)
    if "gr" in sys.argv[6:]:
        caps += b"\x40\x06\x00\x78\x00\x01\x01\x00"
    if PATHS:
        caps += b"\x45\x04\x00\x01\x01\x01"
    s.sendall(msg(1, struct.pack("!BHH", 4, ASN, 240) + socket.inet_aton(LOCAL) + bytes([len(caps) + 2, 2, len(caps)]) + caps))
    table, times, rx = {}, {}, bytearray()
    ka = save = seen = 0.0
    t0, got, rate = time.monotonic(), 0, RATE
    while True:
        now = time.monotonic()
        if st["up"] and now - ka > 20:
            s.sendall(msg(4))
            ka = now
        if now - seen > 0.05:
            st["hist"].append([time.time(), st["ann"]])
            seen = now
        if now - save > 0.5:
            write(STATE, st)
            save = now
            if os.path.exists(STATE + ".rate"):
                with open(STATE + ".rate") as f:
                    new = int(f.read() or rate)
                if new != rate:
                    rate, t0, got = new, now, 0
            if os.path.exists(STATE + ".dump"):
                os.unlink(STATE + ".dump")
                write(STATE + ".table", now_has(table))
        # 令牌:攒下的额度最多一秒
        if not rate and st["up"]:
            time.sleep(0.05)
            continue
        t0 = max(t0, now - got / (rate or RATE) - 1)
        if (now - t0) * (rate or RATE) < got:
            time.sleep(0.01)
            continue
        if not select.select([s], [], [], 0.1)[0]:
            continue
        try:
            d = s.recv(16 << 10)
        except ConnectionError:  # 对方没读完我方发的就关,到这边是 RST
            d = b""
        if not d:
            st["closed"] = True
            write(STATE, st)
            return
        got += len(d)
        rx += d
        while len(rx) >= 19:
            n, t = struct.unpack("!HB", rx[16:19])
            if len(rx) < n:
                break
            b = bytes(rx[19:n])
            del rx[:n]
            if t == 1:
                s.sendall(msg(4))
                st["up"] = True
            elif t == 3:
                st["notify"] = [b[0], b[1]]
            elif t == 2:
                st["last"] = time.time()
                st["bytes"] += n
                w = struct.unpack("!H", b[:2])[0]
                a = struct.unpack("!H", b[2 + w:4 + w])[0]
                gone, new = nlri(b[2:2 + w]), nlri(b[4 + w + a:])
                if not w and not a and not new:
                    st["eor"] += 1
                    st["eors"].append([time.time(), st["ann"], len(times)])
                for x in gone:
                    table[x] = None
                    st["wd"] += 1
                o = origin(b[4 + w:4 + w + a]) if new else 0
                for x in new:
                    table[x] = o
                    times[x] = c = times.get(x, 0) + 1
                    st["most"] = max(st["most"], c)
                st["ann"] += len(new)


main()
