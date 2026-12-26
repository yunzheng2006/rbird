"""最小的 BGP 发送端:灌入大量 IPv4 路由,然后不停地改、撤、重发。只为压力用例。

inject.py 本地地址 本地AS 对端地址 前缀数 状态文件 [每个前缀几条路径]
路径数大于 1 时用 add-path 发,总条数是两者相乘。
状态文件(每秒重写,JSON):阶段、已发条数、收到的 UPDATE 数、收到的 NOTIFICATION、断开次数。
往命令文件(状态文件 + ".cmd")写 quiet / churn 切换是否持续改动。
"""
import json
import os
import random
import select
import socket
import struct
import sys
import time

LOCAL, ASN, PEER, COUNT, STATE = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4]), sys.argv[5]
# iBGP 对端:路径里不带自己的 AS,否则对方按环路丢掉
IBGP = os.environ.get("INJECT_IBGP") == "1"
PATHS = int(sys.argv[6]) if len(sys.argv) > 6 else 1
st = dict(phase="connect", sent=0, updates_in=0, withdraws_in=0, notify=None, drops=0, rounds=0)
random.seed(1)


def save():
    with open(STATE + ".new", "w") as f:
        json.dump(st, f)
    os.rename(STATE + ".new", STATE)


def msg(t, b=b""):
    return b"\xff" * 16 + struct.pack("!HB", 19 + len(b), t) + b


def attrs(k, rnd):
    """真实全表里属性去重后约为路由数的 1/6;路径 3–6 段,带两个团体。"""
    r = random.Random(k)
    path = ([] if IBGP else [ASN]) + [r.randrange(1000, 60000) for _ in range(r.randrange(2, 6))] + ([70000 + rnd % 10000] if rnd else [])
    a = b"\x40\x01\x01\x00" + b"\x40\x02" + bytes([2 + 4 * len(path), 2, len(path)]) + b"".join(struct.pack("!I", x) for x in path)
    a += b"\x40\x03\x04" + socket.inet_aton(LOCAL)
    if IBGP:
        a += b"\x40\x05\x04\x00\x00\x00\x64"
    return a + b"\xc0\x08\x08" + struct.pack("!HHHH", 65010, k % 60000, 65011, r.randrange(1000))


def prefixes():
    """1.0.0.0 起连续的 /24,跳过 10/8、127/8 与 198.18/15。"""
    n, base = 0, 1 << 24
    while n < COUNT:
        o = base >> 24
        if o in (10, 127, 198, 192):
            base += 1 << 24
            continue
        yield b"\x18" + struct.pack("!I", base)[:3]
        base += 256
        n += 1


NLRI = list(prefixes())
# 每条 UPDATE 几个前缀;大的共用属性,线上省,存下来不省
GROUP = int(os.environ.get("INJECT_GROUP", 6))


def nlri(i):
    """第 i 份:一组前缀的某一条路径。"""
    i, p = divmod(i, PATHS)
    v = NLRI[i * GROUP:(i + 1) * GROUP]
    return b"".join(v) if PATHS == 1 else b"".join(struct.pack("!I", p + 1) + x for x in v)


def announce(i, rnd=0):
    a = attrs(i, rnd)
    return msg(2, struct.pack("!HH", 0, len(a)) + a + nlri(i))


def withdraw(i):
    w = nlri(i)
    return msg(2, struct.pack("!H", len(w)) + w + b"\0\0")


def session():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((LOCAL, 0))
    s.connect((PEER, 179))
    caps = b"\x01\x04\x00\x01\x00\x01" + b"\x02\x00" + b"\x41\x04" + struct.pack("!I", ASN)
    if PATHS > 1:
        caps += b"\x45\x04\x00\x01\x01\x02"
    s.sendall(msg(1, struct.pack("!BHH", 4, ASN if ASN < 65536 else 23456, 90) + socket.inet_aton(LOCAL) + bytes([len(caps) + 2, 2, len(caps)]) + caps))
    s.setblocking(False)
    rx, tx, up, last_ka, last_save = b"", b"", False, time.monotonic(), 0.0
    n = (len(NLRI) + GROUP - 1) // GROUP * PATHS
    pos, order, out = 0, None, 0
    last = [0] * n  # 每组最后一次宣告的版本:停下来以后,被测的表必须正好是这个样子
    st.update(ann=0, wd=0)  # 发出的宣告、撤销(按前缀计)
    while True:
        now = time.monotonic()
        if up and now - last_ka > 20:
            tx += msg(4)
            last_ka = now
        if now - last_save > 0.5:
            st["out_mb"] = round(out / 1e6, 1)
            save()
            last_save = now
        if up and len(tx) < 1 << 18:
            if pos < n:
                st["phase"] = "load"
                for _ in range(200):
                    if pos < n:
                        tx += announce(pos, last[pos])
                        st["ann"] += GROUP
                        pos += 1
                st["sent"] = min(pos * GROUP, len(NLRI) * PATHS)
                if pos == n:
                    tx += msg(2, b"\0\0\0\0")
            else:
                churn = True
                try:
                    with open(STATE + ".cmd") as f:
                        churn = f.read().strip() != "quiet"
                except OSError:
                    pass
                st["phase"] = "churn" if churn else "quiet"
                st["unsent"] = len(tx)
                if churn:
                    order = order or random.sample(range(n), n)
                    st["rounds"] += 1
                    for _ in range(100):
                        i = order[(st["rounds"] * 100 + _) % n]
                        if random.random() < 0.2:
                            tx += withdraw(i)
                            st["wd"] += GROUP
                        tx += announce(i, st["rounds"])
                        last[i] = st["rounds"] % 10000
                        st["ann"] += GROUP
                elif not tx and st.get("last_at") != (st["rounds"], st.get("refresh")):
                    with open(STATE + ".last.new", "w") as f:
                        json.dump(last, f)
                    os.rename(STATE + ".last.new", STATE + ".last")
                    st["last_at"] = (st["rounds"], st.get("refresh"))
        r, w, _ = select.select([s], [s] if tx else [], [], 0.05)
        if r:
            d = s.recv(1 << 16)
            if not d:
                raise OSError("closed")
            rx += d
            while len(rx) >= 19:
                ln, t = struct.unpack("!HB", rx[16:19])
                if len(rx) < ln:
                    break
                b, rx = rx[19:ln], rx[ln:]
                if t == 1:
                    tx += msg(4)
                elif t == 4 and not up:
                    up = True
                elif t == 2:
                    st["updates_in"] += 1
                    st["withdraws_in"] += struct.unpack("!H", b[:2])[0] > 0
                elif t == 5:
                    pos = 0  # 路由刷新:从头再发一遍
                    st["refresh_at"], st["resent_at"], out = time.time(), None, 0
                    st["refresh"] = st.get("refresh", 0) + 1
                elif t == 3:
                    st["notify"] = [b[0], b[1]]
        if w:
            k = s.send(tx[: 1 << 16])
            tx = tx[k:]
            out += k
            if pos == n and not tx and st.get("refresh_at") and not st.get("resent_at"):
                st["resent_at"], st["resent_mb"] = time.time(), round(out / 1e6, 1)
                save()


while True:
    try:
        session()
    except OSError as e:
        if st["phase"] != "connect":
            st["drops"] += 1
        st["phase"], st["error"] = "connect", str(e)
        save()
        time.sleep(1)
