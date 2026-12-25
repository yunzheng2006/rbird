#!/usr/bin/env python3
"""在被测的命名空间里直接问内核某条前缀现在怎么走;不起外部命令,一次几十微秒。

fibwatch.py 前缀文件(每行一条 v4 前缀)     标准输入一行一个命令,回一行 JSON:
  look                    每条的现状列成 {"现状": 条数};现状 = 出接口名 / unreachable / none / 其他错误号
  until <秒> <样本数> <现状>…   等到样本(均匀取,含首尾)每条都是所列现状之一,再等到全部都是:
                          {"ok", "t": 样本全到的单调时刻, "all_t": 全部到的时刻(上界), "left": 没到的条数}
只认正好这一条:被别的更粗的前缀盖着算 none。
"""
import collections
import json
import os
import socket
import struct
import sys
import time

s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
s.bind((0, 0))
names = {}


def ask(p):
    a, n = p.split("/")
    b, n = socket.inet_aton(a), int(n)
    # RTM_GETROUTE,RTM_F_FIB_MATCH:回的是命中的那条路由本身
    body = struct.pack("=BBBBBBBBI", socket.AF_INET, 32, 0, 0, 0, 0, 0, 0, 0x2000) + struct.pack("=HH", 8, 1) + b
    return struct.pack("=IHHII", 16 + len(body), 26, 1, 0, 0) + body, b, n


def state(q):
    msg, dst, plen = q
    s.send(msg)
    r = s.recv(8192)
    size, kind = struct.unpack("=IH", r[:6])
    if kind == 2:  # NLMSG_ERROR
        e = -struct.unpack("=i", r[16:20])[0]
        return {101: "none", 113: "unreachable"}.get(e, f"errno{e}")
    if r[17] != plen:
        return "none"
    got, oif, i = None, 0, 28
    while i + 4 <= size:
        n, t = struct.unpack("=HH", r[i:i + 4])
        if n < 4:
            break
        if t == 1:
            got = r[i + 4:i + n]
        elif t == 4:
            oif = struct.unpack("=I", r[i + 4:i + 8])[0]
        i += (n + 3) & ~3
    if got != dst:
        return "none"
    if oif not in names:
        names[oif] = socket.if_indextoname(oif) if oif else f"type{r[23]}"
    return names[oif]


Q = [ask(x.strip()) for x in open(sys.argv[1]) if x.strip()]
assert Q, "前缀文件是空的"
print(json.dumps({"ready": len(Q)}), flush=True)
for line in sys.stdin:
    w = line.split()
    if w[0] == "look":
        print(json.dumps(collections.Counter(state(q) for q in Q)), flush=True)
        continue
    end, k, want = time.monotonic() + float(w[1]), min(int(w[2]), len(Q)), set(w[3:])
    pick = [Q[i] for i in sorted({i * (len(Q) - 1) // max(k - 1, 1) for i in range(k)})]
    stamps, left = [], Q
    for left in (pick, list(Q)):
        while left and time.monotonic() < end:
            left = [q for q in left if state(q) not in want]
            stamp = time.monotonic()
            if left:
                time.sleep(0.0002)
        if left:
            break
        stamps.append(stamp)
    print(json.dumps({"ok": len(stamps) == 2, "t": stamps[0] if stamps else None, "all_t": stamps[1] if len(stamps) == 2 else None, "left": len(left)}), flush=True)
