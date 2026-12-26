#!/usr/bin/env python3
"""业务空窗探针:在被测的命名空间里反复问内核"去这个地址有没有路",记每个地址断了多久。

gapprobe.py 地址文件(每行一个地址)      每 0.1 秒问一圈;标准输入关闭时打印一行 JSON:
  {"t0": 单调时刻, "rounds": 圈数, "gone": [每个地址累计断的秒数], "first": [第一次断], "last": [最后一次断], "seen": [是否通过]}
没有缺省路由的命名空间里,问得到路 = 内核里有覆盖它的路由。
"""
import json
import select
import socket
import struct
import sys
import time

addrs = [x.strip() for x in open(sys.argv[1]) if x.strip()]
s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
s.bind((0, 0))


def ask(k, a):
    fam = socket.AF_INET6 if ":" in a else socket.AF_INET
    b = socket.inet_pton(fam, a)
    body = struct.pack("=BBBBBBBBI", fam, len(b) * 8, 0, 0, 0, 0, 0, 0, 0) + struct.pack("=HH", 4 + len(b), 1) + b
    return struct.pack("=IHHII", 16 + len(body), 26, 1, k, 0) + body


q = [ask(k, a) for k, a in enumerate(addrs)]
n = len(q)
gone, first, last, seen = [0.0] * n, [None] * n, [None] * n, [False] * n
t0 = prev = time.monotonic()
rounds = 0
while not select.select([sys.stdin], [], [], 0.1)[0]:
    now = time.monotonic()
    for k in range(n):
        s.send(q[k])
        r = s.recv(8192)
        kind = struct.unpack("=H", r[4:6])[0]
        ok = kind == 24 and r[16 + 7] == 1  # RTM_NEWROUTE 且是普通单播
        if ok:
            seen[k] = True
        else:
            gone[k] += now - prev
            first[k] = first[k] if first[k] is not None else round(now - t0, 2)
            last[k] = round(now - t0, 2)
    prev, rounds = now, rounds + 1
print(json.dumps({"t0": t0, "rounds": rounds, "gone": [round(x, 2) for x in gone], "first": first, "last": last, "seen": seen}))
