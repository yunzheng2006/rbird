#!/usr/bin/env python3
"""大库用的 RTR 缓存(RFC 8210 版本 1):应答预先编好,连上就发。

rtr_static.py 端口 vrps.json [毫秒]      公开的整份 VRP(rpki-client 的 JSON),去重后全发。开始监听后打印 "ready <v4 条数> <v6 条数>"。
给了毫秒就是收到整表查询后先等这么久才发第一份数据,量启动时离漏判还剩多少余量用。
每次应答打印 "sent <单调时刻> <离收到查询多少毫秒>"。
编好的应答存在 vrps.json.bin,下次直接用。
"""
import json
import os
import socket
import struct
import sys
import threading
import time

port, src = int(sys.argv[1]), sys.argv[2]
delay = float(sys.argv[3]) / 1000 if len(sys.argv) > 3 else 0
pdu = lambda t, s, b=b"": struct.pack("!BBHI", 1, t, s, 8 + len(b)) + b
END = pdu(7, 77, struct.pack("!IIII", 1, 3600, 600, 7200))
cache = src + ".bin"
if not os.path.exists(cache) or os.path.getmtime(cache) < os.path.getmtime(src):
    have = (set(), set())
    with open(src) as f:
        for x in json.load(f)["roas"]:
            a, ln = x["prefix"].split("/")
            six = ":" in a
            have[six].add((int(ln), x["maxLength"], socket.inet_pton(socket.AF_INET6 if six else socket.AF_INET, a), struct.pack("!I", int(str(x["asn"]).removeprefix("AS")))))
    with open(cache + ".new", "wb") as f:
        f.write(struct.pack("!II", *map(len, have)))
        for six in (0, 1):
            for ln, most, a, asn in sorted(have[six], key=lambda x: (x[2], x)):
                f.write(pdu(6 if six else 4, 0, bytes([1, ln, most, 0]) + a + asn))
    os.rename(cache + ".new", cache)
with open(cache, "rb") as f:
    count = struct.unpack("!II", f.read(8))
    answer = pdu(3, 77) + f.read() + END


def client(c):
    try:
        while h := c.recv(8, socket.MSG_WAITALL):
            t, ln = h[1], struct.unpack("!I", h[4:])[0]
            if ln > 8:
                c.recv(ln - 8, socket.MSG_WAITALL)
            if t == 2:
                asked = time.monotonic()
                time.sleep(delay)
                now = time.monotonic()
                print("sent", f"{now:.4f} {(now - asked) * 1000:.1f}", flush=True)
                c.sendall(answer)
            elif t == 1:
                c.sendall(pdu(3, 77) + END)
    except OSError:
        pass


s = socket.create_server(("127.0.0.1", port))
print("ready", *count, flush=True)
while True:
    threading.Thread(target=client, args=(s.accept()[0],), daemon=True).start()
