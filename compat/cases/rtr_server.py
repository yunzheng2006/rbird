"""假的 RTR 缓存服务器(RFC 6810 / 8210),只为用例。

python3 rtr_server.py 端口 库文件 最高版本 记录文件 [遇到更高版本怎么办] [只听哪个地址]
库文件是 JSON:{"serial": N, "roas": [["198.51.100.0/24", 24, 64501], …], "mode": "ok|garbage|short|error|cut|half"},
可以另有 "aspas": [[客户 AS, [提供者, …]], …],只发给版本 2 的会话。
更高的版本:error(默认,回错误码 4,报文用最高版本)、error0(同,报文用版本 0)、close(一个字节不回就断)、
reset(同,用 RST 断)、mute(不回也不断)。
库文件变了就发 Serial Notify;每次查询重新读库。
"""
import ipaddress
import json
import os
import socket
import struct
import sys
import threading
import time

PORT, DB, VMAX, LOG = int(sys.argv[1]), sys.argv[2], int(sys.argv[3]), sys.argv[4]
HOW = sys.argv[5] if len(sys.argv) > 5 else "error"
SESSION, history, aspas = 77, {}, {}


def load():
    while True:
        try:
            with open(DB) as f:
                d = json.load(f)
            history[d["serial"]] = {tuple(r) for r in d["roas"]}
            aspas[d["serial"]] = {c: tuple(p) for c, p in d.get("aspas", [])}
            return d
        except ValueError:
            time.sleep(0.02)


def note(s):
    with open(LOG, "a") as f:
        f.write(s + "\n")


def pdu(v, t, sess, body=b""):
    return struct.pack("!BBHI", v, t, sess, 8 + len(body)) + body


def prefix(v, flag, roa):
    n = ipaddress.ip_network(roa[0])
    return pdu(v, 4 if n.version == 4 else 6, 0, struct.pack("!BBBB", flag, n.prefixlen, roa[1], 0) + n.network_address.packed + struct.pack("!I", roa[2]))


def aspa(v, flag, customer, providers=()):
    return pdu(v, 11, flag << 8, struct.pack(f"!{1 + len(providers)}I", customer, *providers))


def answer(v, d, old, was={}):
    out = pdu(v, 3, SESSION)
    new = history[d["serial"]]
    for r in sorted(old - new):
        out += prefix(v, 0, r)
    for r in sorted(new - old):
        out += prefix(v, 1, r)
    if v >= 2:
        now = aspas[d["serial"]]
        for c in sorted(set(was) - set(now)):
            out += aspa(v, 0, c)
        for c in sorted(now):
            if now[c] != was.get(c):
                out += aspa(v, 1, c, now[c])
    end = struct.pack("!I", d["serial"]) + (struct.pack("!III", 3600, 2, 7200) if v else b"")
    if d.get("mode") == "short":  # 数据没发完就停
        return out
    return out + pdu(v, 7, SESSION, end)


def need(c, n):
    b = b""
    while len(b) < n:
        x = c.recv(n - len(b))
        if not x:
            raise EOFError
        b += x
    return b


def client(c):
    st = {"v": None}
    seen = os.stat(DB).st_mtime_ns

    def watch():
        nonlocal seen
        while True:
            time.sleep(0.05)
            m = os.stat(DB).st_mtime_ns
            if m != seen and st["v"] is not None:
                seen = m
                try:
                    c.sendall(pdu(st["v"], 0, SESSION, struct.pack("!I", load()["serial"])))
                except OSError:
                    return

    threading.Thread(target=watch, daemon=True).start()
    try:
        while True:
            v, t, sess, ln = struct.unpack("!BBHI", need(c, 8))
            body = need(c, ln - 8)
            note(f"版本 {v} 类型 {t}" + (f" 序号 {struct.unpack('!I', body)[0]}" if t == 1 else ""))
            if t == 10:
                continue
            if v > VMAX:
                if HOW == "mute":
                    continue
                if HOW == "reset":
                    c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                if HOW in ("close", "reset"):
                    c.close()
                    return
                txt = b"unsupported version"
                c.sendall(pdu(0 if HOW == "error0" else VMAX, 10, 4, struct.pack("!I", 0) + struct.pack("!I", len(txt)) + txt))
                c.close()
                return
            st["v"] = v
            d = load()
            if d.get("mode") == "cut":  # 连得上,一问就断
                c.close()
                return
            if d.get("mode") == "garbage":
                c.sendall(b"\xff" * 64)
            elif d.get("mode") == "error":
                c.sendall(pdu(v, 10, 2, struct.pack("!II", 0, 0)))  # 没有数据
            elif d.get("mode") == "half":  # 数据没发完就断
                c.sendall(answer(v, {**d, "mode": "short"}, set()))
                c.close()
                return
            elif t == 2:
                c.sendall(answer(v, d, set()))
            elif t == 1:
                s = struct.unpack("!I", body)[0]
                c.sendall(answer(v, d, history[s], aspas[s]) if s in history and sess == SESSION else pdu(v, 8, 0))
    except (EOFError, OSError):
        pass


load()
s = socket.create_server((sys.argv[6] if len(sys.argv) > 6 else "", PORT), reuse_port=False)
while True:
    threading.Thread(target=client, args=(s.accept()[0],), daemon=True).start()
