#!/usr/bin/env python3
"""首台形状的内存:1 条上游 eBGP 灌全表 + 2 条反射 iBGP 各灌非最优,骨干会话只发十几条(OVL-008 补测场一)。

  python3 -B compat/cases/load/firstmem.py [--v4 1120000] [--v6 260000]
     [--refl 197000] [--refl-v6 76500] [--roa 0] [--roa-v6 0] [--bone 12]
     [--secs 60] [--times 3] [--impl rbird,bird] [--json 文件]

拓扑:
  - 1 条 eBGP 上游:发 v4 --v4 条 + v6 --v6 条(全表)
  - 2 条 iBGP 反射:各发 --refl 条 v4 + --refl-v6 条 v6 非最优(AS 路径更长)
  - RPKI 缓存:--roa、--roa-v6 条授权进两张表,不拿来过滤
  - 3 条 iBGP 骨干:export 过滤器只放出 --bone 条静态路由和 small 那条会话的少量更新,其余拒绝
  三路同时灌。灌满后断开上游重连一次,等重灌收齐。

量:
  - VmHWM(进程常驻峰值)
  - cgroup memory.peak(组峰值,含内核给连接收着的)
  - 级别变化及原因
  - 少量更新时延:灌满后每 0.2 秒往 small 会话发一条变化,量到骨干对端收到的时延(只观测记录,不判红绿)
  - 保活:任意会话两个报文之间最长间隔
  - 各骨干对端收到的路由逐条一致

判据:rbird 的 cgroup memory.peak 不高于同场官方。

反证:把 memory-limit 设到极大(100G)使接收窗口总上限实际失效(每条连接的份额超过
内核 tcp_rmem max,不再缩缓冲),同时也让限速阈值不再触发,内存必须冲高。
首台形状下只有 3 路,套接字缓冲不大;如果不限时内存峰值与限时差别不到 10%,写明原因。

官方同场轮流各 --times 遍。不写内核。独占虚拟机。
"""
import argparse
import json
import os
import re
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "../../harness"), os.path.join(HERE, "..")]
import lab  # noqa: E402
from common import head, link  # noqa: E402
from memory import Boxed, Group  # noqa: E402

# ── 喂表的子进程(在对端命名空间里跑) ──────────────────────────────

FEED_UPSTREAM = r'''
"""上游 eBGP:发 V4 条 v4 + V6 条 v6,灌完断开重连再灌一遍(换一版属性);灌满后每 0.2 秒通过 small 发一条小变化。"""
import json, os, select, socket, struct, sys, time
V4, V6, SECS, OUT = int(sys.argv[1]), int(sys.argv[2]), float(sys.argv[3]), sys.argv[4]
msg = lambda t, b=b"": b"\xff" * 16 + struct.pack("!HB", 19 + len(b), t) + b
def ann4(asn, v, start, count):
    """v4 宣告:五条一组。"""
    out = []
    for i in range(start, start + count, 5):
        a = b"\x40\x01\x01\x00\x40\x02\x06\x02\x01" + struct.pack("!I", asn) + b"\x40\x03\x04\xc0\x00\x02\x0a\xc0\x08\x04" + struct.pack("!HH", 65010, v)
        n = b"".join(b"\x18" + struct.pack("!I", (1 << 24) + (j << 8))[:3] for j in range(i, min(i + 5, start + count)) if (1 + j * 256) >> 24 not in (10, 127))
        if n:
            out.append(msg(2, struct.pack("!HH", 0, len(a)) + a + n))
    return b"".join(out)
def ann6(asn, v, count):
    """v6 宣告:MP_REACH_NLRI,五条一组。"""
    out = []
    nh = b"\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x0a"
    for i in range(0, count, 5):
        nlri = b"".join(b"\x30" + struct.pack("!IH", 0x3FFF0000 | (j >> 16), j & 0xFFFF) for j in range(i, min(i + 5, count)))
        reach = b"\x00\x02\x01" + bytes([len(nh)]) + nh + b"\0" + nlri
        a = b"\x40\x01\x01\x00\x40\x02\x06\x02\x01" + struct.pack("!I", asn) + b"\xc0\x08\x04" + struct.pack("!HH", 65010, v) + b"\x90\x0e" + struct.pack("!H", len(reach)) + reach
        out.append(msg(2, struct.pack("!HH", 0, len(a)) + a))
    return b"".join(out)
def connect(me, asn, hold):
    while True:
        try:
            s = socket.create_connection(("192.0.2.1", 179), 20, (me, 0))
            caps = b"\x01\x04\x00\x01\x00\x01\x01\x04\x00\x02\x00\x01\x41\x04" + struct.pack("!I", asn)
            s.sendall(msg(1, struct.pack("!BHH", 4, asn, hold) + socket.inet_aton(me) + bytes([len(caps) + 2, 2, len(caps)]) + caps) + msg(4))
            buf = b""
            while buf.count(b"\xff" * 16) < 2:
                if not (x := s.recv(4096)): raise OSError("被关了")
                buf += x
            s.setblocking(False)
            return s
        except OSError:
            time.sleep(0.1)
def sendall(s, data):
    mv = memoryview(data)
    pos = 0
    while pos < len(mv):
        try:
            n = s.send(mv[pos:pos + (1 << 17)])
            pos += n
        except BlockingIOError:
            select.select([], [s], [], 0.1)
        except OSError:
            return False
    return True
def drain(s, deadline):
    """读完对方发来的,记最长间隔;自己也按时发保活。"""
    gap, last, sent = 0, time.monotonic(), 0
    while time.monotonic() < deadline:
        if time.monotonic() - sent > 20:
            sent = time.monotonic()
            try: s.send(msg(4))
            except OSError: pass
        r, _, _ = select.select([s], [], [], 0.05)
        if r:
            try:
                b = s.recv(1 << 18)
                if not b: return gap, "关了"
                now = time.monotonic(); gap = max(gap, now - last); last = now
            except BlockingIOError: pass
            except OSError as e: return gap, str(e)
    return gap, None
# 主流程
me, asn, hold = "192.0.2.10", 64501, 90
info = {"阶段": "准备"}
def save():
    json.dump(info, open(OUT + ".new", "w"), ensure_ascii=False); os.rename(OUT + ".new", OUT)
# 第一次灌
s = connect(me, asn, hold)
t0 = time.monotonic()
tab4 = ann4(asn, 1, 0, V4)
tab6 = ann6(asn, 1, V6)
info["阶段"] = "灌第一遍"
save()
ok4 = sendall(s, tab4)
ok6 = sendall(s, tab6)
t_feed1 = time.monotonic() - t0
info["灌第一遍秒"] = round(t_feed1, 1)
info["阶段"] = "等稳"
save()
time.sleep(5)
# 断开
info["阶段"] = "断开上游"
save()
s.close()
time.sleep(2)
# 重连,灌第二版
info["阶段"] = "重连灌第二遍"
save()
s = connect(me, asn, hold)
t1 = time.monotonic()
tab4b = ann4(asn, 2, 0, V4)
tab6b = ann6(asn, 2, V6)
sendall(s, tab4b)
sendall(s, tab6b)
t_feed2 = time.monotonic() - t1
info["灌第二遍秒"] = round(t_feed2, 1)
info["阶段"] = "等稳2"
save()
# 等 SECS 秒让它消化,期间发保活
deadline = time.monotonic() + SECS
gap, err = drain(s, deadline)
info["上游最长间隔秒"] = round(gap, 1)
info["上游异常"] = err
info["阶段"] = "结束"
save()
time.sleep(hold * 0.6)
'''

FEED_REFLECTOR = r'''
"""反射 iBGP:各发 REFL 条 v4 + REFL6 条 v6 非最优(AS 路径比上游长)。"""
import json, os, select, socket, struct, sys, time
K, REFL, REFL6, SECS, OUT = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), float(sys.argv[4]), sys.argv[5]
msg = lambda t, b=b"": b"\xff" * 16 + struct.pack("!HB", 19 + len(b), t) + b
def ann4(k, ver, start, count):
    out = []
    asn = 64510 + k
    for i in range(start, start + count, 5):
        # AS 路径多加一个 AS,让它比上游的差
        a = b"\x40\x01\x01\x00\x40\x02\x0a\x02\x02" + struct.pack("!II", asn, 64599) + b"\x40\x03\x04\xc0\x00\x02" + bytes([20 + k]) + b"\xc0\x08\x04" + struct.pack("!HH", 65020, ver)
        n = b"".join(b"\x18" + struct.pack("!I", (1 << 24) + (j << 8))[:3] for j in range(i, min(i + 5, start + count)) if (1 + j * 256) >> 24 not in (10, 127))
        if n:
            out.append(msg(2, struct.pack("!HH", 0, len(a)) + a + n))
    return b"".join(out)
def ann6(k, ver, count):
    """v6 非最优:MP_REACH_NLRI,五条一组,AS 路径比上游长。"""
    out = []
    asn = 64510 + k
    nh = b"\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" + bytes([20 + k])
    for i in range(0, count, 5):
        nlri = b"".join(b"\x30" + struct.pack("!IH", 0x3FFF0000 | (j >> 16), j & 0xFFFF) for j in range(i, min(i + 5, count)))
        reach = b"\x00\x02\x01" + bytes([len(nh)]) + nh + b"\0" + nlri
        a = b"\x40\x01\x01\x00\x40\x02\x0a\x02\x02" + struct.pack("!II", asn, 64599) + b"\xc0\x08\x04" + struct.pack("!HH", 65020, ver) + b"\x90\x0e" + struct.pack("!H", len(reach)) + reach
        out.append(msg(2, struct.pack("!HH", 0, len(a)) + a))
    return b"".join(out)
def sendall(s, data):
    mv = memoryview(data)
    pos = 0
    while pos < len(mv):
        try:
            n = s.send(mv[pos:pos + (1 << 17)])
            pos += n
        except BlockingIOError:
            select.select([], [s], [], 0.1)
        except OSError:
            return pos
    return pos
me, asn, hold = f"192.0.2.{20 + K}", 64500, 90
info = {"阶段": "准备"}
def save():
    json.dump(info, open(OUT + ".new", "w"), ensure_ascii=False); os.rename(OUT + ".new", OUT)
while True:
    try:
        s = socket.create_connection(("192.0.2.1", 179), 20, (me, 0))
        caps = b"\x01\x04\x00\x01\x00\x01\x01\x04\x00\x02\x00\x01\x41\x04" + struct.pack("!I", asn)
        s.sendall(msg(1, struct.pack("!BHH", 4, 23456, hold) + socket.inet_aton(me) + bytes([len(caps) + 2, 2, len(caps)]) + caps) + msg(4))
        buf = b""
        while buf.count(b"\xff" * 16) < 2:
            if not (x := s.recv(4096)): raise OSError("被关了")
            buf += x
        break
    except OSError:
        time.sleep(0.1)
s.setblocking(False)
tab4 = ann4(K, 1, 0, REFL)
tab6 = ann6(K, 1, REFL6) if REFL6 > 0 else b""
info["阶段"] = "灌"
save()
sent4 = sendall(s, tab4)
sent6 = sendall(s, tab6) if tab6 else 0
info["阶段"] = "灌完"
info["发了字节v4"] = sent4
info["发了字节v6"] = sent6
save()
# 保活直到结束
t0, gap, last, sent = time.monotonic(), 0, time.monotonic(), 0
while time.monotonic() < t0 + 3600:  # 主程序收完数就清场
    r, _, _ = select.select([s], [], [], min(hold / 3, 2))
    now = time.monotonic()
    if r:
        try:
            b = s.recv(1 << 18)
            if not b: break
            gap = max(gap, now - last); last = now
        except BlockingIOError: pass
        except OSError: break
    if now - sent > hold / 4:
        try: s.send(msg(4))
        except OSError: break
        sent = now
        info["最长间隔秒"] = round(gap, 1)
        save()
info["最长间隔秒"] = round(gap, 1)
info["阶段"] = "结束"
save()
time.sleep(hold * 0.6)
'''

FEED_SMALL = r'''
"""少量更新:每 0.2 秒往 small 会话发一条新前缀;骨干对端 watch 量收到的时延。"""
import json, os, select, socket, struct, sys, time
SECS, OUT, GO = float(sys.argv[1]), sys.argv[2], sys.argv[3]
msg = lambda t, b=b"": b"\xff" * 16 + struct.pack("!HB", 19 + len(b), t) + b
def ann(k, ver):
    a = b"\x40\x01\x01\x00\x40\x02\x06\x02\x01" + struct.pack("!I", 64502) + b"\x40\x03\x04\xc0\x00\x02\x28\xc0\x08\x04" + struct.pack("!HH", 65030, ver)
    return msg(2, struct.pack("!HH", 0, len(a)) + a + b"\x18\x0a" + struct.pack("!H", k))
me, asn, hold = "192.0.2.40", 64502, 90
while True:
    try:
        s = socket.create_connection(("192.0.2.1", 179), 20, (me, 0))
        caps = b"\x01\x04\x00\x01\x00\x01\x41\x04" + struct.pack("!I", asn)
        s.sendall(msg(1, struct.pack("!BHH", 4, 23456, hold) + socket.inet_aton(me) + bytes([len(caps) + 2, 2, len(caps)]) + caps) + msg(4))
        buf = b""
        while buf.count(b"\xff" * 16) < 2:
            if not (x := s.recv(4096)): raise OSError("被关了")
            buf += x
        break
    except OSError:
        time.sleep(0.1)
s.setblocking(False)
info = {"at": {}, "阶段": "发"}
def save():
    json.dump(info, open(OUT + ".new", "w"), ensure_ascii=False); os.rename(OUT + ".new", OUT)
sent = 0
while not os.path.exists(GO):  # 主程序看到第一遍灌满了才放行
    if time.monotonic() - sent > 20:
        s.send(msg(4)); sent = time.monotonic()
    time.sleep(0.2)
t0, k = time.monotonic(), 0
while k < int(SECS / 0.2):  # 条数固定:各遍表里的条数要拿来互相核对
    k += 1
    if k % 100 == 0: s.send(msg(4))
    info["at"][str(k)] = time.monotonic()
    try: s.send(ann(k, 1))
    except OSError: break
    r, _, _ = select.select([s], [], [], 0.2)
    if r:
        try: s.recv(1 << 18)
        except (BlockingIOError, OSError): pass
info["total"] = k
info["阶段"] = "结束"
save()
time.sleep(hold * 0.6)
'''

WATCH_BONE = r'''
"""骨干对端:iBGP 只收,量每条变化从 small 对端发出到这里收到的时延。"""
import json, os, select, socket, struct, sys, time
K, SECS, OUT = int(sys.argv[1]), float(sys.argv[2]), sys.argv[3]
msg = lambda t, b=b"": b"\xff" * 16 + struct.pack("!HB", 19 + len(b), t) + b
me, asn, hold = f"192.0.2.{30 + K}", 64500, 90
while True:
    try:
        s = socket.create_connection(("192.0.2.1", 179), 20, (me, 0))
        caps = b"\x01\x04\x00\x01\x00\x01\x41\x04" + struct.pack("!I", asn)
        s.sendall(msg(1, struct.pack("!BHH", 4, 23456, hold) + socket.inet_aton(me) + bytes([len(caps) + 2, 2, len(caps)]) + caps) + msg(4))
        buf = b""
        while buf.count(b"\xff" * 16) < 2:
            if not (x := s.recv(4096)): raise OSError("被关了")
            buf += x
        break
    except OSError:
        time.sleep(0.1)
s.setblocking(False)
info = {"routes": 0, "late": {}, "gap": 0, "last": time.monotonic(), "阶段": "收"}
def save():
    json.dump(info, open(OUT + ".new", "w"), ensure_ascii=False); os.rename(OUT + ".new", OUT)
# 握手时可能已经带进来后面的报文,接着解析,不能丢
t0, sent, saved, nets = time.monotonic(), 0, 0, {}
while time.monotonic() < t0 + 3600:  # 主程序收完数就清场
    r, _, _ = select.select([s], [], [], min(hold / 3, 2))
    now = time.monotonic()
    if r:
        try:
            b = s.recv(1 << 18)
            if not b: break
            info["gap"] = max(info["gap"], now - info["last"]); info["last"] = now
            buf += b
            while len(buf) >= 19 and len(buf) >= (n := struct.unpack("!H", buf[16:18])[0]):
                typ = buf[18]
                body = buf[19:n]
                buf = buf[n:]
                if typ == 2:
                    # 看 community 里的 (65030, x) 记时延
                    wl = struct.unpack("!H", body[:2])[0]
                    nlri = body[4 + wl + struct.unpack("!H", body[2 + wl:4 + wl])[0]:]
                    while nlri:
                        plen = nlri[0]; nb = 1 + (plen + 7) // 8
                        prefix = nlri[1:nb]
                        nlri = nlri[nb:]
                        if len(prefix) >= 3 and prefix[0] == 10:
                            seq = struct.unpack("!H", prefix[1:3])[0]
                            info["late"].setdefault(str(seq), now)
                        else:
                            nets[f"{prefix.hex()}/{plen}"] = 1
                            info["routes"], info["nets"] = len(nets), sorted(nets)
        except BlockingIOError: pass
        except OSError: break
    if now - sent > hold / 4:
        try: s.send(msg(4))
        except OSError: break
        sent = now
    if now - saved > 1:
        save(); saved = now
info["阶段"] = "结束"
save()
'''


FEED_RTR = r'''
"""RTR 缓存:连上来就给 N4 条 v4、N6 条 v6 的授权,之后只应答,不再变。"""
import socket, struct, sys, threading
N4, N6 = int(sys.argv[1]), int(sys.argv[2])
pdu = lambda t, sess, body=b"": struct.pack("!BBHI", 1, t, sess, 8 + len(body)) + body
FLAGS4, FLAGS6 = struct.pack("!BBBB", 1, 24, 24, 0), struct.pack("!BBBB", 1, 48, 48, 0)
SPAN = 900000  # 前缀不够就换个 AS 再来一轮
data = b"".join([pdu(3, 7)]
    + [pdu(4, 0, FLAGS4 + struct.pack("!II", (1 << 24) + (i % SPAN << 8), 64501 + i // SPAN)) for i in range(N4)]
    + [pdu(6, 0, FLAGS6 + struct.pack("!IHHQI", 0x3FFF0000 | (i >> 16), i & 0xFFFF, 0, 0, 64501)) for i in range(N6)]
    + [pdu(7, 7, struct.pack("!IIII", 1, 3600, 600, 7200))])
def client(c):
    buf = b""
    while d := c.recv(4096):
        buf += d
        while len(buf) >= 8 and len(buf) >= (n := struct.unpack("!I", buf[4:8])[0]):
            t, buf = buf[1], buf[n:]
            if t == 2: c.sendall(data)
            elif t == 1: c.sendall(pdu(3, 7) + pdu(7, 7, struct.pack("!IIII", 1, 3600, 600, 7200)))
s = socket.create_server(("192.0.2.10", 8282))
while True: threading.Thread(target=client, args=(s.accept()[0],), daemon=True).start()
'''


def once(o, impl):
    """跑一遍,返回结果字典。"""
    with lab.Lab() as l:
        a, f = l.node("a"), l.node("f")
        # 地址规划:
        #   192.0.2.1  = 被测
        #   192.0.2.10 = 上游 eBGP (AS 64501)
        #   192.0.2.20, .21 = 反射 iBGP (AS 64500, rr client)
        #   192.0.2.30, .31, .32 = 骨干 iBGP (AS 64500)
        #   192.0.2.40 = small 更新源 (AS 64502)
        all_addrs = ["192.0.2.10/24", "192.0.2.20/24", "192.0.2.21/24",
                     "192.0.2.30/24", "192.0.2.31/24", "192.0.2.32/24",
                     "192.0.2.40/24",
                     "2001:db8::10/64", "2001:db8::14/64", "2001:db8::15/64"]
        link(a, f, "e0", "e0", ["192.0.2.1/24", "2001:db8::1/64"], all_addrs, 1)

        # 被测配置:
        #   上游 eBGP (AS 64501) → import all, export 只发自己的静态
        #   2 条反射 iBGP → rr client, import all, export all
        #   3 条骨干 iBGP → import all, export 过滤器只放静态的十几条
        #   small (AS 64502) → import all, export none
        statics = "\n".join(f"route 198.51.{100 + i}.0/24 unreachable;" for i in range(o.bone))
        rpki = "roa4 table r4;\nroa6 table r6;\nprotocol rpki cache { roa4 { table r4; }; roa6 { table r6; }; remote 192.0.2.10 port 8282; retry 2; }\n" if o.roa or o.roa_v6 else ""
        conf = head(1) + rpki + f"""
protocol static own {{ ipv4; {statics} }}
filter bone_out {{ if proto = "own" || proto = "small" then accept; reject; }}
protocol bgp upstream {{
    local 192.0.2.1 as 64500; neighbor 192.0.2.10 as 64501;
    passive; hold time 90;
    ipv4 {{ import all; export where proto = "own"; }};
    ipv6 {{ import all; export none; }};
}}
protocol bgp refl0 {{
    local 192.0.2.1 as 64500; neighbor 192.0.2.20 as 64500;
    passive; hold time 90; rr client;
    ipv4 {{ import all; export all; }};
    ipv6 {{ import all; export all; }};
}}
protocol bgp refl1 {{
    local 192.0.2.1 as 64500; neighbor 192.0.2.21 as 64500;
    passive; hold time 90; rr client;
    ipv4 {{ import all; export all; }};
    ipv6 {{ import all; export all; }};
}}
""" + "".join(f"""protocol bgp bone{k} {{
    local 192.0.2.1 as 64500; neighbor 192.0.2.{30 + k} as 64500;
    passive; hold time 90;
    ipv4 {{ import all; export filter bone_out; }};
}}
""" for k in range(3)) + f"""
protocol bgp small {{
    local 192.0.2.1 as 64500; neighbor 192.0.2.40 as 64502;
    passive; hold time 90;
    ipv4 {{ import all; export none; }};
}}
"""
        d = a.daemon(impl, conf, start=False)
        d.__class__ = Boxed
        g = Group("fm")
        g.set("memory.swap.max", 0)
        d.inside(g)

        if impl == "rbird":
            if o.nolimit:
                # 反证:memory-limit 设到极大,使接收窗口总上限失效(份额 > tcp_rmem max)
                d.write(f"state-dir = {d.dir}/state\nmemory-limit = 100G\n", "rbird.limits")
            else:
                d.write(f"state-dir = {d.dir}/state\nmemory-limit = 800M\n", "rbird.limits")

        d.start()
        if rpki:
            f.ask(op="spawn", argv=[sys.executable, "-c", FEED_RTR, str(o.roa), str(o.roa_v6)], cwd="/", output=f"{f.dir}/rtr_err")

        # 启动喂表进程
        up_out = f"{f.dir}/up_res"
        f.ask(op="spawn", argv=[sys.executable, "-c", FEED_UPSTREAM, str(o.v4), str(o.v6), str(o.secs), up_out], cwd="/", output=f"{f.dir}/up_err")

        for k in range(2):
            refl_out = f"{f.dir}/refl{k}_res"
            f.ask(op="spawn", argv=[sys.executable, "-c", FEED_REFLECTOR, str(k), str(o.refl), str(o.refl_v6), str(o.secs), refl_out], cwd="/", output=f"{f.dir}/refl{k}_err")

        small_out = f"{f.dir}/small_res"
        f.ask(op="spawn", argv=[sys.executable, "-c", FEED_SMALL, str(o.secs), small_out, f"{f.dir}/go"], cwd="/", output=f"{f.dir}/small_err")

        for k in range(3):
            bone_out = f"{f.dir}/bone{k}_res"
            f.ask(op="spawn", argv=[sys.executable, "-c", WATCH_BONE, str(k), str(o.secs), bone_out], cwd="/", output=f"{f.dir}/bone{k}_err")

        # 等上游灌完两遍(包括断开重连)
        end = time.monotonic() + o.secs * 4 + 600
        while time.monotonic() < end:
            if os.path.exists(up_out):
                with open(up_out) as fh:
                    r = json.load(fh)
                if r["阶段"].startswith("等稳") and not os.path.exists(f"{f.dir}/go"):
                    open(f"{f.dir}/go", "w").close()
                if r["阶段"] == "结束":
                    break
            time.sleep(1)

        time.sleep(10)  # 再等一下让骨干对端收齐

        # 采集
        alive = d.pid() is not None
        info = {"impl": impl, "v4": o.v4, "v6": o.v6, "refl": o.refl, "refl_v6": o.refl_v6, "bone": o.bone}

        # 内存
        if alive:
            with open(f"/proc/{d.pid()}/status") as fh:
                for line in fh:
                    if line.startswith("VmHWM:"):
                        info["VmHWM_MB"] = round(int(line.split()[1]) / 1024, 1)
                    if line.startswith("THP_enabled:"):
                        info["THP_enabled"] = line.split()[1]
        info["cgroup_peak_MB"] = round(int(g.get("memory.peak")) / 1e6, 1)
        info["cgroup_current_MB"] = round(int(g.get("memory.current")) / 1e6, 1)
        stat = dict(x.split() for x in g.get("memory.stat").splitlines())
        info["anon_MB"] = round(int(stat["anon"]) / 1e6, 1)
        info["sock_MB"] = round(int(stat["sock"]) / 1e6, 1)
        info["kernel_MB"] = round(int(stat.get("kernel", stat.get("slab", "0"))) / 1e6, 1)
        info["events"] = g.events()
        info["alive"] = alive

        # 级别
        if alive and impl == "rbird":
            try:
                info["levels"] = sorted(set(re.findall(r"Load level \w+: memory (\w+)", d.log())))
            except (lab.Fail, OSError):
                info["levels"] = ["?"]
        else:
            info["levels"] = []

        # 上游结果
        if os.path.exists(up_out):
            with open(up_out) as fh:
                info["upstream"] = json.load(fh)

        # 反射结果
        for k in range(2):
            refl_out = f"{f.dir}/refl{k}_res"
            if os.path.exists(refl_out):
                with open(refl_out) as fh:
                    info[f"refl{k}"] = json.load(fh)

        # 骨干对端收到的路由数
        bone_routes = []
        bone_nets = []
        bone_gaps = []
        for k in range(3):
            bone_out = f"{f.dir}/bone{k}_res"
            if os.path.exists(bone_out):
                with open(bone_out) as fh:
                    br = json.load(fh)
                bone_routes.append(br.get("routes", 0))
                bone_nets.append(br.get("nets", []))
                bone_gaps.append(br.get("gap", 0))
                info[f"bone{k}_routes"] = br.get("routes", 0)
                info[f"bone{k}_gap"] = round(br.get("gap", 0), 1)

        # 少量更新时延
        if os.path.exists(small_out):
            with open(small_out) as fh:
                sm = json.load(fh)
            # 配对骨干 0 号收到的时刻与 small 发出的时刻
            bone0_out = f"{f.dir}/bone0_res"
            if os.path.exists(bone0_out):
                with open(bone0_out) as fh:
                    b0 = json.load(fh)
                delays = []
                for seq, t_sent in sm.get("at", {}).items():
                    t_recv = b0.get("late", {}).get(seq)
                    if t_recv is not None:
                        delays.append(t_recv - t_sent)
                if delays:
                    delays.sort()
                    info["update_latency_ms"] = {
                        "median": round(delays[len(delays) // 2] * 1000, 1),
                        "p99": round(delays[int(len(delays) * 0.99)] * 1000, 1),
                        "max": round(delays[-1] * 1000, 1),
                        "count": len(delays),
                        "sent": sm.get("total", 0),
                    }

        # 保活:全部会话里最长间隔
        gaps = []
        if "upstream" in info:
            gaps.append(info["upstream"].get("上游最长间隔秒", 0))
        for k in range(2):
            rk = info.get(f"refl{k}", {})
            gaps.append(rk.get("最长间隔秒", 0))
        gaps.extend(bone_gaps)
        info["max_gap_secs"] = round(max(gaps) if gaps else 0, 1)

        # 骨干各对端路由是否一致
        if bone_routes:
            info["bone_routes_same"] = len(bone_nets) == 3 and len(bone_nets[0]) == o.bone and bone_nets[1] == bone_nets[0] == bone_nets[2]

        # 表里的条数(只在活着时查)
        if alive:
            try:
                info["route_count"] = d("show route count").text.strip()
                if rpki:
                    info["roa_count"] = [int(d(f"show route table {x} count").text.split()[0]) for x in ("r4", "r6")]
            except (lab.Fail, OSError):
                pass

        print(impl, "nolimit" if o.nolimit else "normal",
              json.dumps(info, ensure_ascii=False), flush=True)
        if alive:
            d.stop(timeout=120)

    try:
        os.rmdir(g.path)
    except OSError:
        pass
    return info


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--v4", type=int, default=1120000)
    ap.add_argument("--v6", type=int, default=260000)
    ap.add_argument("--refl", type=int, default=197000, help="每条反射的 v4 条数")
    ap.add_argument("--refl-v6", type=int, default=76500, dest="refl_v6", help="每条反射的 v6 条数")
    ap.add_argument("--roa", type=int, default=0, help="RPKI 灌几条 v4 授权")
    ap.add_argument("--roa-v6", type=int, default=0, dest="roa_v6", help="RPKI 灌几条 v6 授权")
    ap.add_argument("--bone", type=int, default=12, help="骨干 export 只放几条静态")
    ap.add_argument("--secs", type=float, default=60, help="灌完后观察多久")
    ap.add_argument("--times", type=int, default=3)
    ap.add_argument("--impl", default="rbird,bird")
    ap.add_argument("--json", help="结果追加写到这个文件")
    ap.add_argument("--nolimit", action="store_true", help="关掉接收窗口总上限(反证)")
    o = ap.parse_args()
    impls = o.impl.split(",")
    got = json.load(open(o.json)) if o.json and os.path.exists(o.json) else {}
    for t in range(o.times):
        for impl in impls[:: 1 if t % 2 == 0 else -1]:  # 轮换次序
            r = once(o, impl)
            got.setdefault(impl + ("-nolimit" if o.nolimit else ""), []).append(r)
            if o.json:
                json.dump(got, open(o.json, "w"), ensure_ascii=False)

    # 判
    for impl in impls:
        key = impl + ("-nolimit" if o.nolimit else "")
        runs = got.get(key, [])
        if not runs:
            continue
        peaks = [r["cgroup_peak_MB"] for r in runs]
        print(f"== {key}: cgroup_peak_MB = {peaks}")

    bad = []
    rbird_peaks = [r["cgroup_peak_MB"] for r in got.get("rbird", [])]
    bird_peaks = [r["cgroup_peak_MB"] for r in got.get("bird", [])]
    if rbird_peaks and bird_peaks:
        from statistics import median
        rm, bm = median(rbird_peaks), median(bird_peaks)
        ok = rm <= bm * 1.0
        # 数据不全的场次不能算过:每一遍都要活着、三个骨干对端收齐且相同、量到时延、没有断开
        for r in got["rbird"] + got["bird"]:
            miss = [w for w, x in (("进程没了", not r["alive"]), ("骨干没收齐或不同", not r.get("bone_routes_same")), ("没量到更新时延", not r.get("update_latency_ms")),
                                   ("上游断开", r.get("upstream", {}).get("上游异常") or r.get("upstream", {}).get("阶段") != "结束"), ("授权没收齐", r.get("roa_count", [0, 0]) != [o.roa, o.roa_v6]), ("反射没灌完", any(r.get(f"refl{k}", {}).get("阶段") != "灌完" for k in range(2)))) if x]
            if miss:
                bad.append(f"{r['impl']}:{'、'.join(miss)}")
        if len(set(r.get("route_count") for r in got["rbird"] + got["bird"])) != 1:
            bad.append("各遍表里的条数不同")
        for x in bad:
            print("== 这一遍不算:" + x)
        word = "过" if ok else "不过"
        print(f"== 判:rbird 中位 {rm:.1f} MB,官方中位 {bm:.1f} MB,{'数据不全,不作数' if bad else word}")
        bad += [] if ok else ["内存高于官方"]

    # 反证(如果有 nolimit 数据)
    rbird_nl = got.get("rbird-nolimit", [])
    rbird_lim = got.get("rbird", [])
    if rbird_nl and rbird_lim:
        from statistics import median
        nl_peak = median([r["cgroup_peak_MB"] for r in rbird_nl])
        lim_peak = median([r["cgroup_peak_MB"] for r in rbird_lim])
        diff = nl_peak - lim_peak
        pct = diff / lim_peak * 100 if lim_peak > 0 else 0
        if pct < 10:
            print(f"== 反证:关掉上限后峰值 {nl_peak:.1f} MB,有上限时 {lim_peak:.1f} MB,差 {pct:.1f}%。")
            print(f"   首台形状只有 3 路,套接字缓冲不大,接收窗口总上限抓不出明显差别。写明此原因。")
        else:
            print(f"== 反证:关掉上限后峰值 {nl_peak:.1f} MB,有上限时 {lim_peak:.1f} MB,差 {pct:.1f}%,达标。")

    sys.stdout.flush()
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
