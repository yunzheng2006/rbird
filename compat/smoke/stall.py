"""别的程序反复占住全机共用的内核锁时,会话停多久:一个会话每 10 毫秒来一条更新(要写内核),
量它转发到另一个会话用了多久、保活报文隔多久来一个。只出数,不判快慢;会话不能断。
三种:官方(`--impl bird`)、会话线程当场写、都交给写入线程。"""
import json
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "cases"))
from common import head, link  # noqa: E402

SECS = int(os.environ.get("SECS", "60"))
CONF = head() + """protocol bgp in1 { local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64502; passive; hold time 9; ipv4 { import all; export none; }; }
protocol bgp out1 { local 192.0.2.1 as 64500; neighbor 192.0.2.3 as 64503; passive; hold time 9; ipv4 { import none; export where source = RTS_BGP; }; }
protocol kernel k4 { kernel table 3100; metric 640; scan time 600; ipv4 { export where source = RTS_BGP; }; }
"""
FEED = r'''
import json, select, socket, struct, sys, time
SECS = float(sys.argv[1])
msg = lambda t, b=b"": b"\xff" * 16 + struct.pack("!HB", 19 + len(b), t) + b
def ann(k):
    a = b"\x40\x01\x01\0" + b"\x40\x02\x06\x02\x01" + struct.pack("!I", 64502) + b"\x40\x03\x04\xc0\0\2\2" + b"\xc0\x08\x04" + struct.pack("!I", k)
    return msg(2, struct.pack("!HH", 0, len(a)) + a + struct.pack("!BI", 24, (20 << 24) + (k % 1000 << 8))[:4])
def up(p):
    s = socket.create_connection(("192.0.2.1", 179), 20, (f"192.0.2.{p}", 0))
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.sendall(msg(1, struct.pack("!BHH", 4, 64500 + p, 9) + socket.inet_aton(f"192.0.2.{p}") + b"\x0e\x02\x0c\x01\x04\0\x01\0\x01\x41\x04" + struct.pack("!I", 64500 + p)))
    s.sendall(msg(4))
    return s
def take(b):
    while len(b) >= 19 and len(b) >= (n := struct.unpack("!H", b[16:18])[0]):
        yield b[18], bytes(b[19:n])
        del b[:n]
def comm(u):
    n = struct.unpack("!H", u[2:4])[0]; a = u[4:4 + n]
    while a:
        ext = a[0] & 16; l = struct.unpack("!H", a[2:4])[0] if ext else a[2]; h = 4 if ext else 3
        if a[1] == 8: return struct.unpack("!I", a[h:h + 4])[0]
        a = a[h + l:]
i, o = up(2), up(3)
buf = {i: bytearray(), o: bytearray()}
sent, lat, alive, gaps, seen, at = {}, [], {}, [], set(), {}
k, t0, ka = 1, time.monotonic() + 3, time.monotonic()
while (now := time.monotonic()) < t0 + SECS + 5:
    if t0 + k * 0.01 <= now < t0 + SECS:
        sent[k] = now; i.sendall(ann(k)); k += 1; continue
    if now - ka > 2:
        ka = now; i.sendall(msg(4)); o.sendall(msg(4))
    for s in select.select([i, o], [], [], 0.002)[0]:
        d = s.recv(65536)
        # 官方不关 Nagle:这边晚确认,它就晚发,会盖过要量的东西
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_QUICKACK, 1)
        if not d: print(json.dumps({"断了": s is o})); sys.exit()
        now = time.monotonic(); buf[s] += d
        for t, b in take(buf[s]):
            if t == 3: print(json.dumps({"断了": list(b[:2])})); sys.exit()
            if t == 4:
                if s in alive and now > t0: gaps.append(now - alive[s])
                alive[s] = now
            if t == 2 and s is o and (c := comm(b)) in sent and c not in seen:
                seen.add(c); lat.append(now - sent[c]); at[c] = lat[-1]
lat.sort(); q = lambda p: round(lat[int(len(lat) * p)] * 1000, 1)
print(json.dumps({"发": k - 1, "到": len(lat), "转发毫秒 [中位,95%,99%,最大]": [q(.5), q(.95), q(.99), round(lat[-1] * 1000)], "保活最长间隔(秒)": round(max(gaps), 2),
    "最慢的 [第几秒,毫秒]": [[round(sent[c] - t0, 1), round(v * 1000)] for c, v in sorted(at.items(), key=lambda x: -x[1])[:6]]}, ensure_ascii=False))
'''
# 三个接口各带五十万条路由,删接口时整个过程占着锁。先灌好,量的时候隔一阵删一个:平时没人占,突然来一下
HOGS = 3
HOG = "".join(f"print('link add hog{h} type dummy'); print('link set hog{h} up'); "
              f"[print(f'route add {{{40 + 10 * h} + (i >> 16)}}.{{i >> 8 & 255}}.{{i & 255}}.0/24 dev hog{h} table {3990 + h}') for i in range(500000)]\n" for h in range(HOGS))


def run(t):
    kinds = [("官方", None)] if t.impl == "bird" else [("当场写", ""), ("交给写入线程", "kernel-direct-time = 0ms\n")]
    for k, (name, extra) in enumerate(kinds):
        for hog in (False, True):
            a, b, h = (t.lab.node(f"{x}{k}{int(hog)}") for x in "abh")
            link(a, b, "eth0", "eth0", ["192.0.2.1/24"], ["192.0.2.2/24", "192.0.2.3/24"])
            d = t.dut(a, CONF, **({} if extra is None else {"files": {"rbird.limits": "bgp-threads = 1\nshards = 1\n" + extra}}))
            if hog:
                ns = ["nsenter", "-t", str(h.p.pid), "-n"]
                cmds = subprocess.run(["python3", "-c", HOG], capture_output=True, text=True, check=True).stdout
                subprocess.run([*ns, "ip", "-batch", "-"], input=cmds, text=True, check=True)
                time.sleep(2)
            f = subprocess.Popen(["nsenter", "-t", str(b.p.pid), "-n", "python3", "-c", FEED, str(SECS)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            held, begin = [], time.monotonic() + 3
            for x in range(HOGS if hog else 0):
                time.sleep(SECS / (HOGS + 1))
                t0 = time.monotonic()
                subprocess.run([*ns, "ip", "link", "del", f"hog{x}"], check=True)
                held.append([round(t0 - begin, 1), round(time.monotonic() - t0, 2)])
            so, se = f.communicate()
            out = json.loads(so or json.dumps({"出错": se[-600:]}))
            print(name, f"占锁 [第几秒,多久] {held}" if hog else "平静", json.dumps(out, ensure_ascii=False), flush=True)
            assert "到" in out and out["到"] == out["发"], out
            d.stop()
            assert not hog or max(x[1] for x in held) > 0.2, held
