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
sent, lat, alive, gaps, seen = {}, [], {}, [], set()
k, t0, ka = 1, time.monotonic() + 3, time.monotonic()
while (now := time.monotonic()) < t0 + SECS + 5:
    if t0 + k * 0.01 <= now < t0 + SECS:
        sent[k] = now; i.sendall(ann(k)); k += 1; continue
    if now - ka > 2:
        ka = now; i.sendall(msg(4)); o.sendall(msg(4))
    for s in select.select([i, o], [], [], 0.002)[0]:
        d = s.recv(65536)
        if not d: print(json.dumps({"断了": s is o})); sys.exit()
        now = time.monotonic(); buf[s] += d
        for t, b in take(buf[s]):
            if t == 3: print(json.dumps({"断了": list(b[:2])})); sys.exit()
            if t == 4:
                if s in alive and now > t0: gaps.append(now - alive[s])
                alive[s] = now
            if t == 2 and s is o and (c := comm(b)) in sent and c not in seen:
                seen.add(c); lat.append(now - sent[c])
lat.sort(); q = lambda p: round(lat[int(len(lat) * p)] * 1000, 1)
print(json.dumps({"发": k - 1, "到": len(lat), "转发毫秒 [中位,95%,99%,最大]": [q(.5), q(.95), q(.99), round(lat[-1] * 1000)], "保活最长间隔(秒)": round(max(gaps), 2)}, ensure_ascii=False))
'''
HOG = ("print('link add hog0 type dummy'); print('link set hog0 up'); "
       "[print(f'route add {40 + (i >> 16)}.{i >> 8 & 255}.{i & 255}.0/24 dev hog0 table 3999') for i in range(700000)]")


def run(t):
    kinds = [("官方", None)] if t.impl == "bird" else [("当场写", ""), ("交给写入线程", "kernel-direct-time = 0ms\n")]
    for k, (name, extra) in enumerate(kinds):
        for hog in (False, True):
            a, b, h = (t.lab.node(f"{x}{k}{int(hog)}") for x in "abh")
            link(a, b, "eth0", "eth0", ["192.0.2.1/24"], ["192.0.2.2/24", "192.0.2.3/24"])
            d = t.dut(a, CONF, **({} if extra is None else {"files": {"rbird.limits": "bgp-threads = 1\nshards = 1\n" + extra}}))
            if hog:
                h.ask(op="spawn", argv=["sh", "-c", f'while :; do python3 -c "{HOG}" | ip -batch -; ip link del hog0; done'], cwd="/", output="/dev/null")
                time.sleep(3)
            r = subprocess.run(["nsenter", "-t", str(b.p.pid), "-n", "python3", "-c", FEED, str(SECS)], capture_output=True, text=True)
            out = json.loads(r.stdout or json.dumps({"出错": r.stderr[-600:]}))
            print(name, "有人占锁" if hog else "平静", json.dumps(out, ensure_ascii=False), flush=True)
            assert "到" in out and out["到"] == out["发"], out
            if hog:
                h.p.kill()
            d.stop()
