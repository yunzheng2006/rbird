"""内核写入攒小批:每秒 500 条变化时写入线程醒得少;撤销(有没有别的顶上都算)和默认路由不等;孤零零的一条马上写;灌表不变慢。
同一个程序,拿 `kernel-gather-time = 0`(不攒)作对照。只跑 rbird。"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "cases"))
from common import head, link  # noqa: E402

CONF = head() + """protocol bgp up { local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; passive; ipv4 { import all; export none; }; }
ALTprotocol kernel k4 { kernel table 3100; metric 640; scan time 600; ipv4 { export all; }; }
"""
# 对端:灌 N 条,然后每秒 RATE 条地改属性;其间隔一阵撤一条、改一次默认路由,自己看内核表过多久跟上
FEED = r'''
import json, os, socket, struct, subprocess, sys, time
N, RATE, SECS, table = int(sys.argv[1]), int(sys.argv[2]), float(sys.argv[3]), {}
msg = lambda t, b=b"": b"\xff" * 16 + struct.pack("!HB", 19 + len(b), t) + b
net = lambda i: struct.pack("!BI", 24, (20 << 24) + (i << 8))[:4]
def ann(n, med, gw=b"\xc0\x00\x02\x02"):
    a = b"\x40\x01\x01\0" + b"\x40\x02\x06\x02\x01" + struct.pack("!I", 64501) + b"\x40\x03\x04" + gw + b"\x80\x04\x04" + struct.pack("!I", med)
    return msg(2, struct.pack("!HH", 0, len(a)) + a + n)
wd = lambda n: msg(2, struct.pack("!H", len(n)) + n + b"\0\0")
s = socket.create_connection(("192.0.2.1", 179), 20, ("192.0.2.2", 0))
s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
s.sendall(msg(1, struct.pack("!BHH", 4, 64501, 90) + socket.inet_aton("192.0.2.2") + b"\x0e\x02\x0c\x01\x04\0\x01\0\x01\x41\x04" + struct.pack("!I", 64501)))
buf = b""
while buf.count(b"\xff" * 16) < 2:
    buf += s.recv(4096)
s.sendall(msg(4))
for i in range(0, N, 200):
    s.sendall(ann(b"".join(net(j) for j in range(i, min(N, i + 200))), 1))
print("fed", flush=True)
sys.stdin.readline()
t0 = time.monotonic(); k = 0
marks = []
while time.monotonic() - t0 < SECS:
    s.sendall(ann(net(k % (N - 100)), 2 + k // N))
    k += 1
    if k % (RATE * 2) == 0:
        v = N - 1 - k // (RATE * 2)
        s.sendall(wd(net(v)))
        marks.append(("撤销", time.time(), v))
    if k % (RATE * 2) == RATE:
        s.sendall(ann(b"\0", 5, bytes([192, 0, 2, 10 + k // RATE % 100])))
        marks.append(("默认", time.time(), 0))
    d = t0 + k / RATE - time.monotonic()
    if d > 0:
        time.sleep(d)
time.sleep(1)
for i in range(5):
    v = N - 90 + i
    s.sendall(ann(net(v), 9, b"\xc0\0\2\x09"))
    marks.append(("单条", time.time(), v))
    time.sleep(0.5)
print(json.dumps(marks), flush=True)
sys.stdin.readline()
'''
N, RATE, SECS = 200000, 500, 20
# 撤的那些里一半另有一条差一些的顶上
ALT = [N - 1 - m for m in range(2, 40, 2)]
name4 = lambda v: f"{20 + (v >> 16)}.{v >> 8 & 255}.{v & 255}.0/24"
CONF = CONF.replace("ALT", "protocol static alt { ipv4 { preference 50; }; " + " ".join(f"route {name4(v)} via 192.0.2.3;" for v in ALT) + " }\n")


def run(t):
    import subprocess

    import lab

    res = {}
    for name, extra in (("不攒", "kernel-gather-time = 0ms\n"), ("攒", "kernel-gather-time = 25ms\n")):
        a, b = t.lab.node("a" + name[0].encode().hex()), t.lab.node("b" + name[0].encode().hex())
        link(a, b, "eth0", "eth0", ["192.0.2.1/24"], ["192.0.2.2/24"])
        d = t.dut(a, CONF, files={"rbird.limits": "kernel-share = 100%\n" + extra})
        pid = d.pid()
        assert ("rbird.limits" not in d.log()) or "unknown" not in d.log(), d.log()
        ns = lambda n: ["nsenter", "-t", str(n.p.pid), "-n"]
        t0 = time.monotonic()
        f = subprocess.Popen([*ns(b), "python3", "-c", FEED, str(N), str(RATE), str(SECS)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        assert f.stdout.readline() == "fed\n"
        count = lambda: int(subprocess.run([*ns(a), "sh", "-c", "ip route show table 3100 | wc -l"], capture_output=True, text=True).stdout)
        lab.wait_until("灌完", lambda: count() == N, 60, 0.1)
        load = time.monotonic() - t0
        time.sleep(3)
        # 灌完才开始听:灌表时通知太多,缓冲溢出它就退出了
        out = open(f"{a.dir}/mon", "w+")
        mon = subprocess.Popen([*ns(a), "ip", "-ts", "-4", "-rcvbuf", str(64 << 20), "monitor", "route"], stdout=out, text=True)
        time.sleep(0.5)
        tid = next(x for x in os.listdir(f"/proc/{pid}/task") if open(f"/proc/{pid}/task/{x}/comm").read() == "krt\n")
        wakes = lambda: int(next(x for x in open(f"/proc/{pid}/task/{tid}/status") if x.startswith("voluntary")).split()[1])
        w, c = wakes(), time.monotonic()
        f.stdin.write("go\n")
        f.stdin.flush()
        time.sleep(SECS)
        per_min = (wakes() - w) * 60 / (time.monotonic() - c)
        marks = json.loads(f.stdout.readline())
        time.sleep(1)
        assert mon.poll() is None, "ip monitor 自己退出了"
        mon.terminate()
        mon.wait()
        out.seek(0)
        # [年-月-日T时:分:秒.微秒] [Deleted ]前缀 …
        seen = []
        for x in out.read().split("\n"):
            w2 = x.split("] ", 1)
            if len(w2) == 2 and "table 3100" in x:
                h = time.strptime(w2[0][1:].split(".")[0], "%Y-%m-%dT%H:%M:%S")
                seen.append((time.mktime(h) + float("0." + w2[0].split(".")[1]), w2[1]))
        late = {}
        for kind, at, v in marks:
            p = "default" if kind == "默认" else name4(v)
            kind = "换备用" if kind == "撤销" and v in ALT else kind
            hit = [x for x, y in seen if x > at - 0.001 and p in y.split() and (kind != "撤销" or y.startswith("Deleted"))]
            late.setdefault(kind, []).append(round((min(hit) - at) * 1000, 1) if hit else None)
        f.stdin.close()
        f.wait(10)
        d.stop()
        res[name] = (load, per_min, late)
        print(name, f"灌 {N} 条 {load:.1f} 秒;每秒 {RATE} 条时每分钟醒 {per_min:.0f} 次;到内核用了(毫秒)", {k: (sorted(v, key=lambda x: x or 1e9)[len(v) // 2], max(v, key=lambda x: x or 1e9)) for k, v in late.items()}, "(中位, 最大)")
    (l0, _, _), (l1, w1, late) = res["不攒"], res["攒"]
    assert w1 <= 3600, w1  # 目标 3000,另有急的和平静时的
    assert l1 < l0 * 1.15 + 0.5, (l0, l1)
    for k, v in late.items():
        assert None not in v and sorted(v)[len(v) // 2] < 10, (k, v)
    t.rec("攒着写", f"每分钟醒 {w1:.0f} 次;灌表 {l1:.1f} 秒,不攒 {l0:.1f} 秒;到内核中位(毫秒) { {k: sorted(v)[len(v) // 2] for k, v in late.items()} }")
