"""攒批开着、窗口一直转着时,三样不许等窗口:对端撤一条、对端断开、BFD 掉线。每样反复做,量到内核里删掉用了多久
(整组的看最后一条)。拿 `kernel-gather-time = 0` 的同一程序作对照;另量普通的宣告确实在等窗口,否则等于没测到。只跑 rbird。"""
import json
import os
import re
import signal
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "cases"))
from common import head, link  # noqa: E402

COVERS = []
GROUP, ROUNDS = 50, 12
CONF = head().replace("timeformat log iso long;", "timeformat log iso long us;") + """debug protocols { events, states };
protocol bfd { interface "eth1" { min rx interval 50 ms; min tx interval 50 ms; multiplier 3; }; }
protocol bgp busy { local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; passive; ipv4 { import all; export none; }; }
protocol bgp cut { local 192.0.2.1 as 64500; neighbor 192.0.2.4 as 64502; passive; error wait time 1, 1; ipv4 { import all; export none; }; }
protocol bgp live { local 198.51.100.1 as 64500; neighbor 198.51.100.2 as 64503; bfd on; connect delay time 1; connect retry time 1; error wait time 1, 1; ipv4 { import all; export none; }; }
protocol kernel k4 { kernel table 3100; metric 640; scan time 600; ipv4 { export all; }; }
"""
LIVE = head(2) + """protocol bfd { interface "eth1" { min rx interval 50 ms; min tx interval 50 ms; multiplier 3; }; }
protocol static { ipv4; """ + " ".join(f"route 60.0.{i}.0/24 blackhole;" for i in range(GROUP)) + """ }
protocol bgp up { local 198.51.100.2 as 64503; neighbor 198.51.100.1 as 64500; bfd on; connect delay time 1; connect retry time 1; error wait time 1, 1; ipv4 { import none; export all; next hop self; }; }
"""
# 一条会话每秒改 500 条属性,窗口才一直转着;另一条听吩咐:add/del 一条、cut 断开、open 重连并灌一组
FEED = r'''
import socket, struct, sys, threading, time
msg = lambda t, b=b"": b"\xff" * 16 + struct.pack("!HB", 19 + len(b), t) + b
net = lambda a, i: bytes([24, a, i >> 8, i & 255])
def ann(n, asn, med):
    a = b"\x40\x01\x01\0" + b"\x40\x02\x06\x02\x01" + struct.pack("!I", asn) + b"\x40\x03\x04\xc0\x00\x02\x02" + b"\x80\x04\x04" + struct.pack("!I", med)
    return msg(2, struct.pack("!HH", 0, len(a)) + a + n)
wd = lambda n: msg(2, struct.pack("!H", len(n)) + n + b"\0\0")
def up(me, asn):
    end = time.time() + 30
    while True:
        try:
            s = socket.create_connection(("192.0.2.1", 179), 5, (me, 0))
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            s.sendall(msg(1, struct.pack("!BHH", 4, asn, 0) + socket.inet_aton(me) + b"\x0e\x02\x0c\x01\x04\0\x01\0\x01\x41\x04" + struct.pack("!I", asn)))
            b = b""
            while len(b) < 19 or len(b) < struct.unpack("!H", b[16:18])[0] + 19:
                x = s.recv(4096)
                if not x: raise OSError
                b += x
            assert b[18] == 1, b
            s.sendall(msg(4))
            return s
        except OSError:
            if time.time() > end: raise
            time.sleep(0.2)
def busy():
    s, t0, k = up("192.0.2.2", 64501), time.monotonic(), 0
    while True:
        s.sendall(ann(net(50, k % 2000), 64501, 1 + k // 2000)); k += 1
        d = t0 + k / 500 - time.monotonic()
        if d > 0: time.sleep(d)
threading.Thread(target=busy, daemon=True).start()
c = None
for l in sys.stdin:
    w = l.split()
    if w[0] == "open":
        c = up("192.0.2.4", 64502); c.sendall(ann(b"".join(net(70, i) for i in range(int(w[1]))), 64502, 1))
    t = time.time()
    if w[0] == "add": c.sendall(ann(net(80, int(w[1])), 64502, 1))
    if w[0] == "del": c.sendall(wd(net(80, int(w[1]))))
    if w[0] == "cut": c.close()
    print(t, flush=True)
'''


def run(t):
    import lab

    res = {}
    for name, ms in (("不攒", 0), ("攒", 25)):
        a, b, c = (t.lab.node(x + str(ms)) for x in "abc")
        link(a, b, "eth0", "eth0", ["192.0.2.1/24"], ["192.0.2.2/24", "192.0.2.4/24"])
        link(a, c, "eth1", "eth1", ["198.51.100.1/30"], ["198.51.100.2/30"], k=2)
        d = t.dut(a, CONF, files={"rbird.limits": f"kernel-share = 100%\nkernel-gather-time = {ms}ms\n"})
        p = t.peer(c, LIVE)
        ns = lambda n: ["nsenter", "-t", str(n.p.pid), "-n"]
        out = open(f"{a.dir}/mon", "w")
        mon = subprocess.Popen([*ns(a), "ip", "-ts", "-4", "-rcvbuf", str(64 << 20), "monitor", "route"], stdout=out, text=True)
        f = subprocess.Popen([*ns(b), "python3", "-c", FEED], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

        def tell(x):
            f.stdin.write(x + "\n")
            f.stdin.flush()
            return float(f.stdout.readline())

        # 写进头一条之前这张表还不存在,ip 会报错;一直不来的话下面等不到 2000 条
        kernel = lambda net8: sum(x.split()[0].startswith(net8) for x in a.sh(["sh", "-c", "ip route show table 3100 2>/dev/null || :"]).split("\n") if x)
        lab.wait_until("更新流转起来", lambda: kernel("50.") == 2000, 30)
        marks = []
        tell(f"open {GROUP}")
        for i in range(ROUNDS * 3):  # 撤一条,和普通的宣告轮着来
            marks.append(("宣告", tell(f"add {i}"), f"80.0.{i}.0/24", 1))
            time.sleep(0.113)
            marks.append(("撤一条", tell(f"del {i}"), f"80.0.{i}.0/24", 1))
            time.sleep(0.137)
        for i in range(ROUNDS):
            lab.wait_until("断开的那路收齐", lambda: kernel("70.") == GROUP, 30)
            time.sleep(0.3 + 0.007 * i)
            marks.append(("对端断开", tell("cut"), "70.", GROUP))
            lab.wait_until("断开后删完", lambda: kernel("70.") == 0, 10)
            tell(f"open {GROUP}")
        for i in range(ROUNDS):
            lab.wait_until("带 BFD 的那路收齐", lambda: kernel("60.") == GROUP, 30)
            lab.wait_until("BFD 起来", lambda: " Up " in d("show bfd sessions").text, 20)
            time.sleep(0.3 + 0.007 * i)
            n = len(d.log())
            # 只停进程:TCP 还连着,只有 BFD 能发现
            p.signal(signal.SIGSTOP)
            try:
                down = lab.wait_until("BFD 掉线", lambda: re.search(r"^(\S+ \S+) .*live: BFD session down", d.log()[n:], re.M), 10)
                lab.wait_until("BFD 掉线后删完", lambda: kernel("60.") == 0, 10)
            finally:
                p.signal(signal.SIGCONT)
            h, us = down[1].split(".")
            marks.append(("BFD 掉线", time.mktime(time.strptime(h, "%Y-%m-%d %H:%M:%S")) + float("0." + us), "60.", GROUP))
        time.sleep(0.5)
        assert mon.poll() is None and f.poll() is None, "旁听或对端自己退出了"
        for x in (mon, f):
            x.terminate()
            x.wait()
        # [年-月-日T时:分:秒.微秒] [Deleted ]前缀 …
        seen = []
        with open(f"{a.dir}/mon") as g:
            for m in re.finditer(r"^\[(\S+)\.(\d+)\] (Deleted )?(\S+) .*table 3100", g.read(), re.M):
                seen.append((time.mktime(time.strptime(m[1], "%Y-%m-%dT%H:%M:%S")) + float("0." + m[2]), bool(m[3]), m[4]))
        late = {}
        for kind, at, net, n in marks:
            hit = [x for x, gone, w in seen if at - 0.001 < x < at + 5 and gone == (kind != "宣告") and w.startswith(net)][:n]
            assert len(hit) == n, (name, kind, at, len(hit))
            late.setdefault(kind, []).append((hit[-1] - at) * 1000)
        res[name] = late
        d.stop()
        print(name, {k: "中位 %.1f 最长 %.1f 毫秒(%d 次)" % (sorted(v)[len(v) // 2], max(v), len(v)) for k, v in late.items()})
    mid = lambda v: sorted(v)[len(v) // 2]
    # 普通宣告平均等半个窗口;没在等就是窗口没转着,下面几条过了也不算数
    assert mid(res["攒"]["宣告"]) > mid(res["不攒"]["宣告"]) + 5, "窗口没转着,没测到"
    for k in ("撤一条", "对端断开", "BFD 掉线"):
        on, off = sorted(res["攒"][k]), sorted(res["不攒"][k])
        # 要是在等窗口,中位会多出约 12 毫秒,每四次有一次超过 18
        assert mid(on) < mid(off) + 4, (k, on, off)
        assert on[len(on) * 3 // 4] < off[len(off) * 3 // 4] + 8, (k, on, off)
    t.rec("到内核用了几毫秒,中位", {n: {k: round(mid(v), 1) for k, v in x.items()} for n, x in res.items()})
