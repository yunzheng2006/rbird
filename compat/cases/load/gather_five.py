#!/usr/bin/env python3
"""攒批下几种"不许等窗口"的变化,从事情发生到内核改完要多久。

  python3 -B compat/cases/load/gather_five.py [--rounds 200] [--gather 25ms] [--busy 500] 名字=程序 … bird

撤无备份 / 撤有备份 / 对端断开 / 保持时间到期 / BFD 掉线。整组的(后三种)量到最后一条。--busy:同时每秒这么多条普通更新。
另量普通宣告:攒批开着又有普通更新时它应当等上大约半个窗口,没等就是窗口没在转,别的快也说明不了什么(退出码 3)。
前三种的起点是对端发出的那一刻;后两种是被测日志里写下超时、掉线的那一刻(微秒)。没看到内核改动的另计,不剔除。
"""
import argparse
import json
import os
import re
import signal
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "../../harness"), os.path.join(HERE, "..")]
import lab  # noqa: E402
from slowtrace import Slow  # noqa: E402
from common import head, link  # noqa: E402

N, GROUP, BFDS = 14, 20, 4  # 可断的会话数;每条会话带几条路由;带 BFD 的对端数
EVERY = "撤,对端,保持,BFD"
BFD = "min rx interval 50 ms; min tx interval 50 ms; multiplier 3;"

FEED = r'''
import select, socket, struct, sys, threading, time
N, GROUP, BUSY = map(int, sys.argv[1:4])
msg = lambda t, b=b"": b"\xff" * 16 + struct.pack("!HB", 19 + len(b), t) + b
net = lambda a, b, c: bytes([24, a, b, c])
def ann(n, me, ases, med=1):
    a = b"\x40\x01\x01\0" + b"\x40\x02" + bytes([2 + 4 * len(ases), 2, len(ases)]) + b"".join(struct.pack("!I", x) for x in ases)
    a += b"\x40\x03\x04" + socket.inet_aton(me) + b"\x80\x04\x04" + struct.pack("!I", med)
    return msg(2, struct.pack("!HH", 0, len(a)) + a + n)
wd = lambda n: msg(2, struct.pack("!H", len(n)) + n + b"\0\0")
def exact(s, n):
    b = b""
    while len(b) < n:
        x = s.recv(n - len(b))
        if not x: raise OSError("断了")
        b += x
    return b
def one(s):
    h = exact(s, 19)
    exact(s, struct.unpack("!H", h[16:18])[0] - 19)
    return h[18]
class Peer:
    """自己重连、按时发 KEEPALIVE;`mute` 后不再发,等被测的保持时间到期。"""
    def __init__(self, me, asn, hold, first):
        self.me, self.asn, self.hold, self.first, self.ready, self.mute, self.s = me, asn, hold, first, False, False, None
        self.lock = threading.Lock()
        threading.Thread(target=self.run, daemon=True).start()
    def run(self):
        while True:
            try:
                s = socket.create_connection(("192.0.2.1", 179), 5, (self.me, 0))
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                s.sendall(msg(1, struct.pack("!BHH", 4, self.asn, self.hold) + socket.inet_aton(self.me) + b"\x0e\x02\x0c\x01\x04\0\x01\0\x01\x41\x04" + struct.pack("!I", self.asn)))
                assert one(s) == 1
                s.sendall(msg(4))
                while one(s) != 4: pass
                self.mute = False; self.s = s
                if self.first: s.sendall(self.first)
                self.ready = True
                s.settimeout(None)
                while True:
                    if not self.mute:
                        with self.lock: s.sendall(msg(4))
                    if select.select([s], [], [], 0.7)[0]:
                        t = s.recv(65536)
                        if not t: break
                        if self.mute and b"\x03" in t[18:19]: break
                        time.sleep(0.3)
            except (OSError, AssertionError, ValueError) as e:
                if self.ready and self.hold > 3: print(time.time(), self.me, "断了", repr(e), file=sys.stderr, flush=True)
            self.ready = False
            try: s.close()
            except Exception: pass
            time.sleep(0.2)
def busy(p):
    while not p.ready: time.sleep(0.05)
    t0, k = time.monotonic(), 0
    while True:
        a = time.monotonic()
        with p.lock: p.s.sendall(ann(net(50, k % 2000 >> 8, k % 2000 & 255), p.me, [p.asn], 1 + k // 2000))
        k += 1
        if time.monotonic() - a > 0.2: print(time.time(), "发一条卡了 %.2f 秒" % (time.monotonic() - a), file=sys.stderr, flush=True)
        d = t0 + k / BUSY - time.monotonic()
        if d > 0: time.sleep(d)
main = Peer("192.0.2.2", 64501, 240, None)
back = Peer("192.0.2.3", 64502, 240, None)
cuts = [Peer(f"192.0.2.{20 + k}", 64520 + k, 3, ann(b"".join(net(70, k, i) for i in range(GROUP)), f"192.0.2.{20 + k}", [64520 + k])) for k in range(N)]
if BUSY: threading.Thread(target=busy, args=(Peer("192.0.2.4", 64503, 240, None),), daemon=True).start()
for l in sys.stdin:
    w = l.split(); t = time.time(); r = None
    if w[0] == "ready": r = int(all(p.ready for p in [main, back] + cuts))
    if w[0] == "up": r = int(cuts[int(w[1])].ready)
    if w[0] == "backup": back.s.sendall(ann(net(81, 0, int(w[1])), back.me, [back.asn] * 3))
    if w[0] == "add": main.s.sendall(ann(net(int(w[1]), 0, int(w[2])), main.me, [main.asn]))
    if w[0] == "del": main.s.sendall(wd(net(int(w[1]), 0, int(w[2]))))
    if w[0] == "cut": cuts[int(w[1])].s.shutdown(socket.SHUT_RDWR)
    if w[0] == "mute": cuts[int(w[1])].mute = True
    print(t if r is None else r, flush=True)
'''

MON = r'''
import select, socket, struct, sys, time
s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
s.setsockopt(socket.SOL_SOCKET, 33, 1 << 26); s.bind((0, 0x40))
f = open(sys.argv[1], "w", buffering=1)  # 逐行落盘:更新不停时没有空闲,攒着的会在收场时丢掉
print("好", flush=True)
while True:
    if not select.select([s], [], [], 0.2)[0]: continue
    d, now, o = s.recv(1 << 18), time.time(), 0   # ENOBUFS 就让它退出:漏了不能当没事
    while o + 28 <= len(d):
        n, ty = struct.unpack_from("=IH", d, o)
        if n < 28: break
        dst = gw = None; tb = d[o + 20]; p = o + 28
        while p + 4 <= o + n:
            l, t = struct.unpack_from("=HH", d, p)
            if l < 4: break
            if t == 1: dst = d[p + 4:p + 8]
            elif t == 5: gw = socket.inet_ntoa(d[p + 4:p + 8])
            elif t == 15: tb = struct.unpack_from("=I", d, p + 4)[0]
            p += l + 3 & ~3
        if ty in (24, 25) and tb == 3100 and dst and dst[0] != 50:
            f.write(f"{now:.6f} {'+' if ty == 24 else '-'} {socket.inet_ntoa(dst)} {gw}\n")
        o += n + 3 & ~3
'''


def config():
    c = head().replace("timeformat log iso long;", "timeformat log iso long us;") + "debug protocols { events, states };\n"
    c += f'protocol bfd {{ interface "l*" {{ {BFD} }}; }}\nprotocol kernel k4 {{ kernel table 3100; metric 640; scan time 600; ipv4 {{ import none; export all; }}; }}\n'
    peers = [("main", 2, 64501), ("back", 3, 64502), ("busy", 4, 64503)] + [(f"cut{k}", 20 + k, 64520 + k) for k in range(N)]
    for name, ip, asn in peers:
        c += f"protocol bgp {name} {{ local 192.0.2.1 as 64500; neighbor 192.0.2.{ip} as {asn}; passive; hold time 240; error wait time 1, 1; ipv4 {{ import all; export none; }}; }}\n"
    for k in range(BFDS):
        c += f"protocol bgp live{k} {{ local 198.51.100.{4 * k + 1} as 64500; neighbor 198.51.100.{4 * k + 2} as {64600 + k}; bfd on; connect delay time 1; connect retry time 1; error wait time 1, 1; ipv4 {{ import all; export none; }}; }}\n"
    return c


def far(k):
    nets = " ".join(f"route 60.{k}.{i}.0/24 blackhole;" for i in range(GROUP))
    return head(10 + k).replace("timeformat log iso long;", "timeformat log iso long us;") + "debug protocols { events, states };\n" + f"""protocol bfd {{ interface "e0" {{ {BFD} }}; }}
protocol static {{ ipv4; {nets} }}
protocol bgp up {{ local 198.51.100.{4 * k + 2} as {64600 + k}; neighbor 198.51.100.{4 * k + 1} as 64500; bfd on; connect delay time 1; connect retry time 1; error wait time 1, 1; ipv4 {{ import none; export all; next hop self; }}; }}
"""


def run(o, name, impl, prog):
    if impl == "rbird":
        os.environ["RBIRD"] = prog
    with lab.Lab() as l:
        a, b = l.node("a"), l.node("b")
        link(a, b, "eth0", "eth0", ["192.0.2.1/24"], [f"192.0.2.{x}/24" for x in [2, 3, 4] + [20 + k for k in range(N)]], 1)
        d = a.daemon(impl, config(), start=False)
        if impl == "rbird":
            d.write(f"state-dir = {d.dir}/state\nkernel-gather-time = {o.gather}\n", "rbird.limits")
        far_ = []
        for k in range(BFDS):
            c = l.node(f"c{k}")
            link(a, c, f"l{k}", "e0", [f"198.51.100.{4 * k + 1}/30"], [f"198.51.100.{4 * k + 2}/30"], 2 + k)
            far_.append(c.daemon("bird", far(k)))
        d.start()
        ns = lambda n: ["nsenter", "-t", str(n.p.pid), "-n"]
        mon = subprocess.Popen([*ns(a), "python3", "-c", MON, f"{a.dir}/mon"], stdout=subprocess.PIPE, text=True)
        assert mon.stdout.readline(), "旁听没起来"
        f = subprocess.Popen([*ns(b), "python3", "-c", FEED, str(N), str(GROUP), str(o.busy)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

        def tell(x):
            f.stdin.write(x + "\n")
            f.stdin.flush()
            return float(f.stdout.readline())

        seen, offset = [], 0
        t_begin, ticks = time.time(), []

        def beat():  # 整机卡住时它也会卡住:拿来分清是程序慢还是机器停
            while True:
                x = time.monotonic()
                time.sleep(0.02)
                x = time.monotonic() - x
                if x > 0.12:
                    ticks.append((round(time.time() - t_begin, 2), round(x, 2)))

        import threading
        threading.Thread(target=beat, daemon=True).start()

        def news():
            nonlocal offset
            with open(f"{a.dir}/mon") as g:
                g.seek(offset)
                t = g.read()
            t = t[:t.rfind("\n") + 1]
            offset += len(t.encode())
            for x in t.split("\n")[:-1]:
                t0, op, dst, gw = x.split()
                seen.append((float(t0), op, dst, gw))

        table = lambda pre: sum(x.startswith(pre) for x in a.sh(["ip", "route", "show", "table", "3100"]).split("\n"))
        lab.wait_until("会话都起来", lambda: tell("ready") == 1, 60)
        lab.wait_until("各组都进内核", lambda: table("70.") == N * GROUP and table("60.") == BFDS * GROUP, 60)
        if o.busy:
            lab.wait_until("普通更新流转起来", lambda: table("50.") == 2000, 60)
        slow = Slow(a.dir)
        marks, stops, conts, R = [], [], [], o.rounds
        for i in range(200 if "撤" in o.only else 0):
            tell(f"backup {i}")
        time.sleep(1)
        for i in range(R if "撤" in o.only else 0):
            k = i % 200
            marks.append(("普通宣告", tell(f"add 80 {k}"), "+", [f"80.0.{k}.0"], None))
            tell(f"add 81 {k}")
            time.sleep(0.113)
            marks.append(("撤无备份", tell(f"del 80 {k}"), "-", [f"80.0.{k}.0"], None))
            time.sleep(0.061)
            marks.append(("撤有备份", tell(f"del 81 {k}"), "+", [f"81.0.{k}.0"], "192.0.2.3"))
            time.sleep(0.087)
        group = lambda x, k: [f"{x}.{k}.{i}.0" for i in range(GROUP)]
        for kind, cmd in (("对端断开", "cut"), ("保持时间到期", "mute")):
            if kind[:2] not in o.only:
                continue
            for i in range(R):
                k = i % N
                lab.wait_until("这条会话回来", lambda: tell(f"up {k}") == 1, 20)
                time.sleep(0.35 + 0.0037 * (i % 10))
                n = len(d.log()) if cmd == "mute" and i < N else 0
                t = tell(f"{cmd} {k}")
                if cmd == "cut":
                    marks.append((kind, t, "-", group(70, k), None))
            if cmd == "mute":
                time.sleep(5)
        # 到期的时刻从日志里取;每条会话各有自己的名字
        for m in re.finditer(r"^(\S+ \S+?)\.(\d+) .*cut(\d+): Error: Hold timer expired", d.log(), re.M):
            t = time.mktime(time.strptime(m[1], "%Y-%m-%d %H:%M:%S")) + float("0." + m[2])
            marks.append(("保持时间到期", t, "-", group(70, int(m[3])), None))

        def steady(k):
            """会话和 BFD 都起来、一秒没有变动,而且是两头都认的 Up。"""
            who, up = f"198.51.100.{4 * k + 2}", re.compile(rf"live{k}: |Session to 198\.51\.100\.{4 * k + 2} ")
            last = [x for x in d.log().split("\n")[-4000:] if up.search(x)][-1:]
            if last:
                m = re.match(r"(\S+ \S+?)\.(\d+) ", last[0])
                if time.time() - time.mktime(time.strptime(m[1], "%Y-%m-%d %H:%M:%S")) - float("0." + m[2]) < 1:
                    return False
            row = next((x for x in d("show bfd sessions").text.split("\n") if x.split()[:1] == [who]), "")
            # 对端被放开时先发一个旧会话的包,随即换了新编号:被测照旧包转成 Up,之后两头编号对不上,挂满 3 秒才掉,
            # 会话也跟着断一次(官方也这样)。这种 Up 的超时还是没协商过的 3 秒,协商好的是 0.150
            return " Up " in row and row.endswith(" 0.150") and "Established" in d(f"show protocols live{k}").text and table(f"60.{k}.") == GROUP

        def downs(k, n):
            return [time.mktime(time.strptime(x[1], "%Y-%m-%d %H:%M:%S")) + float("0." + x[2])
                    for x in re.finditer(rf"^(\S+ \S+?)\.(\d+) .*live{k}: BFD session down", d.log()[n:], re.M)]

        def both(path):
            """两边的整份日志连同停、放对端的时刻:摘录往往缺关键的那几行。"""
            with open(path, "w") as g:
                g.write(f"停(时刻, 第几路) {stops[-12:]}\n放 {conts[-12:]}\n" + d.log())
                for x, q in enumerate(far_):
                    g.write(f"\n==== 对端 {x}\n" + q.log())

        i = early = 0
        while i < (R if "BFD" in o.only else 0):
            k = i % BFDS
            lab.wait_until("带 BFD 的这路回来", lambda: steady(k), 40)
            n = len(d.log())
            time.sleep(0.2 + 0.0037 * (i % 10))
            halt = time.time()
            stops.append((halt, k))
            far_[k].signal(signal.SIGSTOP)  # 只停进程,TCP 还连着,只有 BFD 能发现
            try:
                hit = lab.wait_until("BFD 掉线", lambda: downs(k, n), 10)
                time.sleep(0.15)
            except lab.Fail:
                both(f"/tmp/five-{name}.log")
                print(f"  第 {i} 遍没等到 BFD 掉线:进程 {d.pid()},发送端 {f.poll()},整机停顿 {ticks[-8:]};两边的日志在 /tmp/five-{name}.log", flush=True)
                raise
            finally:
                far_[k].signal(signal.SIGCONT)
                conts.append((time.time(), k))
            if hit[0] < halt:  # 停之前自己就掉过线(官方也会):不是我们造成的那次,重来
                early += 1
                both(f"/tmp/five-{name}-early{early}.log")
                if early > R / 5:
                    raise lab.Fail(f"停之前自己掉线的太多:{early} 次")
                continue
            marks.append(("BFD 掉线", hit[0], "-", group(60, k), None))
            i += 1
        if early:
            print(f"  BFD 掉线:停之前会话自己掉过,作废重来 {early} 遍", flush=True)
        if ticks:
            print(f"  整机停顿(秒,多久):{ticks[:20]}", flush=True)
        time.sleep(1)
        assert mon.poll() is None and f.poll() is None, "旁听或对端自己退出了"
        news()
        for x in (mon, f):
            x.kill()
            x.wait()
        by = {}
        for t, op, dst, gw in seen:
            by.setdefault((op, dst), []).append((t, gw))
        res, shown, full = {}, 0, d.log()
        for kind, t, op, nets, via in marks:
            last = []
            for x in nets:
                hit = [q for q, gw in by.get((op, x), []) if t - 0.001 < q < t + 2 and (via is None or gw == via)]
                last.append(hit[0] if hit else None)
            res.setdefault(kind, []).append(None if None in last else round((max(last) - t) * 1000, 3))
            if None in last and shown < 6:
                shown += 1
                near = [(round((q - t) * 1000, 2), sign, x) for x in nets for sign in "+-" for q, _ in by.get((sign, x), []) if abs(q - t) < 5]
                near.sort()
                print(f"  没看到改完:{kind} {nets[0]} 等,起点 {time.strftime('%H:%M:%S', time.localtime(t))}.{int(t % 1 * 1e6):06d};前后 5 秒内核(毫秒,增删,前缀):头 {near[:4]} 尾 {near[-4:]} 共 {len(near)}", flush=True)
                if stops:
                    x = min(stops, key=lambda v: abs(v[0] - t))
                    print(f"    停对端进程的时刻:起点前 {(t - x[0]) * 1000:.1f} 毫秒(第 {x[1]} 路)", flush=True)
                hms = [time.strftime("%H:%M:%S", time.localtime(t + x)) for x in (-1, 0, 1)]
                tag = {"60": "live", "70": "cut"}.get(nets[0].split(".")[0], "main") + (nets[0].split(".")[1] if nets[0][0] in "67" else "")
                for x in [x for x in full.split("\n") if any(h in x for h in hms) and (tag + ":" in x or tag[:4] == "live" and f"Session to 198.51.100.{4 * int(tag[4:]) + 2} " in x)][-34:]:
                    print("    " + x[:170], flush=True)
        rows = [(t, x) for kind in res if kind != "普通宣告" for t, x in zip([m[1] for m in marks if m[0] == kind], res[kind])]
        slow.keep(rows if sum(x is not None and x > slow.limit for _, x in rows) <= 20 else [], name)
        return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("impls", nargs="+")
    ap.add_argument("--rounds", type=int, default=200)
    ap.add_argument("--gather", default="25ms")
    ap.add_argument("--busy", type=int, default=0)
    ap.add_argument("--only", default=EVERY, help="只跑其中几种,逗号分开;报数只能用全的")
    ap.add_argument("--json", default="")
    o = ap.parse_args()
    bad, every = 0, {}
    for x in o.impls:
        name, prog = x.split("=", 1) if "=" in x else (x, "")
        print(f"=== {name} {'gather=' + o.gather if prog else '官方'} 同时每秒 {o.busy} 条普通更新", flush=True)
        try:
            every[name] = res = run(o, name, "rbird" if prog else "bird", prog)
        except lab.Fail as e:
            print(f"  没跑成:{e}")
            bad = 3
            continue
        for kind in ("普通宣告", "撤无备份", "撤有备份", "对端断开", "保持时间到期", "BFD 掉线"):
            v = res.get(kind, [])
            if not v and o.only != EVERY:
                continue
            y = sorted(z for z in v if z is not None)
            if len(y) < o.rounds:
                bad = 3
            if y:
                print(f"  {kind}:{len(v)} 遍,没看到改完 {len(v) - len(y)},中位 {y[len(y) // 2]:.2f} p99 {y[int(len(y) * .99)]:.2f} 最长 {y[-1]:.2f} 毫秒", flush=True)
            else:
                print(f"  {kind}:没有数据({len(v)} 遍)", flush=True)
        if prog and o.busy and "撤" in o.only and o.gather.strip("0ms"):
            y = sorted(z for z in res["普通宣告"] if z is not None)
            half = float(o.gather.removesuffix("ms")) / 2
            if not y or y[len(y) // 2] < half / 2:
                print("  普通宣告没在等:窗口没在转,这份不算数", flush=True)
                bad = 3
    if o.json:
        json.dump(every, open(o.json, "w"), ensure_ascii=False)
    sys.exit(bad)


if __name__ == "__main__":
    main()
