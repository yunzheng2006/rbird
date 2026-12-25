#!/usr/bin/env python3
"""更好的路由还在攒着时,内核里那条被撤;同一对端换下一跳。各要多久写进内核。

  python3 -B compat/cases/load/gather_better.py --scene better|nexthop [--runs 100] [--gather 500ms] 名字=程序 … bird

better:A 的(AS 路径长)在内核里;krt 歇着时 B 宣告更好的,随即 A 撤。量从发撤销到内核指向 B。
nexthop:A 的在内核里;krt 歇着时 A 重发同一前缀,换了下一跳。量从发出到内核改过去。
有效与否只看发出之前:内核仍指着旧的;垃圾路由刚写进内核,窗口剩一半以上;better 还要在程序的表里查到 B 已是最优,
nexthop 用探针(一条无关的普通路由没被写进内核)。都不看延迟。没开攒批的,更好的那条早已写进内核,better 不适用。
"""
import argparse
import importlib.util
import json
import os
import socket
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("gf", os.path.join(HERE, "gather_flush.py"))
gf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gf)
lab, link, Slow = gf.lab, gf.link, gf.Slow

CONF = """\
log "log" {{ info, warning, error, fatal, bug }};
router id 192.0.2.1;
timeformat base iso long;
protocol device {{ scan time 10; }}
protocol kernel k {{ ipv4 {{ import none; export all; }}; kernel table {t}; scan time 600; }};
protocol bgp peer_a {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; passive; hold time 240; ipv4 {{ import all; export none; }}; }};
protocol bgp peer_b {{ local 192.0.2.5 as 64500; neighbor 192.0.2.6 as 64502; passive; hold time 240; ipv4 {{ import all; export none; }}; }};
"""

HEAD = gf.PEER_A[:gf.PEER_A.index("# Connect\n")]
PEER = HEAD + r'''
SCENE, CTL = sys.argv[9], sys.argv[10]

def dial(ip, dut, asn):
    s = socket.socket(); s.settimeout(20); s.bind((ip, 0)); s.connect((dut, 179))
    caps = b"\x01\x04\x00\x01\x00\x01\x41\x04" + struct.pack("!I", asn)
    opt = bytes([2, len(caps)]) + caps
    s.sendall(msg(1, struct.pack("!BHH", 4, asn, 240) + socket.inet_aton(ip) + bytes([len(opt)]) + opt) + KA)
    assert (recv(s), recv(s)) == (1, 4)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return s

def up(ases, hop):
    a = origin + b"\x40\x02" + bytes([2 + 4 * len(ases), 2, len(ases)]) + b"".join(struct.pack("!I", x) for x in ases) + b"\x40\x03\x04" + socket.inet_aton(hop)
    return msg(2, struct.pack("!HH", 0, len(a)) + a + PREFIX)

def drain(s):
    s.setblocking(False)
    try:
        while s.recv(4096): pass
    except BlockingIOError: pass
    s.setblocking(True); s.settimeout(5)

class Cli:
    """控制口。发撤销前查表,确认更好的那条已经是最优。"""
    def __init__(self):
        self.s = socket.socket(socket.AF_UNIX); self.s.settimeout(2); self.s.connect(CTL); self.f = self.s.makefile("r"); self.read()
    def read(self):
        v = []
        while True:
            l = self.f.readline()
            v.append(l)
            if not l or l[:4].isdigit() and l[4:5] == " ": return "".join(v)
    def best(self):
        self.s.sendall(b"show route 198.51.100.0/24\n")
        t = self.read()
        return next((l for l in t.split("\n") if " * (" in l), "")

a, b = dial("192.0.2.2", "192.0.2.1", 64501), dial("192.0.2.6", "192.0.2.5", 64502)
OLD, BETTER, NEWHOP = up([64501] * 3, "192.0.2.2"), up([64502], "192.0.2.6"), up([64501] * 3, "192.0.2.6")
cli = Cli()
time.sleep(QUIET)
rows = []
for i in range(RUNS):
    t_ann = time.time(); a.sendall(OLD)
    time.sleep(QUIET)
    t_junk = time.time(); a.sendall(JUNK_ANN)
    time.sleep(settle / 2)
    if SCENE == "better":
        b.sendall(BETTER)
        time.sleep(settle / 4)
        best = cli.best()
    else:
        a.sendall(PROBE)
        time.sleep(settle / 2)
        best = ""
    t0 = time.time(); a.sendall(WDR if SCENE == "better" else NEWHOP)
    time.sleep(QUIET)
    t_end = time.time()
    if SCENE == "better":
        b.sendall(WDR); a.sendall(JUNK_WDR)
    else:
        a.sendall(WDR + JUNK_WDR + PROBE_WDR)
    rows.append((t_ann, t_junk, t0, t_end, best))
    time.sleep(QUIET)
    if i % 10 == 9: a.sendall(KA); b.sendall(KA)
    drain(a); drain(b)
with open(OUT + ".tmp", "w") as f: json.dump(rows, f)
os.rename(OUT + ".tmp", OUT)
time.sleep(1)
'''


def judge(rows, events, scene, window, gather):
    old, new = (socket.inet_aton(x).hex() for x in (gf.GW_A, gf.GW_B))
    each = []
    for t_ann, t_junk, t0, t_end, best in rows:
        cur = [e for e in events if t_ann <= e[0] < t_end]
        main = [e for e in cur if e[0] < t0 and e[1] in ("new", "del")]
        junk = [e[0] for e in cur if e[1] == "junk" and t_junk <= e[0] < t0]
        why = None
        if scene == "better" and "[peer_b " not in best:
            why = "发出前更好的还不是最优"
        elif not main or main[-1][1:] != ["new", old]:
            why = "发出前内核已不在旧的"
        elif not junk:
            why = "垃圾路由还没写,没歇"
        elif t0 - junk[0] >= window / 2:
            why = "窗口剩余不足一半"
        elif scene == "nexthop" and gather and any(e[1] == "probe" and e[0] < t0 for e in cur):
            why = "探针已写进内核,没在歇"
        hit = [e for e in cur if e[0] >= t0 and e[1:] == ["new", new]]
        # 中途从内核里消失过也记下:那一刻是没有路由的
        gone = bool(hit) and any(e[1] == "del" and t0 <= e[0] < hit[0][0] for e in cur)
        each.append((why, round((hit[0][0] - t0) * 1000, 3) if hit else None, gone))
    return each


def run(o, name, impl, prog):
    if impl == "rbird":
        os.environ["RBIRD"] = prog
    with lab.Lab() as l:
        d, p = l.node("d"), l.node("p")
        link(d, p, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"], k=1)
        link(d, p, "eth1", "eth1", ["192.0.2.5/30"], ["192.0.2.6/30"], k=2)
        dut = d.daemon(impl, CONF.format(t=gf.KTABLE), start=False)
        if impl == "rbird":
            dut.write(f"state-dir = {dut.dir}/state\nkernel-gather-time = {o.gather}\n", "rbird.limits")
        dut.start()
        for n, t in ((p, PEER), (d, gf.MONITOR)):
            with open(f"{n.dir}/run.py", "w") as f:
                f.write(t)
        slow = Slow(d.dir)
        quiet = o.window + 0.2
        wait = o.runs * (3 * quiet + 0.15) + quiet + 10
        out, seen = f"{p.dir}/rows.json", f"{d.dir}/events.json"
        d.ask(op="spawn", argv=["python3", "-Bu", f"{d.dir}/run.py", str(gf.KTABLE), str(o.runs), seen, str(wait + 5)], cwd="/", output=f"{d.dir}/run.err")
        p.ask(op="spawn", argv=["python3", "-Bu", f"{p.dir}/run.py", str(o.runs), "192.0.2.1", "192.0.2.2", "64501", out, "100", str(quiet), "no", o.scene, dut.sock], cwd="/", output=f"{p.dir}/run.err")
        end = time.monotonic() + wait + 40
        while not (os.path.exists(out) and os.path.exists(seen)):
            err = open(f"{p.dir}/run.err").read() if os.path.exists(f"{p.dir}/run.err") else ""
            if "Traceback" in err or time.monotonic() > end:
                print("  出错:" + err[-900:] + open(f"{d.dir}/run.err").read()[-400:])
                return None
            time.sleep(0.5)
        sent = json.load(open(out))
        each = judge(sent, json.load(open(seen)), o.scene, o.window, impl == "rbird" and gf.ms(o.gather) > 0)
        rows = [(r[2], x) for r, (why, x, _) in zip(sent, each) if not why]
        slow.keep(rows if sum(x is not None and x > slow.limit for _, x in rows) <= 20 else [], f"{o.scene}-{name}")
        return each


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("impls", nargs="+")
    ap.add_argument("--scene", choices=("better", "nexthop"), required=True)
    ap.add_argument("--runs", type=int, default=100)
    ap.add_argument("--gather", default="500ms")
    ap.add_argument("--window", default="500ms")
    o = ap.parse_args()
    o.window = gf.ms(o.window)
    bad = 0
    for x in o.impls:
        name, prog = x.split("=", 1) if "=" in x else (x, "")
        print(f"\n=== {o.scene} {name} gather={o.gather if prog else '官方'}", flush=True)
        each = run(o, name, "rbird" if prog else "bird", prog)
        if each is None:
            bad = 3
            continue
        void = {}
        for w, ms, _ in each:
            if w:
                void.setdefault(w, []).append(ms)
        good = sorted(ms for w, ms, _ in each if not w and ms is not None)
        never = sum(not w and ms is None for w, ms, _ in each)
        print(f"  发出 {len(each)},有效 {len(good) + never},没等到 {never},中途没有路由 {sum(g for w, _, g in each if not w)},作废 { {w: len(v) for w, v in void.items()} }")
        for w, v in void.items():
            print(f"  作废({w})的延迟:{v[:30]}")
        if good:
            print(f"  中位 {gf.median(good):.2f} 最长 {good[-1]:.2f} 最短 {good[0]:.2f} 毫秒;不到 5 毫秒 {sum(x < 5 for x in good)} 遍", flush=True)
        if void or never or not good:
            bad = 3
        json.dump(each, open(f"/tmp/gather_{o.scene}_{name}.json", "w"), ensure_ascii=False)
    sys.exit(bad)


if __name__ == "__main__":
    main()
