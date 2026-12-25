#!/usr/bin/env python3
"""gather 撤销冲刷:有备份的撤销是否因攒批多等一个窗口。

  python3 -B compat/cases/load/gather_flush.py --runs 200 [--gather 500ms] [--set 'kernel-share=25%'] 名字=程序 …

场景 2:两路对端宣告同一前缀,A 优先(AS 路径短);撤 A,内核从 A 的下一跳换到 B 的下一跳要多久。
A 是原始 TCP,时刻精确到 sendall 那一瞬间;内核那头用 netlink 通知的收到时刻。每份程序轮着跑,
报中位、最长(毫秒)。对照:gather 关(--gather 0)、官方 bird。

每一遍:宣告 A,等过一个窗口让内核落到 A;发 200 条垃圾路由,krt 写完就歇;歇息中撤 A;
再等过一个窗口才清垃圾路由(它们的撤销是急件,会叫醒 krt,早发了量到的就是脚本自己的间隔)。
有效与否只看撤销之前:内核指着 A;垃圾路由已开始写进内核、离撤销不到半个窗口;
开了攒批的,撤销前 50 毫秒宣告的一条普通路由(探针)还没写进内核,证明确实歇着。作废的延迟也列出来。
撤后没等到 B 的另计,不剔除。有作废或缺失时退出码 3。
"""
import argparse
import json
import os
import socket
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "../../harness"), os.path.join(HERE, "..")]
import lab  # noqa: E402
from slowtrace import Slow  # noqa: E402
from common import head, link  # noqa: E402

KTABLE = 3100
PREFIX_STR = "198.51.100.0/24"
GW_A = "192.0.2.2"
GW_B = "192.0.2.6"

DUT_CONF = """\
log "log" {{ info, warning, error, fatal, bug }};
router id 192.0.2.1;
timeformat base iso long;
protocol device {{ scan time 10; }}
protocol kernel k {{
    ipv4 {{ import none; export all; }};
    kernel table {ktable};
    scan time 600;
}};
protocol bgp peer_a {{
    local 192.0.2.1 as 64500;
    neighbor {gw_a} as 64501;
    passive;
    hold time 240;
    ipv4 {{ import all; export none; }};
}};
protocol bgp peer_b {{
    local 192.0.2.5 as 64500;
    neighbor {gw_b} as 64502;
    hold time 240;
    connect delay time 1;
    connect retry time 1;
    error wait time 1, 1;
    ipv4 {{ import all; export none; }};
}};
"""

PEER_B_CONF = """\
log "log" {{ info, warning, error, fatal, bug }};
router id 192.0.2.6;
protocol device {{ scan time 10; }}
protocol static s {{
    ipv4;
    route {prefix} via "lo";
}};
protocol bgp to_dut {{
    local {gw_b} as 64502;
    neighbor 192.0.2.5 as 64500;
    hold time 240;
    connect delay time 1;
    connect retry time 1;
    error wait time 1, 1;
    ipv4 {{ import none; export where proto = "s"; next hop self; }};
}};
"""

# -- Raw BGP peer A: announces junk burst + main route, withdraws main, measures --
PEER_A = r'''
import json, os, socket, struct, sys, time
RUNS = int(sys.argv[1])
DUT_IP, LOCAL_IP, AS = sys.argv[2], sys.argv[3], int(sys.argv[4])
OUT = sys.argv[5]
SETTLE_MS = int(sys.argv[6])  # ms to wait after junk burst before withdrawing
MODE = sys.argv[8]  # 探针:yes / no / alt(单数遍不带)
QUIET = float(sys.argv[7])  # 秒,大于一个攒批窗口

PREFIX = bytes([24, 198, 51, 100])  # 198.51.100.0/24

def msg(t, b=b""):
    return b"\xff" * 16 + struct.pack("!HB", 19 + len(b), t) + b

def recv(s):
    buf, need = b"", 19
    while len(buf) < need:
        d = s.recv(need - len(buf))
        if not d: raise OSError("closed")
        buf += d
        if len(buf) >= 19 and need == 19:
            need = struct.unpack_from("!H", buf, 16)[0]
    return buf[18]

nh = socket.inet_aton(LOCAL_IP)
origin = b"\x40\x01\x01\x00"
path = b"\x40\x02\x06\x02\x01" + struct.pack("!I", AS)
nh_a = b"\x40\x03\x04" + nh
attrs = origin + path + nh_a
ANN = msg(2, struct.pack("!HH", 0, len(attrs)) + attrs + PREFIX)
WDR = msg(2, struct.pack("!H", len(PREFIX)) + PREFIX + struct.pack("!H", 0))
KA = msg(4)

# 200 junk prefixes: 100.64.{0..199}.0/24 in one UPDATE
junk_nlri = b""
junk_wdr_nlri = b""
for i in range(200):
    junk_nlri += bytes([24, 100, 64, i])
    junk_wdr_nlri += bytes([24, 100, 64, i])
JUNK_ANN = msg(2, struct.pack("!HH", 0, len(attrs)) + attrs + junk_nlri)
JUNK_WDR = msg(2, struct.pack("!H", len(junk_wdr_nlri)) + junk_wdr_nlri + struct.pack("!H", 0))

PROBE = msg(2, struct.pack("!HH", 0, len(attrs)) + attrs + bytes([24, 100, 65, 0]))
PROBE_WDR = msg(2, struct.pack("!H", 4) + bytes([24, 100, 65, 0]) + struct.pack("!H", 0))
settle = SETTLE_MS / 1000.0

# Connect
s = socket.socket(); s.settimeout(20); s.bind((LOCAL_IP, 0)); s.connect((DUT_IP, 179))
caps = b"\x01\x04\x00\x01\x00\x01\x41\x04" + struct.pack("!I", AS)
opt = bytes([2, len(caps)]) + caps
s.sendall(msg(1, struct.pack("!BHH", 4, AS, 240) + socket.inet_aton(LOCAL_IP) + bytes([len(opt)]) + opt) + KA)
t1, t2 = recv(s), recv(s)
assert (t1, t2) == (1, 4), f"got {t1},{t2}"
s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

def drain():
    s.setblocking(False)
    try:
        while s.recv(4096): pass
    except BlockingIOError: pass
    s.setblocking(True); s.settimeout(5)

time.sleep(QUIET)
sends = []
for i in range(RUNS):
    t_ann = time.time(); s.sendall(ANN)
    time.sleep(QUIET)
    t_junk = time.time(); s.sendall(JUNK_ANN)
    time.sleep(settle / 2)
    probe = MODE == 'yes' or MODE == 'alt' and i % 2 == 0
    if probe: s.sendall(PROBE)
    time.sleep(settle / 2)
    drain()
    t0 = time.time(); s.sendall(WDR)
    time.sleep(QUIET)
    t_end = time.time(); s.sendall(JUNK_WDR + (PROBE_WDR if probe else b''))
    sends.append((t_ann, t_junk, t0, t_end, probe))
    time.sleep(QUIET)
    if i % 10 == 9: s.sendall(KA)
    drain()

with open(OUT + ".tmp", "w") as f: json.dump(sends, f)
os.rename(OUT + ".tmp", OUT)
time.sleep(1); s.close()
'''

# -- Netlink kernel route monitor, runs in DUT node's namespace --
MONITOR = r'''
import json, os, select, socket, struct, sys, time
KTABLE, RUNS = int(sys.argv[1]), int(sys.argv[2])
OUT, SECS = sys.argv[3], float(sys.argv[4])
PREFIX = bytes([198, 51, 100])  # first 3 bytes of 198.51.100.0

ns = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
ns.bind((0, 0x40))  # RTMGRP_IPV4_ROUTE
ns.setsockopt(socket.SOL_SOCKET, 33, 1 << 25)  # SO_RCVBUFFORCE
ns.setblocking(False)

events = []
def drain():
    while True:
        try:
            data = ns.recv(1 << 18)
        except BlockingIOError:
            return
        now = time.time()
        off = 0
        while off + 28 <= len(data):
            nlmsg_len = struct.unpack_from("=I", data, off)[0]
            if nlmsg_len < 28 or off + nlmsg_len > len(data): break
            nlmsg_type = struct.unpack_from("=H", data, off + 4)[0]
            if nlmsg_type in (24, 25):  # RTM_NEWROUTE, RTM_DELROUTE
                family, dst_len = struct.unpack_from("=BB", data, off + 16)
                if family == 2 and dst_len == 24:
                    dst, gw, tbl = None, None, data[off + 20]
                    p = off + 28
                    while p + 4 <= off + nlmsg_len:
                        rta_len, rta_type = struct.unpack_from("=HH", data, p)
                        if rta_len < 4: break
                        payload = data[p + 4:p + rta_len]
                        if rta_type == 1 and len(payload) >= 4: dst = payload[:4]
                        elif rta_type == 5 and len(payload) >= 4: gw = payload[:4]
                        elif rta_type == 15 and len(payload) >= 4: tbl = struct.unpack_from("=I", payload)[0]
                        p += (rta_len + 3) & ~3
                    if (tbl == KTABLE or tbl is None) and dst is not None and dst[:3] == PREFIX:
                        events.append((now, "new" if nlmsg_type == 24 else "del", gw.hex() if gw else None))
                    elif (tbl == KTABLE or tbl is None) and dst is not None and dst[:2] in (b"\x64\x40", b"\x64\x41") and nlmsg_type == 24:
                        events.append((now, "junk" if dst[1] == 0x40 else "probe", None))
            off += (nlmsg_len + 3) & ~3

end = time.monotonic() + SECS
while time.monotonic() < end:
    select.select([ns], [], [], 0.002)
    drain()

with open(OUT + ".tmp", "w") as f: json.dump(events, f)
os.rename(OUT + ".tmp", OUT)
'''


def ms(x):
    """25ms / 500ms / 0 → 秒"""
    return float(x[:-2]) / 1000 if x.endswith("ms") else float(x)


def analyze(sends_path, events_path, window, gather):
    with open(sends_path) as f:
        sends = json.load(f)
    with open(events_path) as f:
        events = json.load(f)
    a, b = (socket.inet_aton(x).hex() for x in (GW_A, GW_B))
    deltas, void, lost, each = [], {}, 0, []
    for t_ann, t_junk, t0, t_end, probe in sends:
        cur = [e for e in events if t_ann <= e[0] < t_end]
        before = [e for e in cur if e[0] < t0 and e[1] in ("new", "del")]
        junk = [e[0] for e in cur if e[1] == "junk" and t_junk <= e[0] < t0]
        why = None
        if not before or before[-1][1:] != ["new", a]:
            why = "撤销时内核不在 A"
        elif not junk:
            why = "垃圾路由还没写,没歇"
        elif t0 - junk[0] >= window / 2:
            why = "窗口剩余不足一半"
        elif gather and any(e[1] == "probe" and e[0] < t0 for e in cur):
            why = "探针已写进内核,没在歇"
        hit = [e[0] for e in cur if e[0] >= t0 and e[1:] == ["new", b]]
        each.append((probe, why, round((hit[0] - t0) * 1000, 3) if hit else None))
        if why:
            void[why] = void.get(why, 0) + 1
            continue
        if hit:
            deltas.append((hit[0] - t0) * 1000)
        else:
            lost += 1
    return deltas, {"发出": len(sends), "作废": void, "撤后没等到 B": lost, "逐遍": each}


def run_one(o, name, impl, prog):
    if impl == "rbird":
        os.environ["RBIRD"] = prog
    with lab.Lab() as l:
        d = l.node("d")
        p = l.node("p")
        link(d, p, "eth0", "eth0", ["192.0.2.1/30"], [GW_A + "/30"], k=1)
        link(d, p, "eth1", "eth1", ["192.0.2.5/30"], [GW_B + "/30"], k=2)
        p.ip("addr add 10.255.0.1/32 dev lo")

        conf = DUT_CONF.format(ktable=KTABLE, gw_a=GW_A, gw_b=GW_B)
        daemon = d.daemon(impl, conf, start=False)
        if impl == "rbird":
            with open(f"{daemon.dir}/rbird.limits", "w") as fh:
                parts = [f"state-dir = {daemon.dir}/state",
                         f"kernel-gather-time = {o.gather}"]
                if o.set:
                    for x in o.set.split(","):
                        x = x.strip()
                        if x and "=" not in x:
                            x = x.replace(" ", " = ", 1)
                        if x:
                            parts.append(x)
                fh.write("\n".join(parts) + "\n")

        peer_b_conf = PEER_B_CONF.format(gw_b=GW_B, prefix=PREFIX_STR)
        pb = p.daemon("bird", peer_b_conf, name="peer_b")

        daemon.start()
        daemon.wait_proto("peer_b", timeout=30)

        # Save scripts
        with open(f"{p.dir}/peer_a.py", "w") as f:
            f.write(PEER_A)
        with open(f"{d.dir}/monitor.py", "w") as f:
            f.write(MONITOR)

        sends_path = f"{p.dir}/sends.json"
        events_path = f"{d.dir}/events.json"

        quiet = max(0.2, o.window + 0.2)
        settle_ms = 100
        wait = o.runs * (3 * quiet + settle_ms / 1000 + 0.02) + quiet + 10

        slow = Slow(d.dir)
        # Spawn monitor in DUT
        d.ask(op="spawn", argv=["python3", "-Bu", f"{d.dir}/monitor.py",
                                 str(KTABLE), str(o.runs), events_path, str(wait + 5)],
              cwd="/", output=f"{d.dir}/mon.err")

        # Spawn peer A in peer node
        p.ask(op="spawn", argv=["python3", "-Bu", f"{p.dir}/peer_a.py",
                                 str(o.runs), "192.0.2.1", GW_A, "64501",
                                 sends_path, str(settle_ms), str(quiet), o.probe],
              cwd="/", output=f"{p.dir}/peer_a.err")

        # Wait for peer_a to establish
        try:
            daemon.wait_proto("peer_a", timeout=20)
        except Exception:
            for ep in (f"{p.dir}/peer_a.err", f"{d.dir}/mon.err"):
                if os.path.exists(ep):
                    print(f"  {os.path.basename(ep)}: {open(ep).read()[:300]}")
            return None, "peer_a did not establish"

        print(f"  Running {o.runs} iterations ({wait:.0f}s)...", flush=True)
        end = time.monotonic() + wait + 40
        found = {}
        while len(found) < 2 and time.monotonic() < end:
            time.sleep(1)
            for path, node in ((sends_path, p), (events_path, d)):
                for c in (node.path(path), path, f"/proc/{node.p.pid}/root{path}"):
                    if path not in found and os.path.exists(c):
                        found[path] = c
        if len(found) < 2:
            for c in (f"{p.dir}/peer_a.err", f"{d.dir}/mon.err"):
                if os.path.exists(c):
                    print(f"  {os.path.basename(c)}: {open(c).read()[-600:]}")
            return None, f"没等到输出文件,只有 {list(found)}"
        res = analyze(found[sends_path], found[events_path], o.window, impl == "rbird" and ms(o.gather) > 0)
        with open(found[sends_path]) as f:
            t0 = [x[2] for x in json.load(f)]
        # 本来就该等窗口的反证程序不留:几百遍都超
        rows = [(t, x) for t, (_, why, x) in zip(t0, res[1]["逐遍"]) if not why]
        slow.keep(rows if sum(x is not None and x > slow.limit for _, x in rows) <= 20 else [], name)
        return res


def median(xs):
    s = sorted(xs)
    n = len(s)
    if n == 0:
        return 0
    return s[n // 2] if n % 2 else (s[n // 2 - 1] + s[n // 2]) / 2


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("impls", nargs="+", help="name=path, bird for official")
    ap.add_argument("--runs", type=int, default=200)
    ap.add_argument("--gather", default="500ms")
    ap.add_argument("--set", default="")
    ap.add_argument("--probe", choices=("yes", "no", "alt"), default="yes", help="alt:一遍带一遍不带,看探针自己有没有影响")
    ap.add_argument("--window", default="500ms", help="判有效用的窗口,各程序相同;关攒批的对照也用它")
    o = ap.parse_args()
    o.window = ms(o.window)
    if ms(o.gather) > o.window:
        ap.error("--window 不能小于 --gather")
    bad = 0

    pairs = []
    for x in o.impls:
        if "=" in x:
            name, prog = x.split("=", 1)
            pairs.append((name, "rbird", prog))
        elif x == "bird":
            pairs.append(("bird", "bird", ""))
        else:
            pairs.append((x, "rbird", x))

    for name, impl, prog in pairs:
        label = f"gather={o.gather}" if impl == "rbird" else "official"
        print(f"\n=== {name} ({label}) ===")
        deltas, info = run_one(o, name, impl, prog)
        if deltas is None:
            print(f"  ERROR: {info}")
            bad = 3
            continue
        shown = {k: v for k, v in info.items() if k != "逐遍"}
        print(f"  {json.dumps(shown, ensure_ascii=False)}", flush=True)
        for flag in (True, False) if o.probe == "alt" else ():
            v = [x for f, _, x in info["逐遍"] if f == flag]
            y = sorted(x for x in v if x is not None)
            print(f"  {'带' if flag else '不带'}探针(作废的也算):{len(v)} 遍,中位 {median(y):.2f},不到 1 毫秒 {sum(x < 1 for x in y)},"
                  f"380–420 毫秒 {sum(380 <= x <= 420 for x in y)},其余 {[x for x in y if x >= 1 and not 380 <= x <= 420][:20]}")
        for w in info["作废"]:
            print(f"  作废({w})的延迟: {[x for _, y, x in info['逐遍'] if y == w][:60]}")
        if info["作废"] or info["撤后没等到 B"] or len(deltas) < o.runs:
            bad = 3
        if not deltas:
            print(f"  NO DATA: 0 matched events")
            continue

        deltas.sort()
        n = len(deltas)
        print(f"  matched:  {n}/{o.runs}")
        print(f"  median:   {median(deltas):.2f} ms")
        print(f"  max:      {max(deltas):.2f} ms")
        if n >= 100:
            print(f"  p99:      {deltas[int(n * 0.99)]:.2f} ms")
        print(f"  min:      {min(deltas):.2f} ms")
        # Histogram with extended range for gather delays
        for lo, hi in [(0, 1), (1, 5), (5, 25), (25, 50), (50, 100),
                       (100, 200), (200, 300), (300, 400), (400, 500),
                       (500, 600), (600, 1000), (1000, 2000)]:
            c = sum(1 for d in deltas if lo <= d < hi)
            if c:
                print(f"    {lo:4d}-{hi:4d} ms: {c:4d} {'#' * min(c, 50)}")

        # Raw data for post-processing
        raw_path = f"/tmp/gather_flush_{name}.json"
        with open(raw_path, "w") as f:
            json.dump({"name": name, "impl": impl, "gather": o.gather if impl == "rbird" else "N/A",
                        "runs": o.runs, "matched": n, "info": info, "deltas_ms": deltas}, f, indent=2)
        print(f"  raw data: {raw_path}", flush=True)
    sys.exit(bad)


if __name__ == "__main__":
    main()
