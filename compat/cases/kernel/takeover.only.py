"""接手后的第一轮扫描途中,表一直在变:扫完内核必须马上是对的,不能等下一次定期扫描(KRN-028)。

对端灌 N 条,旧程序写进内核、停稳,停掉它,换被测带 -R 起来(kernel 和 BGP 都写 graceful restart on)。对端一连上就重灌
原样的整表、发 End-of-RIB,等被测开始扫描内核,立刻把其中三成各变一次:换下一跳、撤掉、原样重送。变完后几秒内把内核逐条与对端手里的比。扫描间隔 600 秒,等不到第二轮:错的不会自己好。
两种接手:官方停、被测起(OLD=bird);被测自己重启(OLD=rbird)。被测换成有毛病的版本必须判不过。
另有一条别的程序写的路由占着同样的键:接手前后都不许动它,与官方一致。

  RBIRD=程序 [OLD=bird|rbird] [NEW=rbird|bird] [N=1000000] python3 -B compat/run.py --impl rbird compat/cases/kernel/takeover.only.py
只写内核一遍全表,独占。"""
import collections
import json
import os
import random
import re
import select
import socket
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

COVERS = ["KRN-028"]
N = int(os.environ.get("N", "1000000"))
PART = N * 3 // 10  # 变这么多条;全变的话写内核跟不上,对端也发不动
OLD, NEW = os.environ.get("OLD", "bird"), os.environ.get("NEW", "rbird")
FOREIGN = "9.9.9.0/24"  # 这一条对端也发,键与别的程序写的相同
HOPS = ("192.0.2.2", "192.0.2.3")


def plain(i):
    """第 i 条:连续的 /24,跳过不该出现的几段。"""
    return (0x14000000 + (i << 8)) & 0xFFFFFFFF


msg = lambda t, b=b"": b"\xff" * 16 + struct.pack("!HB", 19 + len(b), t) + b
nlri = lambda x: b"\x18" + struct.pack("!I", x)[:3]
ATTR = [b"\x40\x01\x01\x00" + b"\x40\x02\x06\x02\x01" + struct.pack("!I", 64501) + b"\x40\x03\x04" + socket.inet_aton(h) for h in HOPS]


def update(hop, nets):
    for k in range(0, len(nets), 900):
        b = b"".join(map(nlri, nets[k:k + 900]))
        yield msg(2, struct.pack("!H", len(b)) + b + b"\0\0") if hop is None else msg(2, struct.pack("!HH", 0, len(ATTR[hop])) + ATTR[hop] + b)


def feeder(n, ctl):
    """对端:手里的表存在内存里,断了就重连、重灌、再接着变。ctl.go 在的时候才变;停手后把手里的表写到 ctl.have。"""
    foreign = struct.unpack("!I", socket.inet_aton("9.9.9.0"))[0]
    have, rnd = {plain(i): i & 1 for i in range(n)}, random.Random(5)
    have[foreign] = 0
    # 别的程序占着的那条不变:变了的话官方也会把它换掉
    line, ups = [k for k in have if k != foreign], 0
    rnd.shuffle(line)
    line = line[:PART]
    while True:
        try:
            s = socket.create_connection(("192.0.2.1", 179), 5, ("192.0.2.2", 0))
        except OSError:
            time.sleep(0.05)
            continue
        caps = b"\x01\x04\0\x01\0\x01" + b"\x41\x04" + struct.pack("!I", 64501) + b"\x40\x06\x00\x78\0\x01\x01\x80"  # 不能说自己也在重启:那样被测不等我们,表还空着就去对账
        try:
            s.sendall(msg(1, struct.pack("!BHH", 4, 64501, 240) + socket.inet_aton("192.0.2.2") + bytes([len(caps) + 2, 2, len(caps)]) + caps) + msg(4))
            for _ in range(2):
                hdr = b""
                while len(hdr) < 19:
                    x = s.recv(19 - len(hdr))
                    if not x:
                        raise OSError
                    hdr += x
                need = struct.unpack_from("!H", hdr, 16)[0]
                while len(hdr) < need:
                    x = s.recv(need - len(hdr))
                    if not x:
                        raise OSError
                    hdr += x
            by = collections.defaultdict(list)
            for k, h in have.items():
                by[h].append(k)
            for h, v in by.items():
                for m in update(h, v):
                    s.sendall(m)
            s.sendall(msg(2, b"\0\0\0\0"))
            ups += 1
            with open(ctl + ".ups", "w") as f:
                f.write(str(ups))
            turns, ka, span = 0, time.monotonic(), [0, 0]
            while True:
                if select.select([s], [], [], 0)[0] and not s.recv(1 << 16):
                    raise OSError
                if time.monotonic() - ka > 40:
                    s.sendall(msg(4))
                    ka = time.monotonic()
                if not os.path.exists(ctl + ".go"):
                    if turns:
                        with open(ctl + ".new", "w") as f:
                            json.dump({"turns": turns, "have": have, "span": span}, f)
                        os.rename(ctl + ".new", ctl + ".have")
                        turns = 0
                    time.sleep(0.002)
                    continue
                # 每条只变一次:再变一次会把前面写错的盖掉,就看不出来了。三种轮着:换下一跳、撤掉、原样重送
                pick, line = line[-3000:], line[:-3000]
                if not pick:
                    open(ctl + ".done", "w").close()
                    time.sleep(0.02)
                    continue
                span = [span[0] or time.time(), time.time()]
                gone, new = [k for k in pick if k >> 8 & 3 == 1], {0: [], 1: []}
                for k in pick:
                    if k >> 8 & 3 != 1:
                        have[k] ^= k >> 8 & 1 ^ 1
                        new[have[k]].append(k)
                for k in gone:
                    del have[k]
                for h in (None, 0, 1):
                    for m in update(h, gone if h is None else new[h]):
                        s.sendall(m)
                turns += len(pick)
                time.sleep(0.005)
        except OSError:
            s.close()


def run(t):
    import lab
    from common import head, link

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/24"], ["192.0.2.2/24", "192.0.2.3/24"])
    # 别的程序的:同一张表、同一个前缀、同一个 metric
    a.ip(f"route add {FOREIGN} via 192.0.2.3 table 3100 metric 640 proto static")
    conf = head(1).replace("log iso long;", "log iso long ms;") + """debug protocols { states, events };
protocol bgp up { local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; hold time 240; connect delay time 1; graceful restart on; ipv4 { import all; export none; }; }
protocol kernel k4 { kernel table 3100; metric 640; scan time 600; graceful restart on; ipv4 { export where source = RTS_BGP; }; }
"""
    ctl = f"{b.dir}/ctl"
    b.ask(op="spawn", argv=["python3", "-B", os.path.abspath(__file__), "feeder", str(N), ctl], cwd="/", output=f"{b.dir}/err")
    d = a.daemon(OLD, conf)

    def kern():
        out = collections.defaultdict(list)
        f = f"{a.dir}/kern"
        a.sh(["sh", "-c", f"ip -4 -N route show table 3100 > {f}"], timeout=60)
        for x in open(f):
            v = x.split()
            out[v[0] if "/" in v[0] else v[0] + "/32"].append((v[v.index("via") + 1] if "via" in v else "?", v[v.index("proto") + 1] if "proto" in v else "?"))
        return out

    size = lambda: int(a.sh(["sh", "-c", "ip -4 route show table 3100 | wc -l"], timeout=60))
    lab.wait_until("旧程序写齐", lambda: size() == N + 1, 240, 2)
    time.sleep(3)
    ups = lambda: int(open(ctl + ".ups").read())
    was, n = ups(), len(d.log())
    d("graceful restart")
    lab.wait_until("旧程序退出", lambda: d.pid() is None, 120)
    d.impl, d.args = NEW, ["-R"]
    import routemon

    mon = routemon.Mon(a)
    d.start(wait=False)  # 官方带着整张表起来时要十几秒才应答
    lab.wait_until("对端重灌完", lambda: ups() > was, 120, 0.1)
    # 扫描一开始就放变动,早了晚了都落不进去
    lab.wait_until("开始扫描内核", lambda: "Scanning routing table" in d.log()[n:], 240, 0.002)
    open(ctl + ".go", "w").close()
    lab.wait_until("变完", lambda: os.path.exists(ctl + ".done"), 120, 0.05)
    os.unlink(ctl + ".go")
    t0 = time.monotonic()
    lab.wait_until("对端停手", lambda: os.path.exists(ctl + ".have"), 30, 0.05)
    x = json.load(open(ctl + ".have"))
    want = {f"{k >> 24}.{k >> 16 & 255}.{k >> 8 & 255}.0/24": HOPS[h] for k, h in ((int(k), h) for k, h in x["have"].items())}
    want.pop(FOREIGN, None)

    def diff():
        have = kern()
        other = have.pop(FOREIGN, [])
        lack = [k for k in want if k not in have]
        more = [k for k in have if k not in want]
        old = [k for k in want if k in have and [h for h, _ in have[k]] != [want[k]]]
        return lack, more, old, other

    # 停手后几秒内必须对:给 5 秒把手上的写完,比两遍取后一遍
    time.sleep(max(0, t0 + 5 - time.monotonic()))
    lack, more, old, other = diff()
    took = time.monotonic() - t0
    log = d.log()[n:]
    scans = len(re.findall("Scanning routing table", log))
    err = collections.Counter(re.sub(r"^\S+ \S+ ", "", y) for y in log.split("\n") if re.search(r"<(WARN|ERR|BUG)>", y))
    print(f"{OLD}→{NEW} {N} 条,变了 {x['turns']} 条,各一次,扫描 {scans} 次;停手后 {took:.1f} 秒比:缺 {len(lack)}、撤掉了还留着 {len(more)}、下一跳是旧的 {len(old)};别的程序那条 {other}", flush=True)
    for k, v in (("缺", lack), ("留着", more), ("旧", old)):
        if v:
            print(f"  {k}:{v[:5]}", flush=True)
    if lack or more or old:
        time.sleep(20)
        late = diff()[:3]
        print("  再过 20 秒还错着:缺 {}、留着 {}、旧 {}".format(*map(len, late)), flush=True)
        if NEW == "bird":
            # 官方扫描途中不干别的,写得晚一些;只要求它不等下一轮扫描就对
            lack, more, old = late
    r = mon.stop()
    import datetime

    when = lambda pat: [datetime.datetime.fromisoformat(y[:23]).timestamp() for y in log.split("\n") if re.search(pat, y)]
    z = when("Scanning")[0]
    ev = [e for e in r.events if e.table == 3100 and e.proto == 12]
    # 通知丢过的话 stop() 会报错作废;收到的时刻只会比真的写入晚
    late = max((e.at for e in ev), default=0) - x["span"][1]
    print(f"  停手后最后一次写内核在 {late:.2f} 秒", flush=True)
    per = collections.Counter(int((e.at - z) * 2) / 2 for e in ev)
    show = lambda v: [round(y - z, 2) for y in v[:6]]
    print(f"  时间线(秒,开始扫描是 0):变动 {show(x['span'])};扫描 {show(when('Scanning'))};已存在 {show(when('File exists'))};每半秒写内核 {sorted(per.items())[:16]}", flush=True)
    print(f"  告警 {dict(err.most_common(6))}", flush=True)
    d.stop(timeout=120)
    assert x["turns"] == PART, "没变完"
    assert other == [("192.0.2.3", "4")], "别的程序的路由被动过"
    assert not lack and not more and not old, "扫完内核还是错的,要等下一次扫描"
    assert NEW == "bird" or late <= 5, "停手后写了 5 秒还没写完"


if __name__ == "__main__" and sys.argv[1:2] == ["feeder"]:
    feeder(int(sys.argv[2]), sys.argv[3])
