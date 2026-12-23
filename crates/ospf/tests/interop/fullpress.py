#!/usr/bin/env python3
"""完整 rbird 带全表,在路由翻动、抢 CPU、换页下的表现:BFD 与 OSPF 掉不掉、发包迟多少、锁住多少内存。

用法:fullpress.py <v4 千条> <v6 千条> <锁内存 off|critical|all> <加压秒数> <抢 CPU 的进程数> [bird]
两路 iBGP 各灌一份全表(下一跳经 OSPF 递归解析),一个 eBGP 对端收全表;加压期间其中一路不停撤空、重灌。
被测进程和抢 CPU、抢内存的程序在同一个 cgroup、同两个核上;灌表的、对端、本脚本不受限。
内存上限在灌完后定为当时用量加 15%,抢内存的要的比剩下的多 300 MiB,逼出换页(要先备好换页区)。
末尾加 bird:被测换成官方 bird,作对照。
发包迟到在网桥上抓包量:相邻两个报文的间隔超出最大应有间隔的部分,与守护进程自己的统计无关。
"""
import re, struct, sys, threading, time
from lab import *
from pressure_util import BURN, EAT

sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../../../compat/bench"))
from full import Feed

ETH_P_ALL, SO_TIMESTAMPNS = 3, 35
MS, MULT = 300, 3


class Sniff(threading.Thread):
    """记下 10.0.1.1 发出的 BFD 与 hello 的时刻。"""

    def __init__(self, dev):
        super().__init__(daemon=True)
        self.s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        self.s.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        self.s.bind((dev, 0))
        self.t = {"bfd": [], "hello": []}

    def run(self):
        while True:
            try:
                p, c, _, _ = self.s.recvmsg(2048, 256)
            except OSError:  # 反证时口子会断
                continue
            if p[12:14] != b"\x08\x00" or p[26:30] != socket.inet_aton("10.0.1.1"):
                continue
            q = p[14 + (p[14] & 15) * 4:]
            k = "bfd" if p[23] == 17 and q[2:4] == struct.pack("!H", 3784) else "hello" if p[23] == 89 and q[1] == 1 else None
            if k and c:
                a, b = struct.unpack("qq", c[0][2][:16])
                self.t[k].append(a + b / 1e9)

    def late(self, k, most, since):
        """(个数, 最多超出多少毫秒)"""
        t = [x for x in self.t[k] if x >= since]
        return len(t), max([(b - a - most) * 1000 for a, b in zip(t, t[1:])], default=0)


def mem(pid):
    """(VmRSS, VmLck, 实际锁在内存里的, 其中主堆的),MiB"""
    st = open(f"/proc/{pid}/status").read()
    g = lambda k: int(re.search(rf"{k}:\s+(\d+)", st)[1]) / 1024
    lock, heap, name = 0, 0, ""
    for l in open(f"/proc/{pid}/smaps"):
        m = re.match(r"[0-9a-f]+-[0-9a-f]+ \S+ \S+ \S+ \d+ *(.*)", l)
        if m:
            name = m[1]
        elif l.startswith("Locked:"):
            v = int(l.split()[1]) / 1024
            lock += v
            heap += v if name.strip() == "[heap]" else 0
    return [round(x, 1) for x in (g("VmRSS"), g("VmLck"), lock, heap)]


def faults(pid):
    """{线程名: 要读盘的缺页}"""
    r = {}
    for t in os.listdir(f"/proc/{pid}/task"):
        n = open(f"/proc/{pid}/task/{t}/comm").read().strip()
        x = open(f"/proc/{pid}/task/{t}/stat").read().rsplit(") ", 1)[1].split()
        r[n] = r.get(n, 0) + int(x[9])
    return r


CONF = """router id 10.255.0.1;
log stderr all;
ipv4 table igp4;
ipv6 table igp6;
protocol device { }
protocol bfd b1 { debug { events }; interface "l*" { interval %d ms; multiplier %d; }; }
protocol ospf v2 o2 { debug { events }; ipv4 { table igp4; import all; export none; }; area 0 { interface "l*" { type ptp; hello 1; dead 4; bfd yes; }; }; }
protocol ospf v3 o3 { debug { events }; ipv6 { table igp6; import all; export none; }; area 0 { interface "l*" { type ptp; hello 1; dead 4; bfd yes; }; }; }
""" % (MS, MULT)
BGP = """
template bgp core {
  local 192.0.2.1 as 64496; multihop; hold time 0;
  ipv4 { import filter { bgp_large_community.add((64496, 1, 7)); accept; }; export none; igp table igp4; };
  ipv6 { import filter { bgp_large_community.add((64496, 1, 7)); accept; }; export none; igp table igp6; };
}
protocol bgp core0 from core { neighbor 192.0.2.101 as 64496; }
protocol bgp core1 from core { neighbor 192.0.2.102 as 64496; }
protocol bgp peer0 {
  local 192.0.2.1 as 64496; neighbor 192.0.2.103 as 65001; multihop; hold time 0;
  ipv4 { import all; export all; igp table igp4; next hop self; };
  ipv6 { import all; export all; igp table igp6; next hop address 2001:db8:1::1; };
}
"""
CG = "/sys/fs/cgroup/igp-full"


def cg(f, v=None):
    if v is None:
        return open(f"{CG}/{f}").read().strip()
    open(f"{CG}/{f}", "w").write(str(v))


def main():
    n4, n6 = int(sys.argv[1]) * 1000, int(sys.argv[2]) * 1000
    lockm, secs, burn = sys.argv[3], int(sys.argv[4]), int(sys.argv[5])
    kind = "bird" if sys.argv[6:] == ["bird"] else "full"
    os.makedirs(CG, exist_ok=True)
    cs = ",".join(map(str, sorted(os.sched_getaffinity(0))[:2]))
    pre = ["sh", "-c", f'echo $$ > {CG}/cgroup.procs; exec "$@"', "sh", "taskset", "-c", cs]
    lab = Lab([kind, "rbird"], ["o2", "o3"], lambda x: pre if x.i == 1 else [])
    hogs, feeds, stop = [], [], threading.Event()
    try:
        lab.link([1, 2])
        a, b = lab.n.values()
        for i in (101, 102, 103):
            b.ip(f"addr add 192.0.2.{i}/32 dev lo")
            a.ip(f"route add 192.0.2.{i} via 10.0.1.2")
        b.ip("route add 192.0.2.1 via 10.0.1.1")
        open(f"{a.d}/rbird.limits", "w").write(f"lock-memory = {lockm}\n")
        a.start(CONF + BGP)
        b.start(re.sub(r"ipv. table igp.;\n|table igp.; ", "", CONF).replace("10.255.0.1", "10.255.0.2"))
        exe = os.environ["FEED"]
        feed = lambda i, asn, n, *nh: Feed("nsenter", "-t", b.ns.pid, "-n", exe, f"192.0.2.10{i}", asn, i - 1, *n, *nh)
        nh = ("10.0.1.2", "2001:db8:1::2")
        feeds = [feed(1, 64496, (n4, n6), *nh), feed(2, 64496, (n4, n6), *nh), feed(3, 65001, (0, 0))]
        fa = lambda: sum(a.cmd(f"show ospf neighbors {o}", 60).count("Full/") for o in ("o2", "o3"))
        ok = lambda: fa() == 2 and fulls(b) == 2 and all(x.cmd("show bfd sessions", 60).count(" Up ") == 2 for x in (a, b))
        assert wait(ok, 40) is not None, a.cmd("show ospf neighbors") + open(f"{a.d}/log").read()[-1500:]
        for f in feeds:
            f.want("connected", 60)
        pid = a.p.pid
        print(f"被测 {kind},锁内存 {lockm},{n4} 条 v4 + {n6} 条 v6 各两份,2 核;内存单位 MiB:总 / VmLck / 实际锁住 / 其中主堆")
        print("  刚启动", mem(pid))
        sn = Sniff("p1n1")
        sn.start()
        time.sleep(3)
        got = lambda: feeds[2].count()[:2] == [n4, n6]

        def phase(name, f):
            base, f0, since = drops(a, b), faults(pid), time.time()
            t = time.monotonic()
            r = f()
            d = [y - x for x, y in zip(base, drops(a, b))]
            x = {k: v - f0.get(k, 0) for k, v in sorted(faults(pid).items())}
            print(f"  {name}:{time.monotonic() - t:.1f} 秒,掉线 (BFD, OSPF) {d},{late(sn, since)}")
            print(f"    要读盘的缺页 { {k: v for k, v in x.items() if v} },内存 {mem(pid)}")
            return d, r

        def load():
            feeds[0].cmd("announce")
            feeds[1].cmd("announce")
            return wait(got, 300, 1)

        d0, t = phase("灌表", load)
        assert t is not None, f"没灌完:{feeds[2].count()}"
        rounds = [0]

        def churn():
            while not stop.is_set():
                for c in ("withdraw", "announce"):
                    feeds[1].cmd(c)
                    feeds[1].want("sent", 300)
                    stop.wait(3)
                rounds[0] += 1
        th = threading.Thread(target=churn, daemon=True)
        th.start()
        d1, _ = phase("不加压,一路不停撤空重灌", lambda: time.sleep(secs / 2))
        used = int(cg("memory.current"))
        cg("memory.swap.max", 1 << 30)
        cg("memory.max", int(used * 1.15))
        eat = (int(used * 0.15) >> 20) + 300
        hogs = [spawn(pre + ["python3", "-c", BURN]) for _ in range(burn)]
        hogs.append(spawn(pre + ["python3", "-c", EAT, str(eat)]))
        most = [0]

        def press():
            t = time.monotonic()
            while time.monotonic() - t < secs:
                time.sleep(1)
                most[0] = max(most[0], int(cg("memory.swap.current")) >> 20)
        d2, _ = phase(f"加压:上限 {int(used * 1.15) >> 20} MiB、{burn} 个抢 CPU、另抢 {eat} MiB,同时翻动", press)
        print(f"    换出最多 {most[0]} MiB,抢内存的还在 {hogs[-1].poll() is None},共翻动 {rounds[0]} 轮,{cg('cpu.pressure').splitlines()[0]}")
        stop.set()
        for h in hogs:
            h.kill()
        cg("memory.max", "max")
        th.join(120)
        t = wait(got, 200, 1)
        print("  撤压后对端收到的条数", "齐了" if t is not None else f"不齐 {feeds[2].count()}", "会话重连次数", [sum(l[0] == "connected" for l in f.lines) for f in feeds])
        good = d0 == d1 == d2 == [0, 0] and ok() and t is not None
        x = drops(a, b)
        lab.silent(1, False)
        time.sleep(2)
        lab.silent(1, True)
        e = [q - p for p, q in zip(x, drops(a, b))]
        print("  反证:断一次链路数到", e, "(应为 4、4)")
        print("通过" if good and e == [4, 4] else "有问题")
        sys.exit(not good or e != [4, 4])
    finally:
        stop.set()
        for h in hogs:
            h.kill()
        for f in feeds:
            f.p.kill()
        lab.close()
        for _ in range(50):
            try:
                os.rmdir(CG)
                break
            except OSError:
                time.sleep(0.2)


def drops(*ns):
    l = "".join(open(f"{x.d}/log").read() for x in ns)
    return [len(re.findall(f"changed state from {x} to", l)) for x in ("Up", "Full")]


def late(sn, since):
    # BFD 间隔随机减去 10%–25%;hello 固定 1 秒
    b, h = sn.late("bfd", MS * 0.9 / 1000, since), sn.late("hello", 1, since)
    return f"发包最多迟:BFD {b[1]:.1f} ms({b[0]} 个),hello {h[1]:.1f} ms({h[0]} 个)"


main()
