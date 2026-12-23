#!/usr/bin/env python3
"""完整 rbird 带全表,在路由翻动、抢 CPU、换页下的表现:BFD 与 OSPF 掉不掉、发包迟多少、锁住多少内存。

用法:fullpress.py <v4 千条> <v6 千条> <锁内存 off|critical|all> <加压秒数> <抢 CPU 的进程数> [bird] [krt]
两路 iBGP 各灌一份全表(下一跳经 OSPF 递归解析),一个 eBGP 对端收全表;加压期间其中一路不停撤空、重灌。
被测进程和抢 CPU、抢内存的程序在同一个 cgroup、同两个核上;灌表的、对端、本脚本不受限。
内存上限在灌完后定为当时用量加 15%,抢内存的要的比剩下的多 300 MiB,逼出换页(要先备好换页区)。
末尾加 bird:被测换成官方 bird,作对照。
末尾加 krt:全表写进内核表 100(在被测自己的命名空间里,随它一起销毁,不逐条删)。两路的下一跳不同,
每次撤空、重灌都要把内核里的全部路由换一遍下一跳。会长时间占住整机的内核路由锁,只许在独立内核的虚拟机里跑。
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
KRT = """
protocol kernel k4 { kernel table 100; metric 2000; scan time 600; ipv4 { import none; export all; }; }
protocol kernel k6 { kernel table 100; metric 2000; scan time 600; ipv6 { import none; export all; }; }
"""
CG = "/sys/fs/cgroup/igp-full"


def cg(f, v=None):
    if v is None:
        return open(f"{CG}/{f}").read().strip()
    open(f"{CG}/{f}", "w").write(str(v))


def main():
    n4, n6 = int(sys.argv[1]) * 1000, int(sys.argv[2]) * 1000
    lockm, secs, burn = sys.argv[3], int(sys.argv[4]), int(sys.argv[5])
    kind, krt = "bird" if "bird" in sys.argv[6:] else "full", "krt" in sys.argv[6:]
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
        b.ip("addr add 10.0.1.3/24 dev l1")
        b.ip("addr add 2001:db8:1::3/64 dev l1 nodad")
        open(f"{a.d}/rbird.limits", "w").write(f"lock-memory = {lockm}\n")
        a.start(CONF + BGP + (KRT if krt else ""))
        b.start(re.sub(r"ipv. table igp.;\n|table igp.; ", "", CONF).replace("10.255.0.1", "10.255.0.2"))
        exe = os.environ["FEED"]
        feed = lambda i, asn, n, *nh: Feed("nsenter", "-t", b.ns.pid, "-n", exe, f"192.0.2.10{i}", asn, i - 1, *n, *nh)
        nh = lambda i: (f"10.0.1.{i}", f"2001:db8:1::{i}")
        feeds = [feed(1, 64496, (n4, n6), *nh(2)), feed(2, 64496, (n4, n6), *nh(3)), feed(3, 65001, (0, 0))]
        fa = lambda: sum(a.cmd(f"show ospf neighbors {o}", 60).count("Full/") for o in ("o2", "o3"))
        ok = lambda: fa() == 2 and fulls(b) == 2 and all(x.cmd("show bfd sessions", 60).count(" Up ") == 2 for x in (a, b))
        assert wait(ok, 40) is not None, a.cmd("show ospf neighbors") + open(f"{a.d}/log").read()[-1500:]
        for f in feeds:
            f.want("connected", 60)
        pid = a.p.pid
        print(f"被测 {kind},锁内存 {lockm},{n4} 条 v4 + {n6} 条 v6 各两份,{'写' if krt else '不写'}内核,2 核;内存单位 MiB:总 / VmLck / 实际锁住 / 其中主堆")
        print("  刚启动", mem(pid))
        kernel(a.ns.pid)  # 记下 v6 的底数
        sn = Sniff("p1n1")
        sn.start()
        time.sleep(3)
        got = lambda: feeds[2].count()[:2] == [n4, n6] and (not krt or kernel(a.ns.pid) == [n4, n6])

        def phase(name, f):
            base, f0, since, st = drops(a, b), faults(pid), time.time(), steal()
            t = time.monotonic()
            r = f()
            d = [y - x for x, y in zip(base, drops(a, b))]
            x = {k: v - f0.get(k, 0) for k, v in sorted(faults(pid).items())}
            took = time.monotonic() - t - (2 if name.startswith("切换") else 0)
            print(f"  {name}:{took:.1f} 秒,掉线 (BFD, OSPF) {d},{late(sn, since)}")
            s1, s2 = (q - p for p, q in zip(st, steal()))
            print(f"    被宿主抢走的 CPU {100 * s1 / max(s2, 1):.2f}%")
            print(f"    要读盘的缺页 { {k: v for k, v in x.items() if v} },内存 {mem(pid)}")
            return d, r

        def load():
            feeds[0].cmd("announce")
            feeds[1].cmd("announce")
            return wait(got, 300, 1)

        d0, t = phase("灌表", load)
        assert t is not None, f"没灌完:{feeds[2].count()}"
        if krt:
            # 一次干净的切换:较优的一路撤空,全部路由换下一跳。被测不再用 CPU、写入计数不再动才算完
            for c in ("withdraw", "announce"):
                phase(f"切换({c}),到不再占 CPU", lambda: (feeds[1].cmd(c), quiet(pid)))
                gw = "10.0.1.2" if c == "withdraw" else "10.0.1.3"
                k = int(a.run(f"sh -c \"ip route show table 100 | grep -c 'via {gw} '\"", False) or 0)
                print(f"    内核里 v4 已换到新下一跳的 {k} / {n4}")
                assert k == n4, "停下来了但没换完"
        rounds = [0]

        def churn():
            while not stop.is_set():
                for c in ("withdraw", "announce"):
                    feeds[1].cmd(c)
                    feeds[1].want("sent", 300)
                    stop.wait(20 if krt else 3)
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
        quiet(pid)
        t = wait(got, 200, 1)
        print("  撤压后对端收到的" + ("、内核里的" if krt else "") + "条数", "齐了" if t is not None else f"不齐 {feeds[2].count()} {kernel(a.ns.pid)}", "会话重连次数", [sum(l[0] == "connected" for l in f.lines) for f in feeds])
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


def kernel(pid):
    """被测命名空间的内核表 100 里有多少条 [v4, v6]。"""
    n, cur = 0, None
    for l in open(f"/proc/{pid}/net/fib_triestat"):
        if not l[0].isspace() and l.rstrip().endswith(":"):
            cur = l.split()[-1].rstrip(":")
        elif "Prefixes:" in l and cur == "100":
            n = int(l.split()[1])
    # v6 没有分表的计数,减去灌表前就有的
    v6 = int(open(f"/proc/{pid}/net/rt6_stats").read().split()[3], 16)
    base6.setdefault(pid, v6)
    return [n, v6 - base6[pid]]


base6 = {}


def quiet(pid, still=2, limit=300):
    """等到进程连续 still 秒几乎不用 CPU。"""
    cpu = lambda: sum(int(x) for x in open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[11:13])
    t0 = last = time.monotonic()
    c = cpu()
    while time.monotonic() - last < still and time.monotonic() - t0 < limit:
        time.sleep(0.1)
        n = cpu()
        if n - c > 3:
            c, last = n, time.monotonic()
        elif n - c <= 3 and time.monotonic() - last > 1:
            c = n


def steal():
    """(被宿主抢走的, 全部) CPU 时间,全机合计。抢走的多,延迟数据就不可信。"""
    x = [int(v) for v in open("/proc/stat").readline().split()[1:9]]
    return x[7], sum(x)


def drops(*ns):
    l = "".join(open(f"{x.d}/log").read() for x in ns)
    return [len(re.findall(f"changed state from {x} to", l)) for x in ("Up", "Full")]


def late(sn, since):
    # BFD 间隔随机减去 10%–25%;hello 固定 1 秒
    b, h = sn.late("bfd", MS * 0.9 / 1000, since), sn.late("hello", 1, since)
    return f"发包最多迟:BFD {b[1]:.1f} ms({b[0]} 个),hello {h[1]:.1f} ms({h[0]} 个)"


main()
