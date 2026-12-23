#!/usr/bin/env python3
"""完整 rbird 在大表、抢 CPU、换页下的表现:BFD 与 OSPF 掉不掉、发包迟多少、锁住多少内存。

用法:fullpress.py <路由条数> <锁内存 off|critical|all> <加压秒数> <抢 CPU 的进程数>
内存上限与换页上限由外面的 cgroup 定;抢内存的程序吃到只差一点到上限,逼出换页。
发包迟到在网桥上抓包量:相邻两个报文的间隔超出最大应有间隔的部分,与守护进程自己的统计无关。
"""
import re, struct, sys, threading, time
from lab import *
from pressure_util import BURN, EAT, cg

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
            p, c, _, _ = self.s.recvmsg(2048, 256)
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


def conf(i, inc):
    return f"""router id 10.255.0.{i};
log stderr all;
protocol device {{ }}
protocol bfd b1 {{ debug {{ events }}; interface "l*" {{ interval {MS} ms; multiplier {MULT}; }}; }}
protocol ospf v2 o2 {{ debug {{ events }}; ipv4 {{ import all; export none; }}; area 0 {{ interface "l*" {{ type ptp; hello 1; dead 4; bfd yes; }}; }}; }}
protocol ospf v3 o3 {{ debug {{ events }}; ipv6 {{ import all; export none; }}; area 0 {{ interface "l*" {{ type ptp; hello 1; dead 4; bfd yes; }}; }}; }}
""" + (f'protocol static big {{ ipv4 {{ table t; }}; include "{inc}"; }}\n' if inc else "") + "ipv4 table t;\n"


def main():
    n, lockm, secs, burn = int(sys.argv[1]), sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
    cs = ",".join(map(str, sorted(os.sched_getaffinity(0))[:2]))
    pre = ["taskset", "-c", cs]
    # 对端不受压:量的是被测这一台
    lab = Lab(["full", "rbird"], ["o2", "o3"], lambda x: pre if x.kind == "full" else [])
    hogs = []
    try:
        lab.link([1, 2])
        a, b = lab.n.values()
        open(f"{a.d}/rbird.limits", "w").write(f"lock-memory = {lockm}\n")
        inc = f"{a.d}/routes"
        with open(inc, "w") as f:
            for k in range(n):
                f.write(f"route {11 + (k >> 16)}.{k >> 8 & 255}.{k & 255}.0/24 blackhole;\n")
        a.start(conf(1, None))
        b.start(conf(2, None).replace("ipv4 table t;\n", ""))
        fa = lambda x: x.cmd("show ospf neighbors o2", 60).count("Full/") + x.cmd("show ospf neighbors o3", 60).count("Full/")
        ok = lambda: fa(a) == 2 and fulls(b) == 2 and all(x.cmd("show bfd sessions", 60).count(" Up ") == 2 for x in (a, b))
        assert wait(ok, 40) is not None, a.cmd("show ospf neighbors") + open(f"{a.d}/log").read()[-1500:]
        pid = a.p.pid
        print(f"锁内存 {lockm},{n} 条静态路由,2 核;内存单位 MiB:总 / VmLck / 实际锁住 / 其中主堆")
        print("  刚启动", mem(pid))
        sn = Sniff("br1")
        sn.start()
        since = time.time()
        open(f"{a.d}/conf", "w").write(conf(1, inc))
        t = time.monotonic()
        print("  灌表:", a.cmd("configure", 300).strip().splitlines()[-1], f"{time.monotonic() - t:.1f} 秒")
        cnt = lambda: a.cmd("show route count table t", 120)
        assert wait(lambda: f"{n} of {n} routes" in cnt(), 120, 1) is not None, cnt()
        print("  灌完表", mem(pid), "灌表期间", drops(a, b), late(sn, since))
        time.sleep(5)
        # 重新灌一遍:堆再长一轮
        a.cmd("reload big", 120)
        time.sleep(5)
        print("  重载后", mem(pid))
        base, f0 = drops(a, b), faults(pid)
        room = int(cg("memory.max")) - int(cg("memory.current"))
        eat = (room >> 20) + 100
        hogs = [spawn(pre + ["python3", "-c", BURN]) for _ in range(burn)]
        hogs.append(spawn(pre + ["python3", "-c", EAT, str(eat)]))
        since = time.time()
        while time.time() - since < secs:
            time.sleep(5)
            a.cmd("reload big", 120)
        print(f"加压 {secs} 秒:{burn} 个抢 CPU,再抢 {eat} MiB,换出 {int(cg('memory.swap.current')) >> 20} MiB,抢内存的还在 {hogs[-1].poll() is None}")
        d = [y - x for x, y in zip(base, drops(a, b))]
        print("  掉线 (BFD, OSPF)", d, late(sn, since))
        f1 = faults(pid)
        print("  要读盘的缺页", {k: v - f0.get(k, 0) for k, v in sorted(f1.items())})
        print("  加压后", mem(pid))
        for h in hogs:
            h.kill()
        good = d == [0, 0] and ok()
        x = drops(a, b)
        lab.silent(1, False)
        time.sleep(2)
        lab.silent(1, True)
        e = [q - p for p, q in zip(x, drops(a, b))]
        print("  反证:断一次链路数到", e, "(应为 4、4)")
        print("通过" if good and e == [4, 4] else "有问题")
        sys.exit(not good or e != [4, 4])
    finally:
        for h in hogs:
            h.kill()
        lab.close()


def drops(*ns):
    l = "".join(open(f"{x.d}/log").read() for x in ns)
    return [len(re.findall(f"changed state from {x} to", l)) for x in ("Up", "Full")]


def late(sn, since):
    # BFD 间隔随机减去 10%–25%;hello 固定 1 秒
    b, h = sn.late("bfd", MS * 0.9 / 1000, since), sn.late("hello", 1, since)
    return f"发包最多迟:BFD {b[1]:.1f} ms({b[0]} 个),hello {h[1]:.1f} ms({h[0]} 个)"


main()
