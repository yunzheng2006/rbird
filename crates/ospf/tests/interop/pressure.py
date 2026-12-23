#!/usr/bin/env python3
"""过载下 BFD 与 OSPF 掉不掉:旁边的程序抢满 CPU,同时把 cgroup 的内存挤到换页。

用法:pressure.py <核数> <抢 CPU 的进程数> <抢内存 MiB> <秒数>
两端都是 rbird,全部绑在同样几个核上。内存上限由外面的 cgroup 定。
"""
import re, sys, time
from lab import *

BURN = "while True: pass"
EAT = """
import sys, time
b = bytearray(int(sys.argv[1]) << 20)
while True:
    for i in range(0, len(b), 4096):
        b[i] = (b[i] + 1) & 255
        # 换页走宿主机的磁盘,限在每秒 25 MiB 以内
        if i & 0xff000 == 0:
            time.sleep(0.04)
"""

CONF = """router id 10.255.0.%d;
log stderr all;
protocol device { }
protocol bfd b1 { debug { events }; interface "l*" { interval %d ms; multiplier %d; }; }
protocol ospf v2 o2 { debug { events }; ipv4 { import all; export none; }; area 0 { %s interface "l*" { type ptp; hello 1; dead 4; bfd yes; }; }; }
protocol ospf v3 o3 { debug { events }; ipv6 { import all; export none; }; area 0 { interface "l*" { type ptp; hello 1; dead 4; bfd yes; }; }; }
"""


def cg(f):
    p = "/sys/fs/cgroup" + open("/proc/self/cgroup").read().split(":")[-1].strip() + "/" + f
    try:
        return open(p).read().strip()
    except OSError as e:
        return str(e)


def vmstat():
    d = dict(l.split() for l in cg("memory.stat").splitlines())
    # 老内核没有换入换出两项,那就不列,免得把"不知道"写成 0
    return {k: int(d[k]) for k in ("pgmajfault", "pswpin", "pswpout") if k in d}


def main():
    cpus, burn, eat, secs = map(int, sys.argv[1:5])
    ms, mult = map(int, (sys.argv[5:] + ["300", "3"][len(sys.argv) - 5:])[:2])
    cs = ",".join(map(str, sorted(os.sched_getaffinity(0))[:cpus]))
    pre = ["taskset", "-c", cs]
    lab = Lab(["rbird", "rbird"], ["o2", "o3"], lambda n: pre)
    links = 4
    hogs = []
    try:
        for _ in range(links):
            lab.link([1, 2])
        nets = "".join(f"stubnet 198.51.{i // 64}.{i % 64 * 4}/30; " for i in range(500))
        for i, n in lab.n.items():
            n.start(CONF % (i, ms, mult, nets if i == 1 else ""))
        n1, n2 = lab.n.values()
        up = lambda: [n.cmd("show bfd sessions").count(" Up ") for n in (n1, n2)]
        ok = lambda: up() == [2 * links] * 2 and fulls(n1) == fulls(n2) == 2 * links
        assert wait(ok, 40) is not None, n1.cmd("show ospf neighbors") + n1.cmd("show bfd sessions")
        for n in (n1, n2):
            n.cmd("stats")
        print(f"{links} 条链路,每条 v4、v6 各一个 BFD 会话({ms} ms × {mult})与 OSPF 邻居;核 {cs}")
        time.sleep(10)
        print("空载:\n" + n1.cmd("stats"))
        pos = [os.path.getsize(f"{n.d}/log") for n in (n1, n2)]
        v0 = vmstat()
        hogs = [subprocess.Popen(pre + ["python3", "-c", BURN]) for _ in range(burn)]
        if eat:
            hogs.append(subprocess.Popen(pre + ["python3", "-c", EAT, str(eat)]))
        t0, k = time.monotonic(), 0
        while time.monotonic() - t0 < secs:
            time.sleep(5)
            # 不断改一大批网段的开销,让泛洪和路由计算也一直有活
            k += 1
            n1.configure(CONF % (1, ms, mult, nets.replace("; ", f" {{ cost {10 + k % 7}; }}; ")))
        v1 = vmstat()
        print(f"加压 {secs} 秒:抢 CPU 的 {burn} 个,抢内存 {eat} MiB;内存上限 {cg('memory.max')},"
              f"现用 {cg('memory.current')},换出 {cg('memory.swap.current')}")
        print("期间", {k: v1[k] - v0[k] for k in v0}, "\nCPU 压力", cg("cpu.pressure").splitlines()[0],
              "\n内存压力", cg("memory.pressure").splitlines()[0])
        st = [n.cmd("stats") for n in (n1, n2)]
        for h in hogs:
            h.kill()

        def drops():
            """加压以来 (BFD, OSPF) 掉线次数。"""
            l = "".join(open(f"{n.d}/log").read()[p:] for n, p in zip((n1, n2), pos))
            return [len(re.findall(f"changed state from {x} to", l)) for x in ("Up", "Full")]
        d = drops()
        for n, s in zip((n1, n2), st):
            print(f"n{n.i}:\n{s}")
        for n in (n1, n2):
            for f in os.listdir(f"/proc/{n.p.pid}/task"):
                s = open(f"/proc/{n.p.pid}/task/{f}/status").read()
                g = lambda k: re.search(rf"{k}:\s+(\S+)", s)
                x = open(f"/proc/{n.p.pid}/task/{f}/stat").read().rsplit(") ", 1)[1].split()
                print(f"n{n.i} {g('Name')[1]}: 调度 {['普通','FIFO','RR'][int(x[38])]} nice {x[16]} 缺页 {x[9]}", end="; ")
            print("锁定", re.search(r"VmLck:\s+(.*)", open(f"/proc/{n.p.pid}/status").read())[1])
        print(f"BFD 掉线 {d[0]} 次,OSPF 掉邻居 {d[1]} 次;现在 BFD Up {up()},OSPF Full {[fulls(n1), fulls(n2)]}")
        good = d == [0, 0] and ok()
        # 反证:真断一条链路,上面的计数必须数得到
        lab.silent(1, False)
        time.sleep(ms * mult / 1000 + 1)
        lab.silent(1, True)
        e = [y - x for x, y in zip(d, drops())]
        print(f"反证:断一条链路,数到 BFD {e[0]}、OSPF {e[1]}(应为 4、4)")
        sys.exit(not good or e != [4, 4])
    finally:
        for h in hogs:
            h.kill()
        lab.close()


main()
