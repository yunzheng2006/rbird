#!/usr/bin/env python3
"""整机对比:同一份配置、同一批造出来的路由,跑官方 bird 或 rbird,输出一行 JSON。

只在实验虚拟机里、独立网络命名空间里跑,一次一个:
  unshare -n python3 compat/bench/full.py <bgp_feed> <被测程序> [选项]
  (bgp_feed 是 crates/rib 的例子:cargo build --release -p rbird-rib --example bgp_feed)
  --write-kernel   写内核。会长时间占着整个系统共用的内核锁,只许在有独立内核的虚拟机里用
  --steps 名字,…   load1(总有) load2(没写 one 就有) query switch igp empty stop
  --cycles 20      撤空、灌满的轮数
  --cores 0-3      绑核    --set 'shards=1,kernel-share=50%'  rbird.limits 的内容
  --perf 文件      用 perf 采样

场景:两路 iBGP 全表(下一跳按静态的 IGP 表递归解析,带入方向过滤器)、两个 eBGP 对端收全表
(带出方向过滤器)、两条绝大多数路由都不放行的 pipe、内核表。各步记用时、CPU 秒、常驻内存、
内核条数、对端收到的条数;写内核时另有一个旁观者记自己改路由要等多久(毫秒)。
做完没有,看被测进程的 CPU 停没停、内核条数变没变。
"""
import argparse, json, multiprocessing, os, signal, socket, struct, subprocess, sys, tempfile, threading, time

CONF = """
log "log" { info, warning, error, fatal, bug, auth };
router id 192.0.2.1;
define MYAS = 64496;
define BOGON4 = [ 0.0.0.0/8+, 10.0.0.0/8+, 127.0.0.0/8+, 169.254.0.0/16+, 172.16.0.0/12+, 192.168.0.0/16+, 224.0.0.0/4+ ];
ipv4 table igp4; ipv6 table igp6;
ipv4 table some4; ipv6 table some6;
function bad() -> bool {
  case net.type { NET_IP4: return net ~ BOGON4 || net.len > 28; NET_IP6: return net.len > 64; }
  return false;
}
filter from_core {
  if bad() then reject;
  if (64496, 666) ~ bgp_community then reject;
  bgp_large_community.add((MYAS, 1, 7));
  accept;
}
filter to_peer {
  if bgp_path.len > 60 then reject;
  bgp_large_community.delete([(MYAS, *, *)]);
  bgp_med = 0;
  accept;
}
protocol device { }
protocol direct { ipv4 { table igp4; }; ipv6 { table igp6; }; interface "d0"; }
protocol static ig1 { ipv4 { table igp4; }; route 203.0.113.1/32 via 198.51.100.1; route 203.0.113.2/32 via 198.51.100.2; }
protocol static ig1v6 { ipv6 { table igp6; }; route 2001:db8:f::1/128 via 2001:db8::1; route 2001:db8:f::2/128 via 2001:db8::2; }
protocol static ig2 { ipv4 { table igp4; }; route 203.0.113.0/24 via 198.51.100.3; }
protocol static ig2v6 { ipv6 { table igp6; }; route 2001:db8:f::/64 via 2001:db8::3; }
protocol pipe some_p4 { table master4; peer table some4; import none; export filter { if net.len = 26 && bgp_path.len = 2 then accept; reject; }; }
protocol pipe some_p6 { table master6; peer table some6; import none; export filter { if bgp_path.len = 2 && net.len = 40 then accept; reject; }; }
%(kernel)s
template bgp core {
  local 192.0.2.1 as MYAS; multihop; strict bind; hold time 0;
  ipv4 { import filter from_core; export none; igp table igp4; };
  ipv6 { import filter from_core; export none; igp table igp6; };
}
template bgp peer {
  local 192.0.2.1 as MYAS; multihop; strict bind; hold time 0;
  ipv4 { import all; export filter to_peer; igp table igp4; next hop self; };
  ipv6 { import all; export filter to_peer; igp table igp6; next hop address 2001:db8::ff; };
}
protocol bgp core0 from core { neighbor 192.0.2.10 as 64496; }
protocol bgp core1 from core { neighbor 192.0.2.11 as 64496; }
protocol bgp peer0 from peer { neighbor 192.0.2.20 as 65001; }
protocol bgp peer1 from peer { neighbor 192.0.2.21 as 65002; }
"""
KERNEL = """
protocol kernel k4 { kernel table 100; metric 2000; scan time 600; ipv4 { import none; export filter { if net ~ [ 0.0.0.0/0 ] then reject; krt_prefsrc = 198.51.100.254; accept; }; }; }
protocol kernel k6 { kernel table 100; metric 2000; scan time 600; ipv6 { import none; export filter { if net ~ [ ::/0 ] then reject; krt_prefsrc = 2001:db8::ff; accept; }; }; }
"""


def sh(c):
    subprocess.run(c, shell=True, check=True)


class Feed:
    def __init__(self, exe, *a):
        self.p = subprocess.Popen([exe, *map(str, a)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
        self.lines, self.cv = [], threading.Condition()
        threading.Thread(target=self.read, daemon=True).start()
        self.want("ready", 60)

    def read(self):
        for l in self.p.stdout:
            with self.cv:
                self.lines.append(l.split())
                self.cv.notify_all()

    def want(self, word, t=60):
        end = time.time() + t
        with self.cv:
            while True:
                for i, l in enumerate(self.lines):
                    if l and l[0] == word:
                        return self.lines.pop(i)
                if not self.cv.wait(max(0, end - time.time())) and time.time() >= end:
                    raise SystemExit(f"feeder: no {word}")

    def cmd(self, c):
        self.p.stdin.write(c + "\n")
        self.p.stdin.flush()

    def count(self):
        self.cmd("count")
        return [int(x) for x in self.want("count")[1:]]


class Dut:
    def __init__(self, exe, dir, cores, extra, krt, env=()):
        self.dir, self.krt = dir, krt
        self.t0 = time.time()
        c = ["taskset", "-c", cores] if cores else []
        self.p = subprocess.Popen([*c, exe, "-f", "-c", "b.conf", "-s", "b.ctl", "-P", "b.pid", *extra], cwd=dir, env={**os.environ, **dict(e.split("=", 1) for e in env)},
                                  stdout=open(dir + "/out", "w"), stderr=subprocess.STDOUT)
        self.pid = self.p.pid
        self.hz = os.sysconf("SC_CLK_TCK")

    def cpu(self):
        f = open(f"/proc/{self.pid}/stat").read().rsplit(")", 1)[1].split()
        return (int(f[11]) + int(f[12])) / self.hz

    def mem(self):
        d = {}
        for l in open(f"/proc/{self.pid}/status"):
            k, v = l.split(":", 1)
            if k in ("VmRSS", "VmHWM", "RssAnon", "Threads"):
                d[k] = int(v.split()[0])
        return d

    def ctl(self, c):
        r = subprocess.run(["birdc", "-s", "b.ctl", *c.split()], cwd=self.dir, capture_output=True, text=True, timeout=120)
        return r.stdout

    def settle(self, limit=400, quiet=1.5):
        """返回(到停下用了几秒, 用了多少 CPU 秒)。"""
        t0 = last = time.time()
        c0 = c = self.cpu()
        k = end = None
        while True:
            time.sleep(0.05)
            now, n = time.time(), self.cpu()
            # 空闲时也有零星的计时器:攒够 3 个时钟才算在忙,零头不算
            if n - c > 2.5 / self.hz:
                c, last = n, now
            if now - last > quiet:
                # 内核删 IPv4 路由时会让进程睡着等,不占 CPU:条数也不动了才算完
                end = end or last
                if self.krt and k != (k := kernel()):
                    last = now
                    continue
                return round(end - t0, 2), round(n - c0, 2)
            if last == now and k:
                k = end = None
            if now - t0 > limit:
                return None, round(n - c0, 2)


class Count:
    """每一步执行了多少条用户态指令(十亿):受别的负载影响小,比 CPU 秒稳。取不到就一直是空。"""

    def __init__(self, pid):
        r, w = os.pipe()
        self.r = os.fdopen(r)
        self.p = subprocess.Popen(["perf", "stat", "-x", ",", "--per-thread", "-I", "100", "-e", "instructions:u", "-p", str(pid), "--log-fd", str(w)],
                                  pass_fds=[w], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        os.close(w)
        self.by = {}
        threading.Thread(target=self.read, daemon=True).start()

    def read(self):
        for l in self.r:
            f = l.split(",")
            if len(f) > 4 and f[2].strip().isdigit():
                n = f[1].strip().rsplit("-", 1)[0]
                self.by[n] = self.by.get(n, 0) + int(f[2])

    def now(self):
        time.sleep(0.25)  # 每 0.1 秒报一次,等最后一段到
        return dict(self.by)

    @staticmethod
    def since(a, b):
        """(合计, 按线程名分)。"""
        d = {k: round((v - a.get(k, 0)) / 1e9, 2) for k, v in b.items()}
        return round(sum(d.values()), 2), {k: v for k, v in sorted(d.items()) if v >= 0.05}


class Probe:
    """旁观者:另一个网络命名空间里每 5 毫秒增、删一条路由,看被耽误多久。

    内核改路由的锁是整台机器共用的,这就是同机别的路由程序会感到的延迟。"""

    def __init__(self):
        self.c, child = multiprocessing.Pipe()
        self.p = multiprocessing.Process(target=self.loop, args=(child,), daemon=True)
        self.p.start()

    @staticmethod
    def loop(c):
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        os.unshare(os.CLONE_NEWNET)
        s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
        s.bind((0, 0))
        dst = struct.pack("HH4B", 8, 1, 198, 51, 100, 1)
        rt = struct.pack("8BI", socket.AF_INET, 32, 0, 0, 254, 4, 0, 6, 0) + dst  # 黑洞路由,不需要网卡
        seen = []
        while True:
            for ty, fl in (24, 0x0505), (25, 5):
                t = time.perf_counter()
                s.send(struct.pack("IHHII", 16 + len(rt), ty, fl, 1, 0) + rt)
                e = struct.unpack_from("i", s.recv(4096), 16)[0]
                seen.append((time.perf_counter() - t) * 1000)
                if e:
                    raise SystemExit(f"probe: {e}")
            if c.poll(0.005):
                c.recv()
                seen.sort()
                n = len(seen)
                c.send({"n": n, "p50": round(seen[n // 2], 3), "p99": round(seen[n * 99 // 100], 3), "max": round(seen[-1], 1)})
                seen = []

    def take(self):
        """上次取数以来的延迟,毫秒。"""
        self.c.send(0)
        return self.c.recv() if self.c.poll(60) else None


def kernel():
    """内核表 100 里的条数。"""
    n4 = n6 = 0
    cur = None
    for l in open("/proc/net/fib_triestat"):
        if not l[0].isspace() and l.rstrip().endswith(":"):
            cur = l.split()[-1].rstrip(":")
        elif "Prefixes:" in l and cur == "100":
            n4 = int(l.split()[1])
    n6 = int(open("/proc/net/rt6_stats").read().split()[3], 16)
    return n4, n6


def gateways():
    o = subprocess.run("ip route show table 100 | grep -o 'via [^ ]*' | sort | uniq -c; ip -6 route show table 100 | grep -o 'via [^ ]*' | sort | uniq -c",
                       shell=True, capture_output=True, text=True).stdout
    return {l.split()[2]: int(l.split()[0]) for l in o.splitlines()}


def guard():
    # 只许在有独立内核的实验机里、自己的网络命名空间里跑:下面会改地址和路由
    if not os.path.exists("/etc/rbird-lab") or os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino:
        sys.exit("拒绝:没有 /etc/rbird-lab,或者没有独立的网络命名空间(用 unshare -n 启动)")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("feed")
    p.add_argument("dut")
    p.add_argument("--n4", type=int, default=1000000)
    p.add_argument("--n6", type=int, default=200000)
    p.add_argument("--cores", default="")
    p.add_argument("--limits", default="")
    p.add_argument("--cycles", type=int, default=0)
    p.add_argument("--steps", default="load,switch,igp")
    p.add_argument("--write-kernel", action="store_true")
    p.add_argument("--tag", default="")
    p.add_argument("--perf", default="", help="采样,写到这个文件")
    p.add_argument("--perf-empty", action="store_true", help="只对 empty 一步采样")
    p.add_argument("--set", default="", help="rbird.limits 的内容,逗号分行")
    p.add_argument("--env", action="append", default=[], help="给被测进程的环境变量 K=V")
    a = p.parse_args()
    # 被 timeout 杀的时候也要收走被测进程,否则它占着端口,下一个就测不成
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    guard()
    sh("ip link del d0 2>/dev/null; ip link set lo up; ip link add d0 type dummy; ip link set d0 up; ip addr add 198.51.100.254/24 dev d0; ip -6 addr add 2001:db8::ff/64 dev d0 nodad")
    for i in (1, 10, 11, 20, 21):
        sh(f"ip addr replace 192.0.2.{i}/32 dev lo")
    d = tempfile.mkdtemp()
    open(d + "/b.conf", "w").write(CONF % {"kernel": KERNEL if a.write_kernel else ""})
    core = [Feed(a.feed, f"192.0.2.1{i}", 64496, i, a.n4, a.n6, f"203.0.113.{i + 1}", f"2001:db8:f::{i + 1}") for i in (0, 1)]
    peer = [Feed(a.feed, f"192.0.2.2{i}", 65001 + i, 0, 0, 0) for i in (0, 1)]
    if a.set:
        a.limits = d + "/limits"
        open(a.limits, "w").write(a.set.replace(",", "\n"))
    extra = ["--limits", a.limits] if a.limits else []
    x = Dut(a.dut, d, a.cores, extra, a.write_kernel, a.env)
    r = {"dut": a.tag or os.path.basename(a.dut), "cores": a.cores, "n": [a.n4, a.n6]}
    try:
        for f in core + peer:
            f.want("connected", 30)
        x.settle()
        r["idle"] = x.mem()

        def sample():
            p = subprocess.Popen(["perf", "record", "-q", "-F", "199", "-g", "-p", str(x.pid), "-o", a.perf])
            time.sleep(1)
            return p

        perf = sample() if a.perf and not a.perf_empty else None
        probe = Probe() if a.write_kernel else None
        count = Count(x.pid)

        def step(name, act):
            if probe:
                probe.take()
            i = count.now()
            act()
            t, c = x.settle()
            g, by = count.since(i, count.now())
            r[name] = {"s": t, "cpu": c, "ginst": g, "threads_ginst": by, **x.mem()}
            if a.write_kernel:
                r[name]["wait_ms"] = probe.take()
                r[name]["krt"] = kernel()
            r[name]["out"] = [f.count()[:2] for f in peer]
            print(name, r[name], file=sys.stderr, flush=True)

        steps = a.steps.split(",")
        step("load1", lambda: core[0].cmd("announce"))
        if "one" not in steps:
            step("load2", lambda: core[1].cmd("announce"))
        if "query" in steps:
            # 全表数一遍、带过滤器数一遍、查一百个前缀
            q = {}
            for n, c in (("count", ["show route count"]), ("filter", ["show route where bgp_path.len = 3 count"]),
                         ("lookup", [f"show route for 240.{k}.1.1 all" for k in range(100)])):
                i, t = count.now(), time.time()
                for y in c:
                    x.ctl(y)
                q[n] = {"ms": round((time.time() - t) * 1000 / len(c), 1), "ginst": count.since(i, count.now())[0]}
            r["query"] = q
            print("query", q, file=sys.stderr, flush=True)
        if "switch" in steps:
            step("withdraw", lambda: core[1].cmd("withdraw"))
            step("again", lambda: core[1].cmd("announce"))
            step("down", lambda: core[1].cmd("drop"))
            if a.write_kernel:
                r["gw_down"] = gateways()
        if "igp" in steps:
            step("igp", lambda: (x.ctl("disable ig1"), x.ctl("disable ig1v6")))
            if a.write_kernel:
                r["gw_igp"] = gateways()
        if "empty" in steps:
            perf = perf or (sample() if a.perf else None)
            step("empty", lambda: [f.cmd("withdraw") for f in core])
        if "stop" in steps:
            # 带着全表关机:到进程退出为止
            probe and probe.take()
            t, c = time.time(), x.cpu()
            x.ctl("down")
            while x.p.poll() is None and time.time() - t < 400:
                c1 = x.cpu()
                time.sleep(0.05)
            r["stop"] = {"s": round(time.time() - t, 2), "cpu": round(c1 - c, 2), "VmRSS": 0, "VmHWM": 0}
            if a.write_kernel:
                r["stop"] |= {"krt": kernel(), "wait_ms": probe.take()}
            print("stop", r["stop"], file=sys.stderr, flush=True)
        if perf:
            perf.send_signal(signal.SIGINT)
            perf.wait()
        for f in core:
            f.lines.clear()
        cyc = []
        if a.cycles:
            core[0].cmd("announce")
            x.settle()
        for i in range(a.cycles):
            core[0].cmd("withdraw")
            t1 = x.settle()
            e = x.mem()["VmRSS"], kernel()
            core[0].cmd("announce")
            t2 = x.settle()
            cyc.append([x.mem()["VmRSS"], e[0], t1, t2, e[1]])
            print("cycle", i, cyc[-1], file=sys.stderr, flush=True)
        r["cycles"] = cyc
        r["memory"] = x.ctl("show memory") if x.p.poll() is None else ""
    except BaseException:
        print(open(d + "/out").read()[-3000:], x.ctl("show protocols"), file=sys.stderr)
        raise
    finally:
        r["log"] = open(d + "/log").read()[-600:] if os.path.exists(d + "/log") else open(d + "/out").read()[-600:]
        x.p.terminate()
        for f in core + peer:
            f.p.kill()
        try:
            x.p.wait(30)
        except subprocess.TimeoutExpired:
            x.p.kill()
    print(json.dumps(r, ensure_ascii=False))


if __name__ == "__main__":
    main()
