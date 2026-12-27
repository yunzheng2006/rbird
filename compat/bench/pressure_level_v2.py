#!/usr/bin/env python3
"""整机换装实测:完整会话形状、限内存单核、先有一批冷内存在换页区,量写满内核要多久、业务断多久。

  pressure_level_v2.py <mrt_feed> <数据目录> <rbird> <bird> --vrp vrps.json [--start empty|keep|keep-r] [--rounds 3] [--out 目录]

会话:1 个上游 eBGP(整表 v4 + v6);2 个反射器 iBGP(v4 + v6,前缀是上游那份的子集,下一跳不同);2 个骨干 iBGP(下一跳经 OSPF);
4 个配了但对端不在的;RPKI 灌公开的整份 VRP。
内存:cgroup 上限 MEM_LIMIT / SWAP_LIMIT,单核。旁路三块:一直在访问的、写过一次就不碰的、事先换出去的。
起法(--start):empty 内核里没有旧路由;keep 先用官方跑满再让它 `graceful restart` 退出(旧路由留在内核),被测普通启动;keep-r 同上,被测带 -R。
三种都用 gapprobe.py 量抽样地址断了多久,从旧进程退出(empty 是被测启动)之前就开始。
退出码:0 跑完;3 作废(环境、参数、形状不对)。
"""
import argparse
import atexit
import ctypes
import json
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SWAPFILE = os.environ.get("LAB_SWAPFILE", "")  # 换页区不够时建在哪个文件上;整个文件会被重写
# 规格的缺省值是随便取的整数;要照某台机器的样子,用 --shape 给,真实值不写进仓库
MEM_LIMIT = 2048     # MB
SWAP_LIMIT = 4096    # MB
BALLAST_MB = 300     # 活跃旁路
SCAN_EVERY = 2  # 秒:活跃旁路多久扫一遍。原来 0.05,压宿主的内存带宽;两种的用时不混比
WO_BALLAST_MB = 600  # 一次写入旁路
SWAPPINESS = 60
RTR_PORT = 8323      # RTR 服务端口
REFL_COUNT = (200000, 70000)  # 每个反射器的 v4、v6 条数
BONE_COUNT = 10               # 每个骨干的条数
COLD_MB = 1000                # 事先换出去的旁路
SHAPE = ("mem", "swap", "hot", "once", "cold", "refl4", "refl6", "bone")
# --full-shape:骨干 v2、v3 各 3 个邻居,都开 BFD,hello、dead 用缺省的 10、40 秒。不加时是原来的 2 个 v2 邻居、2 秒、8 秒。
# 另外每族多两张小表,各经一条 pipe 从主表挑出来,由各自的 kernel 写进自己的内核表:甲按前缀清单挑 BGP 路由,外加几条直接写在小表里的静态路由;乙是一条静态默认加几条清单里的。
# 主表的 kernel 不写默认路由,10 分钟才扫一遍;各 kernel 都设 metric 和源地址
FULL = False
SIDE = {"a": (3101, 10, 340), "b": (3102, 60, 350)}  # 内核表号、扫描间隔、metric
SIDE_COUNT = {"a": (6, 12), "b": (3, 4)}               # 各表的 v4、v6 条数
SIDE_FIXED = (1, 3)                                    # 甲表里有几条是直接写进小表的静态路由,不经 pipe;算在上面的条数里
LIMITS = []  # 另写进 rbird.limits 的行
SRC = {4: "192.0.2.1", 6: "2001:db8::1"}
BFDP = 'protocol bfd { interface "eth*" { min rx interval 1000 ms; min tx interval 1000 ms; multiplier 5; }; }'
BONES = {"a": ("10.255.0.1", "2001:db8:ff::1", "10.0.3", "eth3"), "b": ("10.255.0.2", "2001:db8:ff::2", "10.0.4", "eth4"), "c": ("10.255.0.3", "2001:db8:ff::3", "10.0.9", "eth5")}
PROBES = (300, 100)           # 空窗探针抽多少个 v4、v6 前缀

libc = ctypes.CDLL(None)


def die(why):
    """环境或参数的问题:退出码 3,不与结论混用。"""
    print("作废:" + why, flush=True)
    sys.exit(3)


def spawn(c, **kw):
    return subprocess.Popen(c, preexec_fn=lambda: libc.prctl(1, signal.SIGKILL), **kw)


def until(what, f, t=300):
    end = time.monotonic() + t
    while not f():
        if time.monotonic() > end:
            die(f"等不到:{what}")
        time.sleep(0.5)


def ctl(sock, c, timeout=120):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(timeout)
    s.connect(sock)
    f = s.makefile("r")
    f.readline()
    s.sendall(c.encode() + b"\n")
    out = ""
    for line in f:
        if re.match(r"\d{4} ", line):
            return out + line[5:]
        out += line[5:] if re.match(r"\d{4}-", line) else line[1:]
    return out


def vmstat():
    d = {}
    for line in open("/proc/vmstat"):
        k, v = line.split()
        d[k] = int(v)
    return d.get("pswpin", 0), d.get("pswpout", 0)


def cg_swap_pages(cg_path):
    try:
        d = {}
        for line in open(f"{cg_path}/memory.stat"):
            parts = line.split()
            if len(parts) == 2:
                d[parts[0]] = int(parts[1])
        return d.get("pswpin", 0) + d.get("pswpout", 0)
    except (FileNotFoundError, ValueError):
        return sum(vmstat())


def kernel_routes(pid):
    try:
        v4 = 0
        in_main = False
        for line in open(f"/proc/{pid}/net/fib_triestat"):
            if line.startswith("Main:"):
                in_main = True
            elif line.startswith("Local:"):
                in_main = False
            elif in_main and "Prefixes:" in line:
                v4 = int(line.split()[1])
                break
    except (FileNotFoundError, ValueError):
        v4 = -1
    try:
        v6 = int(open(f"/proc/{pid}/net/rt6_stats").read().split()[3], 16)
    except (FileNotFoundError, ValueError, IndexError):
        v6 = -1
    return {"v4": v4, "v6": v6}


def rss_mb(pid):
    s = open(f"/proc/{pid}/status").read()
    return int(re.search(r"VmRSS:\s+(\d+)", s)[1]) / 1024


def held_mb(pid):
    """(常驻加换出去的, 常驻的历史最高)。常驻被回收会变小,只看它会把占用看低。"""
    st = open(f"/proc/{pid}/status").read()
    v = {k: int(n) / 1024 for k, n in re.findall(r"^(VmRSS|VmSwap|VmHWM):\s+(\d+)", st, re.M)}
    return round(v["VmRSS"] + v["VmSwap"], 1), round(v["VmHWM"], 1)


def cpu_use(pid):
    """全部线程累计:用户态、内核态 CPU 秒数,排队等 CPU 的秒数,主动 / 被动让出次数。"""
    u = k = wait = vol = inv = 0
    for t in os.listdir(f"/proc/{pid}/task"):
        d = f"/proc/{pid}/task/{t}"
        try:
            w = open(d + "/stat").read().rsplit(")", 1)[1].split()
            q = open(d + "/schedstat").read().split()
            st = open(d + "/status").read()
        except FileNotFoundError:
            continue
        u, k, wait = u + int(w[11]) / 100, k + int(w[12]) / 100, wait + int(q[1]) / 1e9
        vol += int(re.search(r"^voluntary_ctxt_switches:\s+(\d+)", st, re.M)[1])
        inv += int(re.search(r"nonvoluntary_ctxt_switches:\s+(\d+)", st)[1])
    return [round(u, 2), round(k, 2), round(wait, 2), vol, inv]


class Ns:
    def __init__(self):
        self.p = spawn(["unshare", "-n", "sleep", "1000000"])
        while os.readlink(f"/proc/{self.p.pid}/ns/net") == os.readlink("/proc/self/ns/net"):
            time.sleep(0.01)
        self.pre = ["nsenter", "-t", str(self.p.pid), "-n"]
        self.sh("sysctl -qw net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0 "
                "net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 "
                "net.ipv6.route.max_size=10000000; ip link set lo up")

    def sh(self, c):
        r = subprocess.run([*self.pre, "sh", "-ec", c], capture_output=True, text=True, timeout=180)
        if r.returncode:
            die(f"命名空间命令失败:{c}\n{r.stderr}")
        return r.stdout

    def kill(self):
        self.p.kill()
        self.p.wait()


class Cgroup:
    def __init__(self, name, mem_mb, swap_mb, swappiness=60):
        self.path = f"/sys/fs/cgroup/{name}"
        os.makedirs(self.path, exist_ok=True)
        with open(f"{self.path}/memory.max", "w") as f:
            f.write(str(mem_mb << 20))
        with open(f"{self.path}/memory.swap.max", "w") as f:
            f.write(str(swap_mb << 20))
        # cgroup v2 swappiness (memory.swap.high 和/或通过 sysctl)
        # 注: cgroup v2 没有直接的 per-cgroup swappiness,用全局 sysctl
        subprocess.run(["sysctl", "-qw", f"vm.swappiness={swappiness}"], check=False)

    def enter_cmd(self):
        return f'echo $$ > {self.path}/cgroup.procs || exit 97; exec "$@"'

    def memory_current(self):
        return int(open(f"{self.path}/memory.current").read()) >> 20

    def swap_current(self):
        try:
            return int(open(f"{self.path}/memory.swap.current").read()) >> 20
        except (FileNotFoundError, ValueError):
            return 0

    def available(self):
        """组里还能拿出多少 MB:离上限的余量加上能直接回收的文件页、slab 与 swap cache(与 MemAvailable 同一口径,近似)。"""
        st = dict(x.split() for x in open(f"{self.path}/memory.stat"))
        return MEM_LIMIT - self.memory_current() + (int(st["inactive_file"]) + int(st["active_file"]) + int(st["slab_reclaimable"]) + int(st.get("swapcached", 0)) >> 20)

    def events(self):
        return open(f"{self.path}/memory.events").read()

    def cleanup(self):
        try:
            os.rmdir(self.path)
        except OSError:
            pass


class Feed:
    def __init__(self, cmd):
        self.p = spawn(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
        self.lines, self.cv = [], threading.Condition()
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in self.p.stdout:
            with self.cv:
                self.lines.append(line.split())
                self.cv.notify_all()

    def want(self, word, t=120):
        end = time.monotonic() + t
        with self.cv:
            while True:
                for i, line in enumerate(self.lines):
                    if line and line[0] == word:
                        return self.lines.pop(i)
                remain = end - time.monotonic()
                if remain <= 0:
                    die(f"mrt_feed: 等不到 {word}")
                self.cv.wait(remain)

    def cmd(self, c):
        self.p.stdin.write(c + "\n")
        self.p.stdin.flush()

    def kill(self):
        self.p.terminate()
        try:
            self.p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.p.kill()
            self.p.wait()


class Monitor(threading.Thread):
    def __init__(self, sock, dut_pid, is_rbird, cg_path):
        super().__init__(daemon=True)
        self.sock = sock
        self.pid = dut_pid
        self.is_rbird = is_rbird
        self.cg_path = cg_path
        self.samples = []
        self.stop_flag = False

    def run(self):
        while not self.stop_flag:
            t = time.monotonic()
            s = {}
            try:
                s["t"] = round(t, 2)
                s["cg_swap"] = cg_swap_pages(self.cg_path)
                s["krt"] = kernel_routes(self.pid)
                s["rss"] = round(rss_mb(self.pid), 1)
                s["cpu"] = cpu_use(self.pid)
                if self.is_rbird:
                    try:
                        raw = ctl(self.sock, "show status load", timeout=5)
                        s["load_raw"] = raw.strip()
                        m = re.search(r"(\w+)\s+\((\w+)\)", raw)
                        if m:
                            s["category"], s["level"] = m.group(1), m.group(2)
                    except Exception:
                        s["load_raw"] = "timeout"
            except Exception as e:
                s["error"] = str(e)
            self.samples.append(s)
            elapsed = time.monotonic() - t
            time.sleep(max(0, 1.0 - elapsed))

    def stop(self):
        self.stop_flag = True
        self.join(timeout=5)


class Rival:
    """与被测抢同一个核的空转程序,放在同一个组里,优先级都是缺省的。忙多久按时钟算:抢不到核时实际占得比设定的少。"""

    CODE = """
import sys, time
on, off = (int(x) / 1000 for x in sys.argv[1].split(","))
while True:
    end = time.monotonic() + on
    while time.monotonic() < end:
        pass
    time.sleep(off)
"""

    def __init__(self, cg, pre_cpu, duty):
        self.p = spawn(["sh", "-c", cg.enter_cmd(), "sh", *pre_cpu, sys.executable, "-I", "-c", self.CODE, duty])
        self.res = None

    def used(self):
        """(占了核多少秒, 排队等了多少秒, 时刻)。"""
        with open(f"/proc/{self.p.pid}/schedstat") as f:
            ran, wait = f.read().split()[:2]
        return int(ran) / 1e9, int(wait) / 1e9, time.monotonic()

    def begin(self):
        if self.p.poll() is not None:
            die("抢核的程序没起来")
        self.at = self.used()

    def stop(self):
        """返回从 begin 到现在:占了几秒、等了几秒、共几秒。"""
        if self.p.poll() is not None:
            die("抢核的程序中途没了")
        self.res = [round(y - x, 2) for x, y in zip(self.at, self.used())]
        self.p.kill()
        self.p.wait()


class Peak(threading.Thread):
    """每 0.1 秒记一次内存,留最高的。只读 /proc 和组里的计数,不问被测:问了会占它的 CPU,两种程序还不一样。"""

    def __init__(self, pid, cg_path, begun):
        super().__init__(daemon=True)
        self.pid, self.cg_path, self.top, self.n, self.stop_flag = pid, cg_path, {"held": 0, "hwm": 0, "cg_mb": 0}, 0, False
        self.begun, self.early = begun, []  # 起进程的时刻;头 3 秒逐次的 [起进程后几秒, MB]

    def run(self):
        while not self.stop_flag:
            held, hwm = held_mb(self.pid)
            since = time.monotonic() - self.begun
            if since < 3:
                self.early.append([round(since, 2), held])
            with open(f"{self.cg_path}/memory.current") as f:
                cg = int(f.read()) >> 20
            self.top = {"held": max(self.top["held"], held), "hwm": hwm, "cg_mb": max(self.top["cg_mb"], cg)}
            self.n += 1
            time.sleep(0.1)

    def stop(self):
        self.stop_flag = True
        self.join(timeout=5)
        if not self.n:
            die("内存峰值一次都没量到")
        return {**self.top, "samples": self.n, "early": self.early}


def unreachable(sock):
    """对端不存在的那几条会话,`show protocols` 的原文。"""
    return [x.strip() for x in ctl(sock, "show protocols", timeout=30).split("\n") if re.match(r"\s*inactive\d", x)]


class Recovery(threading.Thread):
    """带 -R 起来后每 0.1 秒看一次,看到了就不再问。只按前缀查:列一个协议的全部路由要翻整张表,一次八十多毫秒,被测闲不下来。
    看:OSPF 几个邻居到了 Full、它学来的主机路由何时头一次进表、恢复期何时结束。连不上的会话在刚接手和恢复期结束时各抄一次。"""

    def __init__(self, sock, nets):
        super().__init__(daemon=True)
        self.sock, self.nets, self.at, self.dead, self.stop_flag = sock, nets, {}, {}, False

    def run(self):
        while not self.stop_flag:
            try:
                if "刚接手" not in self.dead:
                    self.dead["刚接手"] = unreachable(self.sock)
                if len(self.nets) > sum(k.endswith("Full") for k in self.at):
                    for o in ("backbone_ospf", "backbone_ospf6")[:1 + FULL]:
                        n = ctl(self.sock, f"show ospf neighbors {o}", timeout=30).count("Full/")
                        for k in range(1, n + 1):
                            self.at.setdefault(f"{o} 第 {k} 个邻居 Full", time.monotonic())
                if "OSPF 路由都进了表" not in self.at:
                    if not [x for x in self.nets if "[backbone_ospf" not in ctl(self.sock, f"show route {x} table master{6 if ':' in x else 4}", timeout=30)]:
                        self.at["OSPF 路由都进了表"] = time.monotonic()
                if "recovery in progress" not in ctl(self.sock, "show status", timeout=30):
                    self.at.setdefault("恢复期结束", time.monotonic())
                    self.dead["恢复期结束"] = unreachable(self.sock)
                    return
            except OSError:
                pass
            time.sleep(0.1)

    def stop(self):
        self.stop_flag = True
        self.join(timeout=35)


def veth(a, b, an, bn, k=1):
    mac = lambda i: f"02:00:00:00:{k:02x}:{i:02x}"
    a.sh(f"ip link add {an} address {mac(1)} type veth peer name {bn} address {mac(2)} netns {b.p.pid}")
    a.sh(f"ip link set {an} up")
    b.sh(f"ip link set {bn} up")


def setup_swap(size_mb):
    swapfile = SWAPFILE
    r = subprocess.run(["swapon", "--show=SIZE", "--noheadings", "--bytes"],
                       capture_output=True, text=True)
    total = 0
    for line in r.stdout.strip().split("\n"):
        line = line.strip()
        if line:
            total += int(line)
    need = size_mb << 20
    if total >= need:
        print(f"换页区已有 {total >> 20} MB >= 需要 {size_mb} MB", flush=True)
        return
    if not swapfile:
        die("换页区不够:环境变量 LAB_SWAPFILE 要写成换页文件的路径,或者事先开够")
    if not os.path.exists(swapfile) or os.path.getsize(swapfile) < need:
        subprocess.run(["swapoff", swapfile], capture_output=True)
        subprocess.run(["fallocate", "-l", f"{size_mb}M", swapfile], check=True)
        os.chmod(swapfile, 0o600)
        subprocess.run(["mkswap", swapfile], check=True, capture_output=True)
    r = subprocess.run(["swapon", swapfile], capture_output=True, text=True)
    if r.returncode != 0 and "busy" not in r.stderr.lower() and "already" not in r.stderr.lower():
        r2 = subprocess.run(["swapon", "--show=NAME", "--noheadings"], capture_output=True, text=True)
        if swapfile not in r2.stdout:
            die(f"无法开启换页区 {swapfile}: {r.stderr.strip()}")
    print(f"换页区 {swapfile} 已就绪({size_mb} MB)", flush=True)


# ---------------------------------------------------------------------------
# DUT bird.conf 模板
# ---------------------------------------------------------------------------
def bones():
    """被测的 OSPF:骨干邻居的下一跳靠它解析。"""
    if not FULL:
        return """protocol ospf v2 backbone_ospf {
  area 0 {
    interface "eth3" { type ptp; hello 2; dead 8; };
    interface "eth4" { type ptp; hello 2; dead 8; };
  };
}"""
    ifs = " ".join(f'interface "{b[3]}" {{ type ptp; bfd yes; }};' for b in BONES.values())
    return "\n".join([BFDP] + [f"protocol ospf v{v // 2} backbone_ospf{'6' if v == 6 else ''} {{ ipv{v} {{ import all; export none; }}; area 0 {{ {ifs} }}; }}" for v in (4, 6)])


def kernels():
    """写主表的两个 kernel。"""
    if not FULL:
        return "\n".join(f"protocol kernel k{v} {{ graceful restart; ipv{v} {{ export all; }}; }}" for v in (4, 6))
    return "\n".join(f"protocol kernel k{v} {{ graceful restart; scan time 600; metric 330; ipv{v} {{ import none; export filter {{ if net = {ZERO[v]} then reject; krt_prefsrc = {SRC[v]}; accept; }}; }}; }}" for v in (4, 6))


ZERO = {4: "0.0.0.0/0", 6: "::/0"}


def side_conf(nets):
    """四条 pipe、四个 kernel 和两条静态默认。nets 是 {地址族: 能挑的前缀(MRT 里的写法)},各表挑的互不重复。"""
    out = []
    for v in (4, 6):
        k = v == 6
        a, b, fixed = SIDE_COUNT["a"][k], SIDE_COUNT["b"][k] - 1, SIDE_FIXED[k]
        if a < 1 or b < 0 or not 0 <= fixed <= a or a + b > len(nets[v]):
            die(f"小表的条数不对:{SIDE_COUNT}")
        got = [f"{socket.inet_ntop(socket.AF_INET6 if k else socket.AF_INET, x[1:].ljust(16 if k else 4, bytes(1)))}/{x[0]}" for x in nets[v][::len(nets[v]) // (a + b)][:a + b]]
        up = "2001:db8::2" if k else "192.0.2.2"
        out += [f"ipv{v} table side_{s}{v};" for s in SIDE]
        out.append(f"protocol static default{v} {{ ipv{v}; route {ZERO[v]} via {up}; }}")
        if fixed:
            out.append(f"protocol static fixed{v} {{ ipv{v} {{ table side_a{v}; }}; " + " ".join(f"route {p} via {up};" for p in got[:fixed]) + " }")
        for s, pick in (("a", got[fixed:a]), ("b", got[a:])):
            table, scan, metric = SIDE[s]
            rule = f"if net = {ZERO[v]} then {'accept' if s == 'b' else 'reject'};"
            if pick:
                rule += f" if source = RTS_BGP && net ~ [ {', '.join(pick)} ] then accept;"
            out.append(f"""protocol pipe pipe_{s}{v} {{ table master{v}; peer table side_{s}{v}; import none; export filter {{ {rule} reject; }}; }}
protocol kernel kernel_{s}{v} {{ kernel table {table}; graceful restart; scan time {scan}; metric {metric};
  ipv{v} {{ table side_{s}{v}; import none; export filter {{ if dest != RTD_UNICAST then reject; if net = {ZERO[v]} then accept; krt_prefsrc = {SRC[v]}; accept; }}; }};
}}""")
    return "\n".join(out) + "\n"


def side_routes(ns):
    """小表在内核里的样子:{表号: {前缀: "下一跳 源地址 metric"}},写法与 krtlog.py 的 side 一致。"""
    got = {}
    for t, _, _ in SIDE.values():
        got[t] = {}
        for v in (4, 6):
            # 表还没建时 ip 报错,当作空表
            for ln in ns.sh(f"ip -{v} route show table {t} 2>/dev/null || true").splitlines():
                w = ln.split()
                kind = w.pop(0) if w[0] in ("unreachable", "blackhole", "prohibit") else None
                p = ZERO[v] if w[0] == "default" else w[0] if "/" in w[0] else f"{w[0]}/{32 if v == 4 else 128}"
                f = {x: w[w.index(x) + 1] for x in ("via", "src", "metric") if x in w}
                got[t][p] = f"{f.get('via', kind or '直连')} {f.get('src', '-')} {f.get('metric', 0)}"
    return got


def side_check(before, after, events, t0):
    """起点里有的每条:撤过、写成过别的样子、照原样重写过,各是哪些;起点没有的和停下时少了的也列出来。"""
    out = {}
    for t, old in before.items():
        ev = {p: [[round(x - t0, 2), g] for x, g in e] for p, e in events[str(t)].items()}
        out[t] = {"start": len(old), "end": len(after[t]),
                  "withdrawn": {p: ev[p] for p in ev if p in old and any(g == "撤" for _, g in ev[p])},
                  "rewritten": {p: ev[p] for p in ev if p in old and any(g not in ("撤", old[p]) for _, g in ev[p])},
                  "same": sum(p in old and all(g == old[p] for _, g in e) for p, e in ev.items()),
                  "changed": sorted(p for p in old if after[t].get(p) != old[p]), "extra": sorted(set(ev) - set(old))}
    return out


def dut_conf(tmp, rtr_port, is_rbird):
    """生成被测程序的 bird.conf;返回路径。"""
    log_path = os.path.join(tmp, "dut.log")
    # 对 Bird 官方: rpki 和 roa 表语法相同;对 rbird: 也支持
    conf = f"""\
log "{log_path}" all;
router id 192.0.2.1;
timeformat base iso long;
timeformat log iso long;
timeformat route iso long ms;

roa4 table roa4_tab;
roa6 table roa6_tab;

protocol device {{ scan time 10; }}
{kernels()}

# OSPF: 骨干邻居的下一跳解析
{bones()}

# RPKI
protocol rpki rtr1 {{
  roa4 {{ table roa4_tab; }};
  roa6 {{ table roa6_tab; }};
  remote "127.0.0.1" port {rtr_port};
}}

# 过滤器:查 RPKI
filter rpki_in {{
  if net.type = NET_IP4 then {{
    if (roa_check(roa4_tab, net, bgp_path.last) = ROA_INVALID) then reject;
  }}
  if net.type = NET_IP6 then {{
    if (roa_check(roa6_tab, net, bgp_path.last) = ROA_INVALID) then reject;
  }}
  accept;
}}

filter refl_in {{
  bgp_local_pref = 50;
  accept;
}}

# 上游 eBGP
protocol bgp upstream {{
  local 192.0.2.1 as 64500;
  neighbor 192.0.2.2 as 64501;
  connect delay time 1;
  connect retry time 1;
  error wait time 1, 2;
  hold time 90;
  ipv4 {{ import filter rpki_in; export none; }};
  ipv6 {{ import filter rpki_in; export none; }};
}}

# 反射器甲 iBGP
protocol bgp reflector_a {{
  local 10.0.1.1 as 64500;
  neighbor 10.0.1.2 as 64500;
  connect delay time 1;
  connect retry time 1;
  error wait time 1, 2;
  hold time 90;
  ipv4 {{ import filter refl_in; export none; }};
  ipv6 {{ import filter refl_in; export none; }};
}}

# 反射器乙 iBGP
protocol bgp reflector_b {{
  local 10.0.2.1 as 64500;
  neighbor 10.0.2.2 as 64500;
  connect delay time 1;
  connect retry time 1;
  error wait time 1, 2;
  hold time 90;
  ipv4 {{ import filter refl_in; export none; }};
  ipv6 {{ import filter refl_in; export none; }};
}}

# 骨干甲 iBGP(下一跳经 OSPF)
protocol bgp backbone_a {{
  local as 64500;
  neighbor 10.255.0.1 as 64500;
  source address 10.0.3.1;
  passive;
  multihop;
  connect delay time 1;
  hold time 90;
  ipv4 {{ import all; export none; }};
}}

# 骨干乙 iBGP(下一跳经 OSPF)
protocol bgp backbone_b {{
  local as 64500;
  neighbor 10.255.0.2 as 64500;
  source address 10.0.4.1;
  passive;
  multihop;
  connect delay time 1;
  hold time 90;
  ipv4 {{ import all; export none; }};
}}

# 不活跃会话(对端不存在,持续重连)
protocol bgp inactive1 {{
  local 10.0.5.1 as 64500;
  neighbor 10.0.5.2 as 64501;
  connect delay time 5;
  connect retry time 10;
  error wait time 5, 30;
  hold time 90;
  ipv4 {{ import all; export none; }};
}}
protocol bgp inactive2 {{
  local 10.0.6.1 as 64500;
  neighbor 10.0.6.2 as 64501;
  connect delay time 5;
  connect retry time 10;
  error wait time 5, 30;
  hold time 90;
  ipv4 {{ import all; export none; }};
}}
protocol bgp inactive3 {{
  local 10.0.7.1 as 64500;
  neighbor 10.0.7.2 as 64501;
  connect delay time 5;
  connect retry time 10;
  error wait time 5, 30;
  hold time 90;
  ipv4 {{ import all; export none; }};
}}
protocol bgp inactive4 {{
  local 10.0.8.1 as 64500;
  neighbor 10.0.8.2 as 64501;
  connect delay time 5;
  connect retry time 10;
  error wait time 5, 30;
  hold time 90;
  ipv4 {{ import all; export none; }};
}}
"""
    path = os.path.join(tmp, "bird.conf")
    with open(path, "w") as f:
        f.write(conf)
    return path


def bone_conf(tmp, name, router_id, iface_ip, lo_ip):
    """骨干邻居的 Bird OSPF 配置;返回路径。"""
    if FULL:
        path = os.path.join(tmp, f"bone_{name}.conf")
        # v3 只用有链路本地地址的接口,lo 没有,所以环回地址写成 stubnet
        own = {4: 'interface "lo" { stub; };', 6: f"stubnet {BONES[name][1]}/128;"}
        with open(path, "w") as f:
            f.write(f"log syslog all;\nrouter id {router_id};\nprotocol device {{ scan time 1; }}\n{BFDP}\n" + "".join(
                f'protocol ospf v{v // 2} o{v} {{ ipv{v} {{ import all; export none; }}; area 0 {{ interface "eth0" {{ type ptp; bfd yes; }}; {own[v]} }}; }}\n' for v in (4, 6)))
        return path
    conf = f"""\
log syslog all;
router id {router_id};
protocol device {{ scan time 1; }}
protocol ospf v2 {{
  area 0 {{
    interface "eth0" {{ type ptp; hello 2; dead 8; }};
    interface "lo" {{ stub; }};
  }};
}}
"""
    path = os.path.join(tmp, f"bone_{name}.conf")
    with open(path, "w") as f:
        f.write(conf)
    return path


# ---------------------------------------------------------------------------
# 单遍执行
# ---------------------------------------------------------------------------
def subset(src, dst, n):
    """从一份整表里均匀抽 n 条前缀,存成同样格式。返回(整表的全部前缀, 抽中的)。"""
    b, recs, i, total, took = open(src, "rb").read(), [], 0, 0, []
    while i < len(b):
        k = int.from_bytes(b[i:i + 2], "big")
        a, i = b[i + 2:i + 2 + k], i + 2 + k
        k = int.from_bytes(b[i:i + 2], "big")
        l, i = b[i + 2:i + 2 + k], i + 2 + k
        nets, p = [], 0
        while p < len(l):
            q = p + 1 + (l[p] + 7) // 8
            nets.append(l[p:q])
            p = q
        recs.append((a, nets))
        total += len(nets)
    seen = got = 0
    with open(dst, "wb") as f:
        for a, nets in recs:
            keep = []
            for x in nets:
                seen += 1
                if got < seen * n // total:
                    keep.append(x)
                    got += 1
            took += keep
            if keep:
                l = b"".join(keep)
                f.write(len(a).to_bytes(2, "big") + a + len(l).to_bytes(2, "big") + l)
    if got != n:
        die(f"{dst}:抽到 {got} 条,要 {n}")
    return [x for _, nets in recs for x in nets], took


def cpu_ticks(pid):
    return sum(int(x) for x in open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[11:13])


class Heard:
    """在上游那头抓被测发来的 BGP 报文,数各种各几个。只抓带数据的包:被测不往上游发路由,量很小。"""

    def __init__(self, ns, path):
        self.path = path
        self.p = spawn([*ns.pre, "tcpdump", "--immediate-mode", "-Z", "root", "-U", "-n", "-s", "0", "-i", "eth0", "-w", path,
                        "src host 192.0.2.1 and tcp port 179 and (((ip[2:2] - ((ip[0]&0xf)<<2)) - ((tcp[12]&0xf0)>>2)) != 0)"], stderr=subprocess.DEVNULL)
        until("开始抓包", lambda: os.path.exists(path) and os.path.getsize(path) >= 24, 10)

    def count(self):
        """{报文类型: 个数}。按 TCP 序号拼起来再切报文;拼不上就作废。"""
        with open(self.path, "rb") as f:
            b = f.read()
        e = "<" if b[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
        at, flows = 24, {}
        while at + 16 <= len(b):
            n = struct.unpack(e + "I", b[at + 8:at + 12])[0]
            x, at = b[at + 16 + 14:at + 16 + n], at + 16 + n
            ip = (x[0] & 15) * 4
            t = x[ip:struct.unpack("!H", x[2:4])[0]]
            seq = struct.unpack("!I", t[4:8])[0]
            flows.setdefault(t[:4], {})[seq] = t[(t[12] >> 4) * 4:]
        out = {}
        for segs in flows.values():
            data, end = b"", None
            for seq, x in sorted(segs.items()):
                if end is not None and seq > end:
                    die("抓包缺了一段,数不了")
                data += x[max(0, (end or seq) - seq):]
                end = max(end or 0, seq + len(x))
            while len(data) >= 19:
                if data[:16] != b"\xff" * 16:
                    die("抓到的不是 BGP 报文")
                out[data[18]] = out.get(data[18], 0) + 1
                data = data[struct.unpack("!H", data[16:18])[0]:]
        return out


def arrivals(sock, vrp, expect, got, wall):
    """官方拒收的每条(expect),路由和覆盖它的 ROA 各在起进程后多少秒进表;另给 ROA 最后一条的时刻。

    时刻是表里那条的最后修改时间(毫秒)。没查到记 None,不猜。"""
    import datetime
    import ipaddress

    with open(vrp) as f:
        roas = json.load(f)["roas"]
    by = {}
    for x in roas:
        by.setdefault(x["prefix"], set()).add((x["maxLength"], int(str(x["asn"]).removeprefix("AS"))))

    def at(q):
        m = re.search(r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+)", ctl(sock, q, timeout=60))
        return round(datetime.datetime.fromisoformat(m[1]).timestamp() - wall, 3) if m else None

    # 不用 `show route <前缀> max N as 号码` 逐条问:rbird 还不认(CMD-090)。倒一遍表,两种程序都行
    when = {}
    for v in (4, 6):
        for m in re.finditer(r"^(\S+)-(\d+) AS(\d+)\s+\[\S+ (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+)", ctl(sock, f"show route table roa{v}_tab", timeout=300), re.M):
            when[m[1], int(m[2]), int(m[3])] = round(datetime.datetime.fromisoformat(m[4]).timestamp() - wall, 3)
    if len(when) < len(roas) * 0.9:
        die(f"ROA 表只读出 {len(when)} 条,VRP 有 {len(roas)} 条")

    def roa(p, most, asn):
        return when.get((p, most, asn))

    out = []
    for p in sorted(expect):
        n = ipaddress.ip_network(p)
        cover = [(str(s), *y) for k in range(n.prefixlen + 1) for s in [n.supernet(new_prefix=k)] for y in by.get(str(s), ())]
        t = at(f"show route {'filtered ' if p in got else ''}{p} protocol upstream table master{n.version}")
        out.append({"net": p, "refused": p in got, "route_s": t, "roa_s": sorted((v is None, v) for v in (roa(*c) for c in cover))})
    last = {f"v{v}": max(t for k, t in when.items() if (":" in k[0]) == (v == 6)) for v in (4, 6)}
    return {"last_roa_s": last, "routes": out}


def run_one(tmp, namespaces, cg, sock, log, program, is_rbird,
            feed_bin, data_dir, peer_id, inject_py, rtr_py, vrp,
            pre_cpu, official_bird, start, asks=(), roa_first=False, rejected=False, out_dir="", expect=(), refresh=False, roa_delay=0, rival=""):
    """跑一遍完整形状,返回结果。"""
    ns = namespaces
    dut_ns = ns["dut"]
    conf_path = dut_conf(tmp, RTR_PORT, is_rbird)
    if rejected:
        c = open(conf_path).read()
        if c.count("import filter rpki_in;") != 2:
            die("上游通道的写法变了,开不了 import keep filtered")
        with open(conf_path, "w") as f:
            f.write(c.replace("import filter rpki_in;", "import keep filtered; import filter rpki_in;"))
    rtr = Feed([*dut_ns.pre, sys.executable, "-I", rtr_py, str(RTR_PORT), vrp, *([str(roa_delay)] if roa_delay else [])])
    roas = [int(x) for x in rtr.want("ready", 180)[1:]]
    heard = Heard(ns["upstream"], f"{tmp}/heard.pcap") if refresh else None
    others = [rtr]

    # 对端都先起好
    for name, (rid, lo6, _, _) in BONES.items():
        if name == "c" and not FULL:
            continue
        x = ns["bone_" + name]
        x.sh(f"ip addr add {rid}/32 dev lo" + (f"; ip -6 addr add {lo6}/128 dev lo" if FULL else ""))
        others.append(spawn([*x.pre, official_bird, "-f", "-c", bone_conf(tmp, name, rid, None, rid + "/32"), "-s", f"{tmp}/bone_{name}.ctl", "-P", f"{tmp}/bone_{name}.pid"],
                            stdout=open(f"{tmp}/bone_{name}.log", "w"), stderr=subprocess.STDOUT))
        if name == "c":
            continue  # 只跑 OSPF
        state = f"{tmp}/inject_bone_{name}.state"
        with open(state + ".cmd", "w") as f:
            f.write("quiet")  # 灌完就停,不持续改动
        others.append(spawn(["env", "INJECT_IBGP=1", *x.pre, sys.executable, "-I", inject_py, rid, "64500", f"10.0.{3 + (name == 'b')}.1", str(BONE_COUNT), state],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    whole = f"{data_dir}/{peer_id}"
    nets = {v: subset(f"{whole}.{v}", f"{tmp}/refl.{v}", REFL_COUNT[v == 6]) for v in (4, 6)}
    if FULL:
        # 从反射器也有的里挑:上游那份被 RPKI 拒了也还有路由,条数才定得下来
        with open(conf_path, "a") as f:
            f.write(side_conf({v: x[1] for v, x in nets.items()}))
    nets = {v: x[0] for v, x in nets.items()}
    feeds = {"upstream": Feed([*ns["upstream"].pre, feed_bin, "peer", "192.0.2.2:179", "64501", "46", "192.0.2.2", "2001:db8::2", f"file={whole}", "gr=1"])}
    for k, x in ((1, "a"), (2, "b")):
        feeds["reflector_" + x] = Feed([*ns["refl_" + x].pre, feed_bin, "peer", f"10.0.{k}.2:179", "64500", "46", f"10.0.{k}.2", f"2001:db8:{k}::2", f"file={tmp}/refl", "lp=50", "gr=1"])
    want = {n: int(f.want("ready", 120)[1]) for n, f in feeds.items()}
    want.update(backbone_a=BONE_COUNT, backbone_b=BONE_COUNT)

    # 探针地址:均匀抽,取网段里第一个可用地址
    pick = []
    for v, n in ((4, PROBES[0]), (6, PROBES[1])):
        for x in nets[v][::len(nets[v]) // n][:n]:
            a = bytearray(x[1:].ljust(4 if v == 4 else 16, b"\0"))
            a[-1] |= x[0] < (32 if v == 4 else 128)
            pick.append(socket.inet_ntop(socket.AF_INET if v == 4 else socket.AF_INET6, bytes(a)))
    with open(f"{tmp}/probe.txt", "w") as f:
        f.write("\n".join(pick))

    def received(name):
        return sum(int(x) for x in re.findall(r"Import updates:\s+(\d+)", ctl(sock, f"show protocols all {name}", timeout=60)))

    def roa_have():
        return [int(re.search(r"(\d+) of (\d+) routes", ctl(sock, f"show route count table {x}", timeout=60))[2]) for x in ("roa4_tab", "roa6_tab")]

    def launch(prog, args, out):
        try:
            os.unlink(sock)
        except FileNotFoundError:
            pass
        p = spawn(["sh", "-c", cg.enter_cmd(), "sh", *pre_cpu, *dut_ns.pre, prog, "-f", "-c", conf_path, "-s", sock, "-P", f"{tmp}/dut.pid", *args],
                  stdout=open(out, "w"), stderr=subprocess.STDOUT)
        until("控制口出现", lambda: os.path.exists(sock) or p.poll() is not None, 60)
        if p.poll() is not None:
            die("被测启动即退出:" + open(out).read()[-500:])
        return p

    released, rivals, queued = [], [], []

    def recovering():
        return "recovery in progress" in ctl(sock, "show status", timeout=60)

    def fill(p, wait=False):
        """会话建起一个就让它开始灌,与真实对端一样;返回(收完, 内核不再变)的时刻。"""
        if roa_first:
            until("ROA 先收齐", lambda: roa_have() == roas, 300)
        if wait and not recovering():
            die("带 -R 起来,show status 里却没有在恢复")
        todo = dict(feeds)
        end = time.monotonic() + 120
        while todo:
            for n in list(todo):
                if "Established" in ctl(sock, f"show protocols {n}"):
                    todo.pop(n).cmd("announce")
            if time.monotonic() > end:
                die(f"会话没建起:{list(todo)}")
            time.sleep(0.05)
        until("收齐路由", lambda: not [n for n, w in want.items() if received(n) < w], 1800)
        until("ROA 收齐", lambda: roa_have() == roas, 1800)
        recv = time.monotonic()
        if rivals:
            queued.append(cpu_use(p.pid)[2])
            rivals[0].stop()
        if wait:
            # 恢复期里内核条数满着、被测也闲着,与写完了分不开:要等它放开写内核
            until("恢复期结束", lambda: not recovering(), 330)
            released.append(time.monotonic())
        quiet = 15 if wait else 6
        # 内核条数不变,并且被测歇下来了(旧路由留着时条数一开始就是满的,只看条数不够)
        last, still, ticks = kernel_routes(p.pid), time.monotonic(), cpu_ticks(p.pid)
        end = still + 900
        while time.monotonic() - still < quiet:
            if time.monotonic() > end:
                die("内核条数或 CPU 一直静不下来")
            time.sleep(1)
            now, c = kernel_routes(p.pid), cpu_ticks(p.pid)
            if now != last or c - ticks > 8:
                still = time.monotonic()
            last, ticks = now, c
        return recv, still

    def side_count(got):
        return {s: tuple(sum((":" in p) == k for p in got[SIDE[s][0]]) for k in (False, True)) for s in SIDE}

    old, igp, side = None, [], {}
    if start != "empty":
        old = launch(official_bird, [], f"{tmp}/old.log")
        fill(old)
        old_kernel = kernel_routes(old.pid)
        # OSPF 学来的主机路由:iBGP 的下一跳靠它们
        def learnt():
            got = re.findall(r"^(\S+/32)\s", ctl(sock, "show route protocol backbone_ospf table master4", timeout=60), re.M)
            if FULL:
                got += re.findall(r"^(\S+/128)\s", ctl(sock, "show route protocol backbone_ospf6 table master6", timeout=60), re.M)
            return got

        if start == "keep-r":
            # hello 10 秒一个,表小的时候灌完了 OSPF 还没算完
            until("旧进程从 OSPF 学到全部骨干的主机路由", lambda: len(learnt()) >= (6 if FULL else 2), 90)
            time.sleep(3)  # 让内核也写完
            old_kernel = kernel_routes(old.pid)
        igp = learnt()
        side = side_routes(dut_ns) if FULL else {}
        if side and side_count(side) != SIDE_COUNT:
            die(f"旧进程的小表条数 {side_count(side)},该是 {SIDE_COUNT}")
        print(f"  旧进程(官方)跑满,内核 {old_kernel}" + (f",小表 {[len(x) for x in side.values()]}" if side else ""), flush=True)
    probe = spawn([*dut_ns.pre, sys.executable, "-I", os.path.join(HERE, "gapprobe.py"), f"{tmp}/probe.txt"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    snap = []
    for v in (4, 6):
        snap.append(f"{tmp}/before.{v}")
        dut_ns.sh(f"ip -{v} route show table main > {snap[-1]}")
    log_ = Feed([*dut_ns.pre, sys.executable, "-I", os.path.join(HERE, "krtlog.py"), "--list", f"{tmp}/outage.txt", *(["--watch", ",".join(igp)] if igp else []), *(["--side", ",".join(str(x[0]) for x in SIDE.values())] if FULL else []), "--before", *snap])
    log_.want("ready", 120)
    before = cg.available()
    t0 = time.monotonic()
    if old:
        ctl(sock, "graceful restart")
        until("旧进程退出", lambda: old.poll() is not None, 60)
        left = kernel_routes(dut_ns.p.pid)
        print(f"  旧进程退出用了 {time.monotonic() - t0:.1f} 秒,内核还留着 {left}", flush=True)
        if left != old_kernel:
            die("旧路由没有全留下")
        if FULL and side_routes(dut_ns) != side:
            die("小表的旧路由没有全留下")
    sw0 = cg_swap_pages(cg.path)
    extra = []
    if is_rbird:
        with open(f"{tmp}/limits", "w") as f:
            f.write(f"memory-limit = {MEM_LIMIT}M\n" + "".join(x + "\n" for x in LIMITS))
        extra = ["--limits", f"{tmp}/limits"]
    if rival:
        rivals.append(Rival(cg, pre_cpu, rival))
        time.sleep(1)
        rivals[0].begin()
    wall, begun = time.time(), time.monotonic()
    dut = launch(program, extra + (["-R"] if start == "keep-r" else []), log)
    if cg.path.rsplit("/", 1)[1] not in open(f"/proc/{dut.pid}/cgroup").read():
        die("被测不在限内存的组里")
    got = [int(open(f"{cg.path}/{f}").read()) >> 20 for f in ("memory.max", "memory.swap.max")]
    if got != [MEM_LIMIT, SWAP_LIMIT]:
        die(f"内存上限没生效:{got}")
    mon = Monitor(sock, dut.pid, is_rbird, cg.path)
    mon.start()
    peak = Peak(dut.pid, cg.path, begun)
    peak.start()
    rec = Recovery(sock, igp) if start == "keep-r" else None
    if rec:
        rec.start()
    recv, still = fill(dut, start == "keep-r")
    used, top = cpu_use(dut.pid), peak.stop()
    if rec:
        rec.stop()
    if released:
        print(f"  恢复期在 {released[0] - t0:.1f} 秒结束,从这时起才写内核", flush=True)
    mon.stop()
    # 最后一次应答就是给被测的:旧进程也问过一次
    sent = [x for x in rtr.lines if x and x[0] == "sent"][-1:] or die("被测没有向 RTR 服务器要过整表")
    sent = sent[0]
    if float(sent[2]) < roa_delay:
        die(f"RTR 只等了 {sent[2]} 毫秒,设的是 {roa_delay}")
    out = probe.communicate(input="", timeout=60)[0]
    gap = json.loads(out)
    log_.p.stdin.close()
    end = time.monotonic() + 300
    while log_.p.poll() is None and time.monotonic() < end:
        time.sleep(0.5)
    time.sleep(0.5)
    krt = json.loads(" ".join(log_.lines[-1]))
    if krt["lost"] or old and krt["before"] < 0.9 * sum(old_kernel.values()):
        die(f"内核通知收丢了,或动之前的样子没读全:{krt}")
    for x in ("first", "median", "last"):
        krt[x] = round(krt[x] - t0, 2) if krt["touched"] else None
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
        subprocess.run(["gzip", "-c", f"{tmp}/outage.txt"], stdout=open(f"{out_dir}/outage-{'rbird' if is_rbird else 'bird'}-{os.path.basename(tmp)}.txt.gz", "wb"), check=True)
    side_ev = krt.pop("side")
    if FULL:
        after = side_routes(dut_ns)
        full = krt["side_full"] = side_count(after) == SIDE_COUNT
        if not full:
            print(f"  小表条数未通过:{side_count(after)},该是 {SIDE_COUNT}", flush=True)
        if side:
            krt["side"] = side_check(side, after, side_ev, t0)
            for t, x in krt["side"].items():
                print(f"  小表 {t}:起点 {x['start']} 条,停下时 {x['end']} 条;起点里有的撤过 {len(x['withdrawn'])}、写成过别的 {len(x['rewritten'])}、照原样重写 {x['same']}、停下时不一样 {len(x['changed'])};起点没有的 {len(x['extra'])}", flush=True)
                for what in ("withdrawn", "rewritten"):
                    for p, e in list(x[what].items())[:5]:
                        print(f"    {p}({side[t][p]}):{e}", flush=True)
            if start == "keep-r":
                bad = [t for t, x in krt["side"].items() if x["withdrawn"] or x["rewritten"] or x["changed"]]
                krt["side_ok"] = full and not bad
                print(f"  小表接手:{'通过' if krt['side_ok'] else '未通过 ' + str(bad)}", flush=True)
    krt["watch"] = {k: [[round(t - t0, 2), g] for t, g in v] for k, v in krt["watch"].items()}
    if rec:
        krt["recovery"] = {k: round(v - t0, 2) for k, v in sorted(rec.at.items(), key=lambda x: x[1])}
        print(f"  恢复期(秒,从旧进程开始退出算):{krt['recovery']}\n  OSPF 学来的 {len(igp)} 条主机路由在内核里的动静:{krt['watch']}\n"
              f"  起点里有的路由:断过 {krt['outage']},撤了马上补回 {krt['brief']},中途写过别的下一跳 {krt['detour']}", flush=True)
        # 撤了马上补回也算撤;照原样重写的不算。主机路由也在主表里,一起数。官方只作对照
        krt["kept"] = not (krt["pulled"] or krt["moved"]) and krt.get("side_ok", True)
        print(f"  起点里的路由一条不撤、不改写:{'通过' if krt['kept'] else '未通过'};主表 {krt['before']} 条里撤过 {krt['pulled']} {krt['pulled_sample']},写成过别的下一跳 {krt['moved']} {krt['moved_sample']},动过(含照原样重写)的共 {krt['touched']}", flush=True)
        rec.dead["停下时"] = unreachable(sock)
        krt["dead"] = rec.dead
        for w, x in rec.dead.items():
            print(f"  连不上的会话,{w}({len(x)} 条):" + "".join(f"\n    {y}" for y in x), flush=True)
        # 名字和状态不许变,后面的时间、附注会变
        same = [[y.split()[0], y.split()[3]] for y in rec.dead["停下时"]]
        ok = len(same) == 4 and len(rec.dead) == 3 and all([[y.split()[0], y.split()[3]] for y in x] == same for x in rec.dead.values())
        krt["dead_ok"] = ok
        print(f"  连不上的 4 条会话都在、状态没变:{'通过' if ok else '未通过'}", flush=True)
    krt["outage_from"] = [round(x - t0, 2) for x in krt["outage_from"]]
    imports = {n: re.findall(r"Import updates:.*", ctl(sock, f"show protocols all {n}", timeout=60)) for n in want}
    for x in imports["upstream"]:
        n, no, filtered = (int(v) for v in x.split(":")[1].split()[:3])
        if not 0 < no + filtered < n * 0.05:
            die(f"RPKI 拒收比例不像真的:{x}")
    ok = [i for i, x in enumerate(gap["seen"]) if x]  # 从没通过的是被 RPKI 拒掉的
    lost = sorted(gap["gone"][i] for i in ok)
    end_at = [gap["last"][i] or 0 for i in ok]
    result = {
        "program": "rbird" if is_rbird else "bird", "start": start, "wall": {"begun": round(wall, 1), "received": round(wall + recv - begun, 1)},  # 起进程、收齐,本机的钟
        "roa_sent_s": round(float(sent[1]) - t0, 3), "roa_wait_ms": float(sent[2]), "roa_delay_ms": roa_delay,
        "received_s": round(recv - t0, 1), "converge_s": round(still - t0, 1),
        "gap": {"probes": len(ok), "never": len(pick) - len(ok), "broken": sum(x > 0 for x in lost), "median_s": lost[len(lost) // 2], "max_s": lost[-1], "last_back_s": round(max(end_at) - (t0 - gap["t0"]), 1) if any(end_at) else 0,
                "sample_s": round((time.monotonic() - gap["t0"]) / max(1, gap["rounds"]), 2)},
        "krt": krt, "swap_pages": cg_swap_pages(cg.path) - sw0, "kernel": kernel_routes(dut.pid), "want": want, "roas": roas, "imports": imports,
        "peak": top, "cpu_s": [used[0], used[1]], "rival": {"duty": rival, "ran_s": rivals[0].res[0], "waited_s": rivals[0].res[1], "of_s": rivals[0].res[2], "dut_queued_s": queued[0]} if rival else None,
        "rss_mb": round(rss_mb(dut.pid), 1), "cg_mem_mb": cg.memory_current(), "cg_swap_mb": cg.swap_current(),
        "avail_before_mb": before, "avail_after_mb": cg.available(), "mem_events": cg.events().split("\n"),
        "status": ctl(sock, "show protocols", timeout=10).split("\n"), "samples": mon.samples,
    }
    if [x for x in result["status"] if x.startswith(("rtr1", "upstream", "reflector", "backbone_a", "backbone_b")) and "Established" not in x]:
        die("有会话没建起:" + "\n".join(result["status"]))
    if rejected:
        got = [ln.split()[0] for t in ("master4", "master6") for ln in ctl(sock, f"show route filtered protocol upstream table {t}", timeout=300).split("\n") if re.match(r"[0-9a-f.:]+/\d+\s", ln)]
        told = sum(int(re.search(r"(\d+) filtered", x)[1]) for x in re.findall(r"Routes:.*", ctl(sock, "show protocols all upstream", timeout=60)))
        if not got or len(got) != told:
            die(f"被拒的列出 {len(got)} 条,协议里记的是 {told} 条,对不上")
        result["rejected"] = sorted(got)
        if expect:
            result["arrivals"] = arrivals(sock, vrp, expect, set(got), wall)
    for q in asks:
        if q.startswith("sleep "):
            time.sleep(float(q[6:]))
        else:
            print(f"  问 {q}\n" + "\n".join("    " + x for x in ctl(sock, q, timeout=120).split("\n")[:14]), flush=True)
    if heard:
        time.sleep(1.5)  # 最后到的几个别漏在抓包程序手里
        a = heard.count()
        # 反证:这时主动要一次,必须抓得到,否则上面的 0 不作数
        ctl(sock, "reload in upstream", timeout=60)
        time.sleep(1)
        b = heard.count()
        if not a.get(1) or not a.get(4) or b.get(5, 0) <= a.get(5, 0):
            die(f"数不到 ROUTE-REFRESH:收敛后 {a},主动要一次之后 {b}")
        result["refresh"], result["refresh_check"] = a.get(5, 0), b.get(5, 0) - a.get(5, 0)
        heard.p.kill()
    # 内核路由全倒出来,供比两种程序差在哪几条
    for v in (4, 6):
        dut_ns.sh(f"ip -{v} route show table main | sed 's/ expires.*//' | sort > {tmp}/kernel.{v}")
        result[f"kernel_file{v}"] = f"{tmp}/kernel.{v}"
    dut.terminate()
    try:
        dut.wait(timeout=60)
    except subprocess.TimeoutExpired:
        dut.kill()
        dut.wait()
    for x in [*feeds.values(), *others]:
        x.kill()
    return result


# ---------------------------------------------------------------------------
# 拓扑搭建
# ---------------------------------------------------------------------------
def build_topology():
    """创建所有命名空间和 veth 对;返回命名空间字典。"""
    dut = Ns()
    upstream = Ns()
    refl_a = Ns()
    refl_b = Ns()
    bone_a = Ns()
    bone_b = Ns()

    # veth: DUT eth0 <-> upstream eth0
    veth(dut, upstream, "eth0", "eth0", k=1)
    dut.sh("ip addr add 192.0.2.1/30 dev eth0; ip -6 addr add 2001:db8::1/64 dev eth0 nodad")
    upstream.sh("ip addr add 192.0.2.2/30 dev eth0; ip -6 addr add 2001:db8::2/64 dev eth0 nodad")

    # veth: DUT eth1 <-> reflector_a eth0
    veth(dut, refl_a, "eth1", "eth0", k=2)
    dut.sh("ip addr add 10.0.1.1/30 dev eth1; ip -6 addr add 2001:db8:1::1/64 dev eth1 nodad")
    refl_a.sh("ip addr add 10.0.1.2/30 dev eth0; ip -6 addr add 2001:db8:1::2/64 dev eth0 nodad")

    # veth: DUT eth2 <-> reflector_b eth0
    veth(dut, refl_b, "eth2", "eth0", k=3)
    dut.sh("ip addr add 10.0.2.1/30 dev eth2; ip -6 addr add 2001:db8:2::1/64 dev eth2 nodad")
    refl_b.sh("ip addr add 10.0.2.2/30 dev eth0; ip -6 addr add 2001:db8:2::2/64 dev eth0 nodad")

    # veth: DUT eth3 <-> backbone_a eth0
    veth(dut, bone_a, "eth3", "eth0", k=4)
    dut.sh("ip addr add 10.0.3.1/30 dev eth3")
    bone_a.sh("ip addr add 10.0.3.2/30 dev eth0")

    # veth: DUT eth4 <-> backbone_b eth0
    veth(dut, bone_b, "eth4", "eth0", k=5)
    dut.sh("ip addr add 10.0.4.1/30 dev eth4")
    bone_b.sh("ip addr add 10.0.4.2/30 dev eth0")

    more = {}
    if FULL:
        more["bone_c"] = Ns()
        veth(dut, more["bone_c"], "eth5", "eth0", k=6)
        dut.sh("ip addr add 10.0.9.1/30 dev eth5")
        more["bone_c"].sh("ip addr add 10.0.9.2/30 dev eth0")

    # DUT: 不活跃会话的 dummy 地址(无对端命名空间)
    dut.sh("ip link add dummy0 type dummy; ip link set dummy0 up")
    for i in range(5, 9):
        dut.sh(f"ip addr add 10.0.{i}.1/30 dev dummy0")

    return {"dut": dut, "upstream": upstream,
            "refl_a": refl_a, "refl_b": refl_b,
            "bone_a": bone_a, "bone_b": bone_b, **more}


def main():
    global FULL, SIDE_FIXED, LIMITS, MEM_LIMIT, SWAP_LIMIT, BALLAST_MB, WO_BALLAST_MB, COLD_MB, REFL_COUNT, BONE_COUNT
    p = argparse.ArgumentParser(description="压力级别实测 v2(完整拓扑)")
    p.add_argument("feed", help="mrt_feed 二进制路径")
    p.add_argument("data", help="MRT 数据目录")
    p.add_argument("rbird", help="rbird 二进制路径")
    p.add_argument("bird", help="official bird 二进制路径")
    p.add_argument("--peer", default="81", help="MRT 对端编号")
    p.add_argument("--rounds", type=int, default=3)
    p.add_argument("--out", default="", help="结果输出目录")
    p.add_argument("--vrp", required=True, help="mrt_feed 写出的 vrp 文件")
    p.add_argument("--rtr-server", default=os.path.join(HERE, "rtr_static.py"),
                    help="rtr_static.py 路径")
    p.add_argument("--only", choices=["rbird", "bird"], help="只跑一种程序")
    p.add_argument("--rejected", action="store_true", help="上游通道开 import keep filtered,逐条列出被拒的前缀并比对;占内存会变,只用来查内容")
    p.add_argument("--no-scan", action="store_true", help="常访问旁路只写一遍,不再循环扫:只查内容的场次用,免得压宿主的内存带宽;性能数不作数")
    p.add_argument("--refresh", action="store_true", help="在上游那头数被测发来几个 ROUTE-REFRESH")
    p.add_argument("--expect", help="官方那场的 bird-N.json:逐条列出它拒收的路由和对应 ROA 各在什么时刻进表。要配 --rejected")
    p.add_argument("--full-shape", action="store_true", help="骨干 v2、v3 各 3 个邻居,都开 BFD,hello 10、dead 40;每族另加两张小表")
    p.add_argument("--shape", default="", metavar="键=数,…", help="规格:mem、swap 内存和换页上限,hot、once、cold 常访问、写过一次、已换出的旁路(都是 MB),refl4、refl6 每个反射器的条数,bone 每个骨干的条数")
    p.add_argument("--rival", default="", metavar="忙,歇", help="在被测绑的那个核上放一个空转程序,忙几毫秒、歇几毫秒,从起进程前 1 秒到收齐为止;与被测同组、同权重")
    p.add_argument("--limit", action="append", default=[], help="另写进 rbird.limits 的一行,可多次,如 'kernel-share = 100%%'")
    p.add_argument("--side-a", default="%d,%d" % SIDE_COUNT["a"], metavar="v4,v6", help="配 --full-shape:按前缀清单挑的那对小表各几条")
    p.add_argument("--side-fixed", default="%d,%d" % SIDE_FIXED, metavar="v4,v6", help="上面那对里有几条是直接写进小表的静态路由")
    p.add_argument("--side-b", default="%d,%d" % SIDE_COUNT["b"], metavar="v4,v6", help="配 --full-shape:带默认路由的那对小表各几条,默认路由算一条")
    p.add_argument("--roa-delay", type=float, default=0, metavar="毫秒", help="RTR 服务器收到查询后先等这么久才发 ROA,相当于全部路由都提早到")
    p.add_argument("--roa-first", action="store_true", help="等 ROA 收齐再让对端开始灌;不加就是真实启动时的抢跑")
    p.add_argument("--ask", action="append", default=[], help="写满之后对被测问的命令,可多次;sleep N 表示等")
    p.add_argument("--start", choices=["empty", "keep", "keep-r"], default="empty")
    p.add_argument("--inject", default=os.path.join(HERE, "..", "cases", "load", "inject.py"),
                    help="inject.py 路径")
    a = p.parse_args()
    import onelock
    onelock.need()

    # 路径规范化
    FULL, LIMITS = a.full_shape, a.limit
    shape = dict(zip(SHAPE, (MEM_LIMIT, SWAP_LIMIT, BALLAST_MB, WO_BALLAST_MB, COLD_MB, *REFL_COUNT, BONE_COUNT)))
    for x in filter(None, a.shape.split(",")):
        k, _, n = x.partition("=")
        if k not in shape or not n.isdecimal():
            die(f"--shape 里的 {x} 不认识")
        shape[k] = int(n)
    MEM_LIMIT, SWAP_LIMIT, BALLAST_MB, WO_BALLAST_MB, COLD_MB, r4, r6, BONE_COUNT = shape.values()
    REFL_COUNT = (r4, r6)
    if a.rival and not re.fullmatch(r"\d+,\d+", a.rival):
        die("--rival 要写成 忙,歇 两个毫秒数")
    print("规格:" + ",".join(f"{k}={n}" for k, n in shape.items()) + (f";抢核 {a.rival} 毫秒" if a.rival else ""), flush=True)
    for s, x in (("a", a.side_a), ("b", a.side_b), ("fixed", a.side_fixed)):
        if not re.fullmatch(r"\d+,\d+", x):
            die(f"--side-{s} 要写成 v4,v6 两个数")
        if s == "fixed":
            SIDE_FIXED = tuple(int(y) for y in x.split(","))
        else:
            SIDE_COUNT[s] = tuple(int(y) for y in x.split(","))
    a.rtr_server = os.path.abspath(a.rtr_server)
    a.inject = os.path.abspath(a.inject)
    a.vrp = os.path.abspath(a.vrp)

    if not os.path.exists(a.vrp):
        die(f"ROA 数据库不存在: {a.vrp}")
    if not os.path.exists(a.rtr_server):
        die(f"rtr_static.py 不存在: {a.rtr_server}")
    if not os.path.exists(a.inject):
        die(f"inject.py 不存在: {a.inject}")

    # 换页区与 swappiness 是整机的:拿到锁之后才动,退出时(包括作废、被 TERM)还原
    old = open("/proc/sys/vm/swappiness").read().strip()
    had = SWAPFILE in open("/proc/swaps").read()
    group = f"/sys/fs/cgroup/pressure2-{os.getpid()}"

    def restore():
        if os.path.isdir(group):
            with open(group + "/cgroup.kill", "w") as f:
                f.write("1")
            for _ in range(100):
                if not open(group + "/cgroup.procs").read().strip():
                    break
                time.sleep(0.1)
        if not had:
            subprocess.run(["swapoff", SWAPFILE], capture_output=True)
        with open("/proc/sys/vm/swappiness", "w") as f:
            f.write(old)
        try:
            os.rmdir(group)
        except OSError:
            pass
    atexit.register(restore)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(3))
    setup_swap(SWAP_LIMIT + 512)

    # CPU 亲和
    cores = sorted(os.sched_getaffinity(0))
    if len(cores) < 2:
        die("至少需要 2 个核")
    pre_cpu = ["taskset", "-c", str(cores[0])]
    os.sched_setaffinity(0, cores[1:])

    # cgroup
    cg_name = f"pressure2-{os.getpid()}"
    cg = Cgroup(cg_name, MEM_LIMIT, SWAP_LIMIT, SWAPPINESS)

    # 拓扑
    print("拓扑每遍重建:DUT + upstream + 2 reflector + 2 backbone + 4 inactive(dummy)", flush=True)

    # 旁路进程(在 cgroup 里)
    # 活跃旁路:循环访问
    active_code = f"""
import mmap, time, os
size = {BALLAST_MB} * 1024 * 1024
m = mmap.mmap(-1, size)
for i in range(0, size, 1 << 20):
    m.write(b'\\x42' * (1 << 20))
os.write(1, b'ready\\n')
if {a.no_scan}:
    time.sleep(1e9)
while True:
    for i in range(0, size, 4096):
        _ = m[i]
    time.sleep({SCAN_EVERY})
"""
    # 一次写入旁路:写过就不碰;冷旁路:写完主动换出去(MADV_PAGEOUT),在用的机器上换页区里本来就有一批
    cold_code = """
import mmap, os, sys, time
n, out = int(sys.argv[1]) << 20, sys.argv[2] == "out"
m = mmap.mmap(-1, n)
for i in range(0, n, 1 << 20):
    m.write(os.urandom(4096) * 256)
    if out and i % (64 << 20) == 0:
        m.madvise(21)
if out:
    m.madvise(21)
os.write(1, b"ready\\n")
time.sleep(1e9)
"""
    idle = []
    for size, how in ((COLD_MB, "out"), (WO_BALLAST_MB, "in")):
        x = spawn(["sh", "-c", cg.enter_cmd(), "sh", sys.executable, "-c", cold_code, str(size), how], stdout=subprocess.PIPE)
        if not x.stdout.readline():
            die("旁路没起来")
        idle.append(x)
        if how == "out":
            # 换出去的页还留在 swap cache 里占着额度:收掉
            for _ in range(20):
                if cg.memory_current() < 60:
                    break
                try:
                    with open(f"{cg.path}/memory.reclaim", "w") as f:
                        f.write(f"{cg.memory_current()}M")
                except OSError:
                    time.sleep(0.2)
    active_ballast = spawn(
        ["sh", "-c", cg.enter_cmd(), "sh", sys.executable, "-c", active_code],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    active_ballast.stdout.readline()
    print(f"活跃旁路已启动 ({BALLAST_MB} MB)", flush=True)

    print(f"旁路就绪:常访问 {BALLAST_MB}、写过一次 {WO_BALLAST_MB}、已换出 {COLD_MB} MB;组内 {cg.memory_current()} MB,换页区 {cg.swap_current()} MB,可用 {cg.available()} MB", flush=True)
    if cg.available() < MEM_LIMIT - BALLAST_MB - WO_BALLAST_MB - 150:
        die("旁路占得比设定的多")
    if cg.swap_current() < COLD_MB * 0.9:
        die("冷内存没换出去")

    tmp = tempfile.mkdtemp(prefix="pressure2-")
    expect = set(json.load(open(a.expect))["rejected"]) if a.expect else set()
    results, kept = [], {}

    # 交替跑
    schedule = []
    for i in range(a.rounds):
        schedule += [x for x in (("rbird", a.rbird, True), ("bird", a.bird, False)) if a.only in (None, x[0])]

    for idx, (name, program, is_rbird) in enumerate(schedule):
        rnd = idx // (1 if a.only else 2) + 1
        print(f"\n=== 第 {rnd} 遍 {name} ===", flush=True)

        sock = os.path.join(tmp, f"dut-{idx}.ctl")
        log_file = os.path.join(tmp, f"dut-{idx}.log")

        ns = build_topology()
        one = tempfile.mkdtemp(prefix=f"{idx}-", dir=tmp)
        r = run_one(one, ns, cg, sock, log_file, program, is_rbird, a.feed, a.data, a.peer, a.inject, a.rtr_server, a.vrp, pre_cpu, a.bird, a.start, a.ask, a.roa_first, a.rejected, a.out, expect, a.refresh, a.roa_delay, a.rival)
        for x in ns.values():
            x.kill()
        r["round"] = rnd
        # 扫得慢了,这块内存要是被换出去,被测能用的就比设定的多
        with open(f"/proc/{active_ballast.pid}/status") as f:
            r["ballast_out_mb"] = int(re.search(r"VmSwap:\s+(\d+)", f.read())[1]) >> 10
        print(f"  常访问旁路被换出去 {r['ballast_out_mb']} MB(共 {BALLAST_MB})", flush=True)
        if not a.no_scan and r["ballast_out_mb"] > BALLAST_MB * 0.05:
            die("常访问旁路被换出去了,这一遍的内存压力不对")
        for v in (4, 6):
            now = set(open(r.pop(f"kernel_file{v}")))
            os.unlink(f"{one}/kernel.{v}")
            if is_rbird:
                kept[v] = now
            elif v in kept:
                more, less = sorted(kept[v] - now), sorted(now - kept[v])
                r[f"diff{v}"] = {"only_rbird": len(more), "only_bird": len(less), "sample": more[:5] + less[:5]}
                print(f"  内核 v{v} 逐条比:只有 rbird 有 {len(more)} 条,只有官方有 {len(less)} 条 {more[:3]} {less[:3]}", flush=True)
        results.append({k: v for k, v in r.items() if k != "samples"})
        print(f"  收完 {r['received_s']} 秒,写满内核 {r['converge_s']} 秒,内核 {r['kernel']},RSS {r['rss_mb']} MB,换页 {r['swap_pages']} 页\n"
              f"  组内 {r['cg_mem_mb']} MB,换页区 {r['cg_swap_mb']} MB,可用 {r['avail_before_mb']} → {r['avail_after_mb']} MB\n  抽样空窗 {r['gap']}\n  内核通知 {r['krt']}", flush=True)
        print(f"  内存峰值(MB):常驻加换出 {r['peak']['held']}、常驻 {r['peak']['hwm']}、整组 {r['peak']['cg_mb']};到写满为止用掉 CPU 用户态 {r['cpu_s'][0]}、内核态 {r['cpu_s'][1]} 秒", flush=True)
        if r["rival"]:
            v = r["rival"]
            print(f"  抢核({v['duty']} 毫秒):到收齐为止 {v['of_s']} 秒里占了 {v['ran_s']} 秒,自己排队 {v['waited_s']} 秒;被测各线程排队等核共 {v['dut_queued_s']} 秒", flush=True)
        print(f"  RTR 第一份数据在 {r['roa_sent_s']} 秒发出,收到查询后等了 {r['roa_wait_ms']} 毫秒(设 {a.roa_delay:g})", flush=True)
        if a.refresh:
            print(f"  上游收到 ROUTE-REFRESH {r['refresh']} 个(主动要一次时抓到 {r['refresh_check']} 个)", flush=True)
        if a.rejected:
            print(f"  被拒 {len(r['rejected'])} 条", flush=True)
            if expect:
                v = r["arrivals"]
                print(f"  ROA 最后一条进表 {v['last_roa_s']} 秒;比官方少拒 {sorted(expect - set(r['rejected']))},多拒 {sorted(set(r['rejected']) - expect)}", flush=True)
                for x in v["routes"]:
                    if not x["refused"]:
                        print(f"    漏判 {x['net']}:路由 {x['route_s']} 秒,覆盖它的 ROA {[y[1] for y in x['roa_s']]} 秒", flush=True)
                gap = sorted((x["route_s"] - x["roa_s"][0][1], x["net"]) for x in v["routes"] if x["route_s"] is not None and x["roa_s"] and x["roa_s"][0][1] is not None)
                print(f"  两个时刻都有的 {len(gap)} 条,路由比 ROA 晚到最少的:{[(round(g, 3), n) for g, n in gap[:5]]}", flush=True)
            if is_rbird:
                refused = set(r["rejected"])
            elif not a.only:
                now = set(r["rejected"])
                print(f"  被拒逐条比:只有 rbird 拒 {sorted(refused - now)},只有官方拒 {sorted(now - refused)}", flush=True)
        if a.out:
            os.makedirs(a.out, exist_ok=True)
            with open(os.path.join(a.out, f"{name}-{rnd}.json"), "w") as f:
                json.dump(r, f, ensure_ascii=False, indent=1)
        time.sleep(5)

    if a.only:
        for r in results:
            rej = f",被拒 {len(r['rejected'])} 条" if "rejected" in r else ""
            print(f"{a.only} 第 {r['round']} 遍:内核 {r['kernel']},上游 {[x.split(':')[1].split() for x in r['imports']['upstream']]}{rej}", flush=True)
        if a.rejected and len(results) > 1:
            sets = [set(r["rejected"]) for r in results]
            if len({frozenset(s) for s in sets}) == 1:
                print(f"被拒前缀 {len(sets[0])} 条,{len(results)} 遍完全一致", flush=True)
            else:
                sizes = [len(s) for s in sets]
                union = set().union(*sets)
                common = set.intersection(*sets)
                print(f"被拒前缀各遍数量 {sizes},并集 {len(union)},交集 {len(common)}", flush=True)
                for i, s in enumerate(sets):
                    diff = sorted(s - common)
                    if diff:
                        print(f"  第 {i+1} 遍多出 {len(diff)} 条:{diff[:8]}", flush=True)
        for x in (active_ballast, *idle):
            x.kill()
            x.wait()
        cg.cleanup()
        print("完毕", flush=True)
        return

    mid = lambda n, f: sorted(f(r) for r in results if r["program"] == n)[a.rounds // 2]
    print(f"\n=== 汇总({a.start}) ===")
    for what, f in (("写满内核 秒", lambda r: r["converge_s"]), ("空窗中位 秒", lambda r: r["gap"]["median_s"]), ("空窗最长 秒", lambda r: r["gap"]["max_s"]), ("最后一个恢复 秒", lambda r: r["gap"]["last_back_s"])):
        print(f"{what}:rbird {mid('rbird', f)},官方 {mid('bird', f)}", flush=True)
    if FULL and a.start != "empty":
        print("小表(全表写在内核主表,小表各在自己的表):")
        for t, _, _ in SIDE.values():
            row = [f"{r['program']} 第 {r['round']} 遍 撤 {len(x['withdrawn'])} 改 {len(x['rewritten'])} 照原样重写 {x['same']}" for r in results for x in [r["krt"]["side"][t]]]
            print(f"  表 {t}:" + ";".join(row), flush=True)
    k = mid("rbird", lambda r: r["converge_s"]) / mid("bird", lambda r: r["converge_s"])
    print(f"写满内核是官方的 {k:.2f} 倍(门槛 1.5):{'通过' if k <= 1.5 else '未通过'}", flush=True)

    if a.out:
        with open(os.path.join(a.out, "summary.json"), "w") as f:
            json.dump(results, f, ensure_ascii=False, indent=1)

    # 清理
    active_ballast.kill()
    active_ballast.wait()
    for x in idle:
        x.kill()
        x.wait()
    cg.cleanup()
    print("完毕", flush=True)


if __name__ == "__main__":
    main()
