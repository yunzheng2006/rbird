#!/usr/bin/env python3
"""首台换装实测:完整会话形状、限内存单核、先有一批冷内存在换页区,量写满内核要多久、业务断多久。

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
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
MEM_LIMIT = 1968     # MB
SWAP_LIMIT = 5632    # MB
BALLAST_MB = 362     # 活跃旁路
WO_BALLAST_MB = 640  # 一次写入旁路
SWAPPINESS = 60
RTR_PORT = 8323      # RTR 服务端口
REFL_COUNT = (196700, 75000)  # 每个反射器的 v4、v6 条数
BONE_COUNT = 13               # 每个骨干的条数
COLD_MB = 1400                # 事先换出去的旁路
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


def veth(a, b, an, bn, k=1):
    mac = lambda i: f"02:00:00:00:{k:02x}:{i:02x}"
    a.sh(f"ip link add {an} address {mac(1)} type veth peer name {bn} address {mac(2)} netns {b.p.pid}")
    a.sh(f"ip link set {an} up")
    b.sh(f"ip link set {bn} up")


def setup_swap(size_mb):
    swapfile = "/root/lab/swap"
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
def dut_conf(tmp, rtr_port, is_rbird):
    """生成被测程序的 bird.conf;返回路径。"""
    log_path = os.path.join(tmp, "dut.log")
    # 对 Bird 官方: rpki 和 roa 表语法相同;对 rbird: 也支持
    conf = f"""\
log "{log_path}" all;
router id 192.0.2.1;
timeformat base iso long;
timeformat log iso long;

roa4 table roa4_tab;
roa6 table roa6_tab;

protocol device {{ scan time 10; }}
protocol kernel k4 {{ graceful restart; ipv4 {{ export all; }}; }}
protocol kernel k6 {{ graceful restart; ipv6 {{ export all; }}; }}

# OSPF: 骨干邻居的下一跳解析
protocol ospf v2 backbone_ospf {{
  area 0 {{
    interface "eth3" {{ type ptp; hello 2; dead 8; }};
    interface "eth4" {{ type ptp; hello 2; dead 8; }};
  }};
}}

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
    """从一份整表里均匀抽 n 条前缀,存成同样格式。"""
    b, recs, i, total = open(src, "rb").read(), [], 0, 0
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
            if keep:
                l = b"".join(keep)
                f.write(len(a).to_bytes(2, "big") + a + len(l).to_bytes(2, "big") + l)
    if got != n:
        die(f"{dst}:抽到 {got} 条,要 {n}")
    return [x for _, nets in recs for x in nets]


def cpu_ticks(pid):
    return sum(int(x) for x in open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[11:13])


def run_one(tmp, namespaces, cg, sock, log, program, is_rbird,
            feed_bin, data_dir, peer_id, inject_py, rtr_py, vrp,
            pre_cpu, official_bird, start, asks=(), roa_first=False, rejected=False, out_dir=""):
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
    rtr = Feed([*dut_ns.pre, sys.executable, "-I", rtr_py, str(RTR_PORT), vrp])
    roas = [int(x) for x in rtr.want("ready", 180)[1:]]
    others = [rtr]

    # 对端都先起好
    for name, rid in (("a", "10.255.0.1"), ("b", "10.255.0.2")):
        x = ns["bone_" + name]
        x.sh(f"ip addr add {rid}/32 dev lo")
        others.append(spawn([*x.pre, official_bird, "-f", "-c", bone_conf(tmp, name, rid, None, rid + "/32"), "-s", f"{tmp}/bone_{name}.ctl", "-P", f"{tmp}/bone_{name}.pid"],
                            stdout=open(f"{tmp}/bone_{name}.log", "w"), stderr=subprocess.STDOUT))
        state = f"{tmp}/inject_bone_{name}.state"
        with open(state + ".cmd", "w") as f:
            f.write("quiet")  # 灌完就停,不持续改动
        others.append(spawn(["env", "INJECT_IBGP=1", *x.pre, sys.executable, "-I", inject_py, rid, "64500", f"10.0.{3 + (name == 'b')}.1", str(BONE_COUNT), state],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    whole = f"{data_dir}/{peer_id}"
    nets = {v: subset(f"{whole}.{v}", f"{tmp}/refl.{v}", REFL_COUNT[v == 6]) for v in (4, 6)}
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

    def fill(p):
        """会话建起一个就让它开始灌,与真实对端一样;返回(收完, 内核不再变)的时刻。"""
        if roa_first:
            until("ROA 先收齐", lambda: roa_have() == roas, 300)
        todo = dict(feeds)
        end = time.monotonic() + 120
        while todo:
            for n in list(todo):
                if "Established" in ctl(sock, f"show protocols {n}"):
                    todo.pop(n).cmd("announce")
            if time.monotonic() > end:
                die(f"会话没建起:{list(todo)}")
            time.sleep(0.05)
        until("收齐路由", lambda: all(received(n) >= w for n, w in want.items()), 1800)
        until("ROA 收齐", lambda: roa_have() == roas, 1800)
        recv = time.monotonic()
        # 内核条数不变,并且被测歇下来了(旧路由留着时条数一开始就是满的,只看条数不够)
        last, still, ticks = kernel_routes(p.pid), time.monotonic(), cpu_ticks(p.pid)
        end = still + 900
        while time.monotonic() - still < 6:
            if time.monotonic() > end:
                die("内核条数或 CPU 一直静不下来")
            time.sleep(1)
            now, c = kernel_routes(p.pid), cpu_ticks(p.pid)
            if now != last or c - ticks > 8:
                still = time.monotonic()
            last, ticks = now, c
        return recv, still

    old = None
    if start != "empty":
        old = launch(official_bird, [], f"{tmp}/old.log")
        fill(old)
        old_kernel = kernel_routes(old.pid)
        print(f"  旧进程(官方)跑满,内核 {old_kernel}", flush=True)
    probe = spawn([*dut_ns.pre, sys.executable, "-I", os.path.join(HERE, "gapprobe.py"), f"{tmp}/probe.txt"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    snap = []
    for v in (4, 6):
        snap.append(f"{tmp}/before.{v}")
        dut_ns.sh(f"ip -{v} route show table main > {snap[-1]}")
    log_ = Feed([*dut_ns.pre, sys.executable, "-I", os.path.join(HERE, "krtlog.py"), "--list", f"{tmp}/outage.txt", "--before", *snap])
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
    sw0 = cg_swap_pages(cg.path)
    extra = []
    if is_rbird:
        with open(f"{tmp}/limits", "w") as f:
            f.write(f"memory-limit = {MEM_LIMIT}M\n")
        extra = ["--limits", f"{tmp}/limits"]
    dut = launch(program, extra + (["-R"] if start == "keep-r" else []), log)
    if cg.path.rsplit("/", 1)[1] not in open(f"/proc/{dut.pid}/cgroup").read():
        die("被测不在限内存的组里")
    got = [int(open(f"{cg.path}/{f}").read()) >> 20 for f in ("memory.max", "memory.swap.max")]
    if got != [MEM_LIMIT, SWAP_LIMIT]:
        die(f"内存上限没生效:{got}")
    mon = Monitor(sock, dut.pid, is_rbird, cg.path)
    mon.start()
    recv, still = fill(dut)
    mon.stop()
    out = probe.communicate(input="", timeout=60)[0]
    gap = json.loads(out)
    log_.p.stdin.close()
    end = time.monotonic() + 300
    while log_.p.poll() is None and time.monotonic() < end:
        time.sleep(0.5)
    time.sleep(0.5)
    krt = json.loads(" ".join(log_.lines[-1]))
    if krt["lost"] or krt["before"] < (1000000 if old else 0):
        die(f"内核通知收丢了,或动之前的样子没读全:{krt}")
    for x in ("first", "median", "last"):
        krt[x] = round(krt[x] - t0, 2) if krt["touched"] else None
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
        subprocess.run(["gzip", "-c", f"{tmp}/outage.txt"], stdout=open(f"{out_dir}/outage-{'rbird' if is_rbird else 'bird'}-{os.path.basename(tmp)}.txt.gz", "wb"), check=True)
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
        "program": "rbird" if is_rbird else "bird", "start": start,
        "received_s": round(recv - t0, 1), "converge_s": round(still - t0, 1),
        "gap": {"probes": len(ok), "never": len(pick) - len(ok), "broken": sum(x > 0 for x in lost), "median_s": lost[len(lost) // 2], "max_s": lost[-1], "last_back_s": round(max(end_at) - (t0 - gap["t0"]), 1) if any(end_at) else 0,
                "sample_s": round((time.monotonic() - gap["t0"]) / max(1, gap["rounds"]), 2)},
        "krt": krt, "swap_pages": cg_swap_pages(cg.path) - sw0, "kernel": kernel_routes(dut.pid), "want": want, "roas": roas, "imports": imports,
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
    for q in asks:
        if q.startswith("sleep "):
            time.sleep(float(q[6:]))
        else:
            print(f"  问 {q}\n" + "\n".join("    " + x for x in ctl(sock, q, timeout=120).split("\n")[:14]), flush=True)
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

    # DUT: 不活跃会话的 dummy 地址(无对端命名空间)
    dut.sh("ip link add dummy0 type dummy; ip link set dummy0 up")
    for i in range(5, 9):
        dut.sh(f"ip addr add 10.0.{i}.1/30 dev dummy0")

    return {"dut": dut, "upstream": upstream,
            "refl_a": refl_a, "refl_b": refl_b,
            "bone_a": bone_a, "bone_b": bone_b}


def main():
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
    p.add_argument("--roa-first", action="store_true", help="等 ROA 收齐再让对端开始灌;不加就是真实启动时的抢跑")
    p.add_argument("--ask", action="append", default=[], help="写满之后对被测问的命令,可多次;sleep N 表示等")
    p.add_argument("--start", choices=["empty", "keep", "keep-r"], default="empty")
    p.add_argument("--inject", default=os.path.join(HERE, "..", "cases", "load", "inject.py"),
                    help="inject.py 路径")
    a = p.parse_args()
    import onelock
    onelock.need()

    # 路径规范化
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
    had = "/root/lab/swap" in open("/proc/swaps").read()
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
            subprocess.run(["swapoff", "/root/lab/swap"], capture_output=True)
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
while True:
    for i in range(0, size, 4096):
        _ = m[i]
    time.sleep(0.05)
"""
    # 一次写入旁路:写过就不碰;冷旁路:写完主动换出去(MADV_PAGEOUT),首台换页区里本来就有这么多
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
        r = run_one(one, ns, cg, sock, log_file, program, is_rbird, a.feed, a.data, a.peer, a.inject, a.rtr_server, a.vrp, pre_cpu, a.bird, a.start, a.ask, a.roa_first, a.rejected, a.out)
        for x in ns.values():
            x.kill()
        r["round"] = rnd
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
        if a.rejected:
            print(f"  被拒 {len(r['rejected'])} 条", flush=True)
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
            if all(s == sets[0] for s in sets[1:]):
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
