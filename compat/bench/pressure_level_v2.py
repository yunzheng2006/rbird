#!/usr/bin/env python3
"""压力级别实测 v2:完整拓扑(首台实际条件)。

  pressure_level_v2.py <mrt_feed> <数据目录> <rbird> <bird> [选项]
    --peer 81          MRT 对端编号(默认 81)
    --rounds 3         每种程序跑几遍(默认 3)
    --out 目录          结果 JSON 输出
    --roa-json 路径     ROA 数据库 JSON(供 rtr_server.py)
    --rtr-server 路径   rtr_server.py 脚本路径
    --inject 路径       inject.py 脚本路径

拓扑(首台真实条件):
  1 upstream eBGP  — mrt_feed 灌全表(v4 ~1.1M / v6 ~264K)
  2 reflector iBGP — inject.py(各 ~197K v4;仅 IPv4,见下)
  2 backbone iBGP  — inject.py(各 13 条,下一跳经 OSPF 解析)
  4 inactive BGP   — 有配置、无对端、持续重连
  RPKI             — rtr_server.py(RTR 协议,~1M 条 ROA)

  cgroup: memory.max=1968M, memory.swap.max=5632M, 单核 taskset
  旁路: 362 MB 活跃(循环访问) + 790 MB 一次写入(分配后不再碰)
  swappiness: 60

已知偏差:
  - 反射器仅 IPv4(inject.py 无 v6 支持),少约 150K 条 v6 adj-rib 条目,≈2% 内存。
  - 反射器前缀顺序生成与上游部分重叠(实际是随机子集);属性因 nexthop 不同而不共用。
"""
import argparse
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
WO_BALLAST_MB = 790  # 一次写入旁路
SWAPPINESS = 60
RTR_PORT = 8323      # RTR 服务端口
REFL_COUNT = 196700  # 每反射器 IPv4 路由数
BONE_COUNT = 13      # 每骨干路由数

libc = ctypes.CDLL(None)


def spawn(c, **kw):
    return subprocess.Popen(c, preexec_fn=lambda: libc.prctl(1, signal.SIGKILL), **kw)


def until(what, f, t=300):
    end = time.monotonic() + t
    while not f():
        if time.monotonic() > end:
            sys.exit(f"等不到:{what}")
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
        r = subprocess.run([*self.pre, "sh", "-ec", c], capture_output=True, text=True, timeout=60)
        if r.returncode:
            sys.exit(f"命名空间命令失败:{c}\n{r.stderr}")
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
        with open(f"{self.path}/cgroup.subtree_control", "w") as f:
            f.write("+memory")

    def enter_cmd(self):
        return f'echo $$ > {self.path}/cgroup.procs; exec "$@"'

    def memory_current(self):
        return int(open(f"{self.path}/memory.current").read()) >> 20

    def swap_current(self):
        try:
            return int(open(f"{self.path}/memory.swap.current").read()) >> 20
        except (FileNotFoundError, ValueError):
            return 0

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
                    raise SystemExit(f"mrt_feed: 等不到 {word}")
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
            sys.exit(f"无法开启换页区 {swapfile}: {r.stderr.strip()}")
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
protocol kernel k4 {{ ipv4 {{ export all; }}; }}
protocol kernel k6 {{ ipv6 {{ export all; }}; }}

# OSPF: 骨干邻居的下一跳解析
protocol ospf v2 backbone_ospf {{
  area 0 {{
    interface "eth3" {{ type pointtopoint; hello 2; dead 8; }};
    interface "eth4" {{ type pointtopoint; hello 2; dead 8; }};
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
  passive;
  connect delay time 1;
  hold time 90;
  ipv4 {{ import filter refl_in; export none; }};
}}

# 反射器乙 iBGP
protocol bgp reflector_b {{
  local 10.0.2.1 as 64500;
  neighbor 10.0.2.2 as 64500;
  passive;
  connect delay time 1;
  hold time 90;
  ipv4 {{ import filter refl_in; export none; }};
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
    interface "eth0" {{ type pointtopoint; hello 2; dead 8; }};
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
def run_one(tmp, namespaces, cg, sock, log, program, is_rbird,
            feed_bin, data_dir, peer_id, inject_py, rtr_py, roa_json,
            pre_cpu, official_bird):
    """跑一遍完整拓扑。返回 dict 或 None。"""
    dut_ns = namespaces["dut"]
    upstream_ns = namespaces["upstream"]
    refl_a_ns = namespaces["refl_a"]
    refl_b_ns = namespaces["refl_b"]
    bone_a_ns = namespaces["bone_a"]
    bone_b_ns = namespaces["bone_b"]

    extra = []
    if is_rbird:
        lim = os.path.join(tmp, "limits")
        with open(lim, "w") as f:
            f.write(f"memory-limit = {MEM_LIMIT}M\n")
        extra = ["--limits", lim]

    # 清理旧控制口
    for f_old in [sock]:
        try:
            os.unlink(f_old)
        except FileNotFoundError:
            pass

    # 生成配置
    conf_path = dut_conf(tmp, RTR_PORT, is_rbird)

    # 启动 RTR 服务(在 DUT 命名空间的 loopback 上)
    rtr_log = os.path.join(tmp, "rtr.log")
    rtr_proc = spawn(
        [*dut_ns.pre, sys.executable, "-I", rtr_py,
         str(RTR_PORT), roa_json, "1", rtr_log],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1)
    if rtr_proc.poll() is not None:
        sys.exit("RTR 服务启动失败")
    print("  RTR 服务已启动", flush=True)

    # 启动骨干 Bird OSPF(各骨干命名空间)
    bone_procs = []
    for name, ns, rid, lo_ip in [("a", bone_a_ns, "10.255.0.1", "10.255.0.1/32"),
                                   ("b", bone_b_ns, "10.255.0.2", "10.255.0.2/32")]:
        # 配置 loopback
        ns.sh(f"ip addr add {lo_ip} dev lo")
        bone_sock = os.path.join(tmp, f"bone_{name}.ctl")
        bone_pid_file = os.path.join(tmp, f"bone_{name}.pid")
        bone_log = os.path.join(tmp, f"bone_{name}.log")
        bc = bone_conf(tmp, name, rid, None, lo_ip)
        bp = spawn(
            [*ns.pre, official_bird,
             "-f", "-c", bc, "-s", bone_sock, "-P", bone_pid_file],
            stdout=open(bone_log, "w"), stderr=subprocess.STDOUT)
        bone_procs.append(bp)
    # 注意:上面对 official bird 路径的引用不对,会在 main 里修正

    # 在 cgroup 里、单核上启动被测
    dut = spawn(
        ["sh", "-c", cg.enter_cmd(), "sh",
         *pre_cpu, *dut_ns.pre,
         program, "-f", "-c", conf_path, "-s", sock, "-P", os.path.join(tmp, "dut.pid"),
         *extra],
        stdout=open(log, "w"), stderr=subprocess.STDOUT)

    until("控制口出现", lambda: os.path.exists(sock) or dut.poll() is not None, 60)
    if dut.poll() is not None:
        rtr_proc.kill()
        rtr_proc.wait()
        for bp in bone_procs:
            bp.kill()
            bp.wait()
        return None

    # 等 OSPF 邻接(骨干)
    def ospf_up():
        try:
            raw = ctl(sock, "show ospf neighbors", timeout=10)
            return raw.count("Full") >= 2
        except Exception:
            return False
    until("OSPF 邻接", ospf_up, 60)
    print("  OSPF 邻接建立", flush=True)

    # 启动反射器 inject.py(iBGP)
    inject_procs = []
    for name, ns, local, peer_addr, count in [
        ("refl_a", refl_a_ns, "10.0.1.2", "10.0.1.1", REFL_COUNT),
        ("refl_b", refl_b_ns, "10.0.2.2", "10.0.2.1", REFL_COUNT),
    ]:
        state = os.path.join(tmp, f"inject_{name}.state")
        ip = spawn(
            [*ns.pre, sys.executable, "-I", inject_py,
             local, "64500", peer_addr, str(count), state],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        inject_procs.append((name, ip, state))

    # 启动骨干 inject.py(iBGP, 少量路由)
    for name, ns, local, peer_addr in [
        ("bone_a", bone_a_ns, "10.255.0.1", "10.0.3.1"),
        ("bone_b", bone_b_ns, "10.255.0.2", "10.0.4.1"),
    ]:
        state = os.path.join(tmp, f"inject_{name}.state")
        ip = spawn(
            [*ns.pre, sys.executable, "-I", inject_py,
             local, "64500", peer_addr, str(BONE_COUNT), state],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        inject_procs.append((name, ip, state))

    # 启动 mrt_feed(上游)
    feed = Feed([*upstream_ns.pre, feed_bin, "peer", "192.0.2.2:179", "64501", "46",
                 "192.0.2.2", "2001:db8::2", f"file={data_dir}/{peer_id}"])
    total_line = feed.want("ready", 120)
    total = int(total_line[1])
    print(f"  mrt_feed 准备好,{total} 条路由", flush=True)

    # 等上游 BGP 建立
    until("上游 BGP 建立", lambda: "Established" in ctl(sock, "show protocols upstream"), 120)
    print("  上游 BGP Established", flush=True)

    # 记录基线
    sw0 = cg_swap_pages(cg.path)
    t0 = time.monotonic()

    # 启动监控
    mon = Monitor(sock, dut.pid, is_rbird, cg.path)
    mon.start()

    # 告诉 mrt_feed 发路由
    feed.cmd("announce")

    # 等收齐:各表不再增长
    # 预期: upstream ~1.34M + refl_a ~197K + refl_b ~197K + bone_a 13 + bone_b 13
    # 因前缀重叠,总路由数(去重后) ≈ upstream 路由数,但总条数(含多路径) > 1.34M
    # 用 show route count 的总条数判断
    expected_min = int(total * 0.90)  # 至少 90% 上游 + 其它

    def converged():
        try:
            raw = ctl(sock, "show route count", timeout=10)
            got = 0
            for line in raw.split("\n"):
                m = re.search(r"(\d+)\s+of\s+(\d+)", line)
                if m:
                    if "Total" in line or "total" in line:
                        got = int(m.group(2))
                        break
                    got += int(m.group(2))
            return got >= expected_min
        except Exception:
            pass
        return False

    until("收齐路由", converged, 1200)

    # 等 CPU 安静(内核写完)
    t_converge = time.monotonic()
    pid = dut.pid
    try:
        c = sum(float(x) for x in open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[11:13])
    except (FileNotFoundError, ValueError):
        c = 0
    for _ in range(180):  # 更长等待:拓扑更大
        time.sleep(1)
        try:
            n = sum(float(x) for x in open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[11:13])
        except (FileNotFoundError, ValueError):
            break
        if n - c < 0.5:
            break
        c = n

    t1 = time.monotonic()
    sw1 = cg_swap_pages(cg.path)
    mon.stop()

    # 收集指标
    final_rss = 0
    try:
        final_rss = round(rss_mb(dut.pid), 1)
    except (FileNotFoundError, ValueError):
        pass
    krt = kernel_routes(dut.pid)
    mem_events = cg.events()
    cg_mem = cg.memory_current()
    cg_swp = cg.swap_current()

    # 收集各 BGP 会话状态
    bgp_status = ""
    try:
        bgp_status = ctl(sock, "show protocols", timeout=10)
    except Exception:
        pass

    rbird_log = []
    if is_rbird:
        try:
            rbird_log = [l for l in open(log).read().split("\n")
                         if re.search(r"overload|pressure|memory|elevated|high|critical|normal", l, re.I)]
        except Exception:
            pass

    # 停掉所有组件
    dut.terminate()
    try:
        dut.wait(timeout=15)
    except subprocess.TimeoutExpired:
        dut.kill()
        dut.wait()
    feed.kill()
    rtr_proc.kill()
    rtr_proc.wait()
    for name, ip, _ in inject_procs:
        ip.kill()
        ip.wait()
    for bp in bone_procs:
        bp.kill()
        bp.wait()

    return {
        "program": "rbird" if is_rbird else "bird",
        "converge_s": round(t_converge - t0, 1),
        "total_s": round(t1 - t0, 1),
        "swap_pages": sw1 - sw0,
        "kernel": krt,
        "total_routes": total,
        "rss_mb": final_rss,
        "cg_mem_mb": cg_mem,
        "cg_swap_mb": cg_swp,
        "mem_events": mem_events.strip(),
        "pressure_log": rbird_log[-30:],
        "bgp_status": bgp_status.strip()[:2000],
        "samples": mon.samples,
    }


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
    dut.sh("ip addr add 10.0.1.1/30 dev eth1")
    refl_a.sh("ip addr add 10.0.1.2/30 dev eth0")

    # veth: DUT eth2 <-> reflector_b eth0
    veth(dut, refl_b, "eth2", "eth0", k=3)
    dut.sh("ip addr add 10.0.2.1/30 dev eth2")
    refl_b.sh("ip addr add 10.0.2.2/30 dev eth0")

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
    p.add_argument("--roa-json", required=True, help="ROA 数据库 JSON 路径")
    p.add_argument("--rtr-server", default=os.path.join(HERE, "..", "cases", "rtr_server.py"),
                    help="rtr_server.py 路径")
    p.add_argument("--inject", default=os.path.join(HERE, "..", "cases", "load", "inject.py"),
                    help="inject.py 路径")
    a = p.parse_args()

    # 路径规范化
    a.rtr_server = os.path.abspath(a.rtr_server)
    a.inject = os.path.abspath(a.inject)
    a.roa_json = os.path.abspath(a.roa_json)

    if not os.path.exists(a.roa_json):
        sys.exit(f"ROA 数据库不存在: {a.roa_json}")
    if not os.path.exists(a.rtr_server):
        sys.exit(f"rtr_server.py 不存在: {a.rtr_server}")
    if not os.path.exists(a.inject):
        sys.exit(f"inject.py 不存在: {a.inject}")

    # 准备换页区
    setup_swap(SWAP_LIMIT + 512)

    # CPU 亲和
    cores = sorted(os.sched_getaffinity(0))
    if len(cores) < 2:
        sys.exit("至少需要 2 个核")
    pre_cpu = ["taskset", "-c", str(cores[0])]
    os.sched_setaffinity(0, cores[1:])

    # cgroup
    cg_name = f"pressure2-{os.getpid()}"
    cg = Cgroup(cg_name, MEM_LIMIT, SWAP_LIMIT, SWAPPINESS)

    # 拓扑
    ns = build_topology()
    print("拓扑已搭建:DUT + upstream + 2 reflector + 2 backbone + 4 inactive(dummy)", flush=True)

    # 旁路进程(在 cgroup 里)
    # 活跃旁路:循环访问
    active_code = f"""
import mmap, time, os
os.write(1, b'ready\\n')
size = {BALLAST_MB} * 1024 * 1024
m = mmap.mmap(-1, size)
m.write(b'\\x42' * size)
while True:
    for i in range(0, size, 4096):
        _ = m[i]
    time.sleep(0.05)
"""
    active_ballast = spawn(
        ["sh", "-c", cg.enter_cmd(), "sh", sys.executable, "-c", active_code],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    active_ballast.stdout.readline()
    print(f"活跃旁路已启动 ({BALLAST_MB} MB)", flush=True)

    # 一次写入旁路:分配后不再访问(会被换出)
    wo_code = f"""
import mmap, time, os
os.write(1, b'ready\\n')
size = {WO_BALLAST_MB} * 1024 * 1024
m = mmap.mmap(-1, size)
m.write(b'\\x42' * size)
while True:
    time.sleep(3600)
"""
    wo_ballast = spawn(
        ["sh", "-c", cg.enter_cmd(), "sh", sys.executable, "-c", wo_code],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    wo_ballast.stdout.readline()
    print(f"一次写入旁路已启动 ({WO_BALLAST_MB} MB)", flush=True)

    tmp = tempfile.mkdtemp(prefix="pressure2-")
    results = []

    # 交替跑
    schedule = []
    for i in range(a.rounds):
        schedule.append(("rbird", a.rbird, True))
        schedule.append(("bird", a.bird, False))

    for idx, (name, program, is_rbird) in enumerate(schedule):
        rnd = idx // 2 + 1
        print(f"\n=== 第 {rnd} 遍 {name} ===", flush=True)

        sock = os.path.join(tmp, f"dut-{idx}.ctl")
        log_file = os.path.join(tmp, f"dut-{idx}.log")

        result = run_one(tmp, ns, cg, sock, log_file, program, is_rbird,
                         a.feed, a.data, a.peer, a.inject, a.rtr_server,
                         a.roa_json, pre_cpu, a.bird)
        if result is None:
            print(f"  失败:被测启动即退出", flush=True)
            results.append({"program": name, "error": "startup_failed", "round": rnd})
            continue

        samples_brief = []
        for s in result["samples"]:
            brief = {"t": s.get("t"), "krt": s.get("krt"), "rss": s.get("rss"), "cg_swap": s.get("cg_swap")}
            if "level" in s:
                brief["level"] = s["level"]
            if "category" in s:
                brief["category"] = s["category"]
            samples_brief.append(brief)

        summary = {
            "program": name,
            "round": rnd,
            "converge_s": result["converge_s"],
            "total_s": result["total_s"],
            "swap_pages": result["swap_pages"],
            "kernel": result["kernel"],
            "total_routes": result["total_routes"],
            "mem_events": result["mem_events"],
            "pressure_log": result["pressure_log"],
            "bgp_status": result["bgp_status"],
        }
        results.append(summary)
        print(f"  收齐 {result['converge_s']}s, 总计 {result['total_s']}s, "
              f"换页 {result['swap_pages']} 页, 内核 {result['kernel']}", flush=True)
        print(f"  RSS {result['rss_mb']} MB, cg_mem {result['cg_mem_mb']} MB, "
              f"cg_swap {result['cg_swap_mb']} MB", flush=True)

        if a.out:
            os.makedirs(a.out, exist_ok=True)
            with open(os.path.join(a.out, f"{name}-{rnd}.json"), "w") as f:
                json.dump({"summary": summary, "samples": samples_brief}, f, ensure_ascii=False, indent=1)

        time.sleep(5)

    # 汇总
    rbird_times = [r["converge_s"] for r in results if r.get("program") == "rbird" and "converge_s" in r]
    bird_times = [r["converge_s"] for r in results if r.get("program") == "bird" and "converge_s" in r]

    print(f"\n=== 汇总 ===", flush=True)
    if rbird_times:
        print(f"rbird 收齐: {rbird_times} 中位 {sorted(rbird_times)[len(rbird_times)//2]}", flush=True)
    if bird_times:
        print(f"bird  收齐: {bird_times} 中位 {sorted(bird_times)[len(bird_times)//2]}", flush=True)
    rbird_swaps = [r["swap_pages"] for r in results if r.get("program") == "rbird" and "swap_pages" in r]
    bird_swaps = [r["swap_pages"] for r in results if r.get("program") == "bird" and "swap_pages" in r]
    if rbird_swaps:
        print(f"rbird 换页: {rbird_swaps}", flush=True)
    if bird_swaps:
        print(f"bird  换页: {bird_swaps}", flush=True)

    if rbird_times and bird_times:
        rm = sorted(rbird_times)[len(rbird_times) // 2]
        bm = sorted(bird_times)[len(bird_times) // 2]
        verdict = "通过" if rm <= bm * 1.1 else "未通过"
        print(f"判定: rbird 中位 {rm}s vs bird 中位 {bm}s -> {verdict}", flush=True)

    if a.out:
        with open(os.path.join(a.out, "summary.json"), "w") as f:
            json.dump(results, f, ensure_ascii=False, indent=1)

    # 清理
    active_ballast.kill()
    active_ballast.wait()
    wo_ballast.kill()
    wo_ballast.wait()
    for ns_obj in ns.values():
        ns_obj.kill()
    cg.cleanup()
    print("完毕", flush=True)


if __name__ == "__main__":
    main()
