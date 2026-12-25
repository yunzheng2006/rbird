#!/usr/bin/env python3
"""OVL-002 单条撤销延迟比对:灌全表积压时撤销一条路由,量从发出到内核删除的延迟。

  withdraw_latency.py <mrt_feed> <数据目录> <rbird> <bird> [选项]
    --peer 81          MRT 对端编号(默认 81)
    --rounds 5         每种程序的有效遍数(默认 5)
    --fill-pct 40      触发撤销时的内核 FIB 填充百分比(默认 40)
    --out 目录          结果 JSON 输出

做法:
  1. DUT 有两个 eBGP 对端:flood(mrt_feed 灌全表)和 marker(bird 发一条标记路由)
  2. marker 路由先进 DUT 内核
  3. 开始灌全表,等内核 FIB 达到 fill-pct%
  4. 用 birdc 禁用 marker 端的静态协议,触发 BGP 撤销
  5. 轮询 DUT 内核里的标记路由,记录消失时刻
  6. 有效遍:t0 和 t1 时刻内核路由数都低于全表总数

标记前缀:198.51.100.0/24(TEST-NET-2,不在 MRT 全表里)

环境:在 E5 实验虚拟机(root)里跑,需要独占锁。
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
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
MARKER_PREFIX = "198.51.100.0/24"
MARKER_NEXTHOP = "192.0.2.10"  # marker 对端地址
libc = ctypes.CDLL(None)


def spawn(c, **kw):
    return subprocess.Popen(c, preexec_fn=lambda: libc.prctl(1, signal.SIGKILL), **kw)


def until(what, f, t=300, dt=0.5):
    end = time.monotonic() + t
    while not f():
        if time.monotonic() > end:
            sys.exit(f"等不到:{what}")
        time.sleep(dt)


def ctl(sock, c, timeout=120):
    """往 bird/rbird 的控制口发命令,返回应答正文。"""
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(timeout)
    s.connect(sock)
    f = s.makefile("r")
    f.readline()
    s.sendall(c.encode() + b"\n")
    out = ""
    for l in f:
        if re.match(r"\d{4} ", l):
            return out + l[5:]
        out += l[5:] if re.match(r"\d{4}-", l) else l[1:]
    return out


def fib_v4(pid):
    """DUT 命名空间里的 v4 FIB 前缀数(从 fib_triestat 读,O(1))。"""
    try:
        in_main = False
        for l in open(f"/proc/{pid}/net/fib_triestat"):
            if l.startswith("Main:"):
                in_main = True
            elif l.startswith("Local:"):
                in_main = False
            elif in_main and "Prefixes:" in l:
                return int(l.split()[1])
    except (FileNotFoundError, ValueError):
        pass
    return -1


def rss_mb(pid):
    s = open(f"/proc/{pid}/status").read()
    return int(re.search(r"VmRSS:\s+(\d+)", s)[1]) / 1024


class Ns:
    """简单的网络命名空间。"""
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


class Feed:
    """mrt_feed 子进程封装:带后台读线程。"""
    def __init__(self, cmd):
        self.p = spawn(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
        self.lines, self.cv = [], threading.Condition()
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for l in self.p.stdout:
            with self.cv:
                self.lines.append(l.split())
                self.cv.notify_all()

    def want(self, word, t=120):
        end = time.monotonic() + t
        with self.cv:
            while True:
                for i, l in enumerate(self.lines):
                    if l and l[0] == word:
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


def veth(a, b, an, bn, a_addrs, b_addrs, k=1):
    """在两个命名空间之间建 veth。"""
    mac = lambda i: f"02:00:00:00:{k:02x}:{i:02x}"
    a.sh(f"ip link add {an} address {mac(1)} type veth peer name {bn} address {mac(2)} netns {b.p.pid}")
    for addr in a_addrs:
        a.sh(f"ip addr add {addr} dev {an}")
    a.sh(f"ip link set {an} up")
    for addr in b_addrs:
        b.sh(f"ip addr add {addr} dev {bn}")
    b.sh(f"ip link set {bn} up")


def has_marker_route(dut_ns):
    """检查 DUT 内核里是否有标记路由(O(1) 查找)。"""
    r = subprocess.run(
        [*dut_ns.pre, "ip", "route", "list", "exact", MARKER_PREFIX],
        capture_output=True, text=True, timeout=5)
    return bool(r.stdout.strip())


def run_one(tmp, dut_ns, flood_ns, marker_ns, sock, marker_sock, log,
            program, is_rbird, feed_bin, data_dir, peer_id, fill_pct):
    """跑一遍。返回 dict(含 delay_s, valid, ...);DUT 或 marker 启动失败返回 None。"""
    # --- DUT 配置 ---
    T = "connect delay time 1; connect retry time 1; error wait time 1, 2; hold time 10;"
    dut_conf = f"""\
log "{tmp}/dut.log" all;
router id 192.0.2.1;
timeformat base iso long;
timeformat log iso long;
protocol device {{ scan time 10; }}
protocol kernel k {{ ipv4 {{ export all; }}; }}
protocol bgp flood {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; passive; {T}
  ipv4 {{ import all; export none; }}; }}
protocol bgp marker {{ local 192.0.2.5 as 64500; neighbor {MARKER_NEXTHOP} as 64502; {T}
  ipv4 {{ import all; export none; }}; }}
"""
    with open(f"{tmp}/bird.conf", "w") as f:
        f.write(dut_conf)

    # --- Marker 对端配置(官方 bird) ---
    marker_conf = f"""\
log "{tmp}/marker.log" all;
router id 192.0.2.3;
timeformat base iso long;
protocol device {{ scan time 10; }}
protocol static victim {{ ipv4; route {MARKER_PREFIX} unreachable; }}
protocol bgp e {{ local {MARKER_NEXTHOP} as 64502; neighbor 192.0.2.5 as 64500; {T}
  ipv4 {{ import none; export where proto = "victim"; }}; }}
"""
    with open(f"{tmp}/marker.conf", "w") as f:
        f.write(marker_conf)

    # 清理旧控制口
    for s in [sock, marker_sock]:
        try:
            os.unlink(s)
        except FileNotFoundError:
            pass

    # --- 启动 marker bird(官方 bird,在 marker 命名空间) ---
    marker_bird = "/usr/local/sbin/bird"
    marker_proc = spawn(
        [*marker_ns.pre, marker_bird, "-f", "-c", f"{tmp}/marker.conf",
         "-s", marker_sock, "-P", f"{tmp}/marker.pid"],
        stdout=open(f"{tmp}/marker_out.log", "w"), stderr=subprocess.STDOUT)

    # --- 启动 DUT ---
    extra = []
    if is_rbird:
        lim = f"{tmp}/rbird.limits"
        with open(lim, "w") as f:
            f.write("memory-limit = 1G\n")
        extra = ["--limits", lim]

    dut = spawn(
        [*dut_ns.pre, program, "-f", "-c", f"{tmp}/bird.conf", "-s", sock,
         "-P", f"{tmp}/dut.pid", *extra],
        stdout=open(log, "w"), stderr=subprocess.STDOUT)

    until("DUT 控制口出现", lambda: os.path.exists(sock) or dut.poll() is not None, 60)
    if dut.poll() is not None:
        marker_proc.kill(); marker_proc.wait()
        return None

    until("marker 控制口出现", lambda: os.path.exists(marker_sock) or marker_proc.poll() is not None, 60)
    if marker_proc.poll() is not None:
        dut.kill(); dut.wait()
        return None

    # --- 等 marker 路由进 DUT 内核 ---
    until("marker BGP 建立", lambda: "Established" in ctl(sock, "show protocols"), 120)
    until("marker 路由进内核", lambda: has_marker_route(dut_ns), 30)
    print("  marker 路由已进内核", flush=True)

    # --- 启动 mrt_feed 灌全表 ---
    feed = Feed([*flood_ns.pre, feed_bin, "peer", "192.0.2.2:179", "64501", "46",
                 "192.0.2.2", "2001:db8::2", f"file={data_dir}/{peer_id}"])
    total_line = feed.want("ready", 120)
    total = int(total_line[1])
    print(f"  mrt_feed 准备好,{total} 条路由", flush=True)

    feed.cmd("announce")

    # --- 等内核 FIB 填充到目标百分比 ---
    target = int(total * fill_pct / 100)
    print(f"  等内核 FIB 达到 {target} 条 ({fill_pct}% of {total})...", flush=True)

    until(f"FIB 达到 {fill_pct}%",
          lambda: fib_v4(dut.pid) >= target, 600, 0.2)

    fib_at_trigger = fib_v4(dut.pid)
    print(f"  FIB 已达 {fib_at_trigger} 条,触发撤销", flush=True)

    # --- 触发:禁用 marker 端的静态协议 ---
    t0 = time.monotonic()
    ctl(marker_sock, "disable victim")

    # --- 轮询标记路由消失 ---
    deadline = t0 + 120
    while has_marker_route(dut_ns):
        if time.monotonic() > deadline:
            print("  标记路由 120s 内未消失!", flush=True)
            break
        time.sleep(0.005)  # 5ms 轮询

    t1 = time.monotonic()
    delay = t1 - t0

    # --- 检查有效性:t1 时 FIB 仍低于全表 ---
    fib_at_done = fib_v4(dut.pid)
    valid = fib_at_done < total
    gone = not has_marker_route(dut_ns)

    result = {
        "delay_s": round(delay, 4),
        "marker_gone": gone,
        "fib_at_trigger": fib_at_trigger,
        "fib_at_done": fib_at_done,
        "total": total,
        "fill_pct_actual_trigger": round(fib_at_trigger / total * 100, 1),
        "fill_pct_actual_done": round(fib_at_done / total * 100, 1),
        "valid": valid,
        "rss_mb": round(rss_mb(dut.pid), 1),
    }

    # 清理
    feed.kill()
    marker_proc.kill(); marker_proc.wait()
    dut.kill(); dut.wait()

    return result


def main():
    p = argparse.ArgumentParser(description="OVL-002 单条撤销延迟比对")
    p.add_argument("mrt_feed", help="mrt_feed 二进制路径")
    p.add_argument("data_dir", help="MRT 数据目录")
    p.add_argument("rbird", help="rbird 二进制路径")
    p.add_argument("bird", help="官方 bird 二进制路径")
    p.add_argument("--peer", type=int, default=81)
    p.add_argument("--rounds", type=int, default=5, help="每种程序的有效遍数")
    p.add_argument("--fill-pct", type=int, default=40, help="触发撤销时的 FIB 填充百分比")
    p.add_argument("--out", default="/root/lab/withdraw-latency", help="输出目录")
    a = p.parse_args()

    os.makedirs(a.out, exist_ok=True)

    # --- 建命名空间和网络 ---
    print("建命名空间...", flush=True)
    dut_ns = Ns()
    flood_ns = Ns()
    marker_ns = Ns()

    # DUT <-> flood: 192.0.2.0/30
    veth(dut_ns, flood_ns, "eth0", "eth0",
         ["192.0.2.1/30", "2001:db8::1/64"],
         ["192.0.2.2/30", "2001:db8::2/64"], k=1)
    # DUT <-> marker: 192.0.2.4/30
    veth(dut_ns, marker_ns, "eth1", "eth0",
         ["192.0.2.5/30"],
         [f"{MARKER_NEXTHOP}/30"], k=2)

    print(f"命名空间就绪 (DUT pid={dut_ns.p.pid}, flood pid={flood_ns.p.pid}, marker pid={marker_ns.p.pid})", flush=True)

    # --- 交替跑 rbird 和 bird ---
    programs = [
        ("rbird", a.rbird, True),
        ("bird", a.bird, False),
    ]

    results = {"rbird": [], "bird": []}
    round_num = 0

    # 需要每种攒够有效遍数
    needed = {name: a.rounds for name, _, _ in programs}

    while any(n > 0 for n in needed.values()):
        for name, prog, is_rbird in programs:
            if needed[name] <= 0:
                continue
            round_num += 1
            print(f"\n=== 第 {round_num} 遍 ({name}) ===", flush=True)

            import tempfile
            tmp = tempfile.mkdtemp(prefix=f"wl-{name}-{round_num}-")
            sock = f"{tmp}/dut.ctl"
            marker_sock = f"{tmp}/marker.ctl"

            r = run_one(tmp, dut_ns, flood_ns, marker_ns,
                        sock, marker_sock, f"{tmp}/dut_out.log",
                        prog, is_rbird,
                        a.mrt_feed, a.data_dir, a.peer, a.fill_pct)

            if r is None:
                print(f"  启动失败,跳过", flush=True)
                continue

            r["round"] = round_num
            r["program"] = name

            if not r["marker_gone"]:
                print(f"  标记路由未消失(超时),遍作废", flush=True)
                r["valid"] = False

            if r["valid"]:
                needed[name] -= 1
                print(f"  有效: 延迟 {r['delay_s']:.4f}s, FIB {r['fib_at_trigger']}→{r['fib_at_done']}/{r['total']}", flush=True)
            else:
                print(f"  作废: FIB 已满或标记未消失 ({r['fib_at_done']}/{r['total']})", flush=True)

            results[name].append(r)

            # 写每遍结果
            fn = f"{a.out}/{name}-{round_num}.json"
            with open(fn, "w") as f:
                json.dump(r, f, indent=2)
            print(f"  结果: {fn}", flush=True)

            # 给内核一点喘息时间
            time.sleep(2)

    # --- 汇总 ---
    summary = {}
    for name in ("rbird", "bird"):
        valid = [r for r in results[name] if r["valid"]]
        delays = sorted(r["delay_s"] for r in valid)
        summary[name] = {
            "valid_rounds": len(valid),
            "invalid_rounds": len(results[name]) - len(valid),
            "delays": delays,
            "median_s": delays[len(delays) // 2] if delays else None,
            "min_s": min(delays) if delays else None,
            "max_s": max(delays) if delays else None,
        }
        print(f"\n{name}: {len(valid)} 有效遍, 延迟 {delays}", flush=True)
        if delays:
            print(f"  中位 {summary[name]['median_s']:.4f}s, 范围 [{summary[name]['min_s']:.4f}, {summary[name]['max_s']:.4f}]", flush=True)

    summary["fill_pct"] = a.fill_pct
    summary["peer"] = a.peer

    fn = f"{a.out}/summary.json"
    with open(fn, "w") as f:
        json.dump(summary, f, indent=2)
    print(f"\n汇总: {fn}", flush=True)

    # 清理命名空间
    for ns in (dut_ns, flood_ns, marker_ns):
        ns.kill()

    # 判定:两种都有有效遍才有意义
    if summary["rbird"]["median_s"] is not None and summary["bird"]["median_s"] is not None:
        r_med = summary["rbird"]["median_s"]
        b_med = summary["bird"]["median_s"]
        ratio = r_med / b_med if b_med > 0 else float("inf")
        print(f"\nrbird 中位 {r_med:.4f}s / bird 中位 {b_med:.4f}s = {ratio:.2f}x", flush=True)
        if r_med > b_med:
            print("rbird 撤销延迟高于官方(积压中撤销优先可能未完全起效)", flush=True)
        else:
            print("rbird 撤销延迟低于或等于官方", flush=True)
    else:
        print("有效遍不足,无法比较", flush=True)


if __name__ == "__main__":
    main()
