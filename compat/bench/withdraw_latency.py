#!/usr/bin/env python3
"""OVL-002 撤销延迟比对(修正版):对端发来真正的 BGP WITHDRAW UPDATE 报文。

  withdraw_latency.py <mrt_feed> <数据目录> <rbird> <bird> [选项]
    --peer 81          MRT 对端编号(默认 81)
    --rounds 5         每个情景的有效遍数(默认 5)
    --fill-pct 40      触发撤销时的内核 FIB 填充百分比(默认 40)
    --out 目录          结果 JSON 输出
    --tiers single     只跑 single/bulk 其中一个(默认两个都跑)

做法:
  1. DUT 有两个 eBGP 对端:flood(mrt_feed 灌全表)和 marker(自写 BGP 发端)
  2. marker 先宣告路由,确认进 DUT 内核
  3. 开始灌全表(或不灌——反证用),等内核 FIB 达到 fill-pct%
  4. marker 发 BGP WITHDRAW UPDATE 报文,记录发出时刻 t0
  5. 轮询 DUT 内核里的标记路由,记录消失时刻 t1
  6. 延迟 = t1 - t0

marker 对端是 marker_peer.py(自写 BGP 发端,非 bird 实例),
直接构造 WITHDRAW UPDATE 报文;量的是报文到达到内核改完,
不含 birdc/Bird 自身的处理延迟。
veth 传输延迟可忽略,故 send() 时刻 ≈ DUT 收到时刻。

两档:
  single  — 1 条路由 (198.51.100.0/24)
  bulk    — 5000 条路由 (100.64.0.0/24 起)

反证:无负载(不灌全表)的基线延迟,证明差异来自积压。

前缀:
  single: 198.51.100.0/24 (TEST-NET-2,不在 MRT 全表里)
  bulk:   100.64.{0..19}.{0..255}/24 → 5000 条 (Shared Address Space)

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
MARKER_PEER_PY = os.path.join(HERE, "marker_peer.py")
libc = ctypes.CDLL(None)

# --- 标记前缀 ---
MARKER_SINGLE = "198.51.100.0/24"
BULK_BASE = "100.64.0.0"
BULK_BASE_INT = struct.unpack("!I", socket.inet_aton(BULK_BASE))[0]
BULK_DEFAULT = 5000

def spawn_proc(c, **kw):
    return subprocess.Popen(c, preexec_fn=lambda: libc.prctl(1, signal.SIGKILL), **kw)


def until(what, f, t=300, dt=0.5):
    end = time.monotonic() + t
    while not f():
        if time.monotonic() > end:
            sys.exit(f"等不到:{what}")
        time.sleep(dt)


def ctl(sock, c, timeout=120):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(timeout)
    s.connect(sock)
    f = s.makefile("r")
    f.readline()
    s.sendall(c.encode() + b"\n")
    out = ""
    for ln in f:
        if re.match(r"\d{4} ", ln):
            return out + ln[5:]
        out += ln[5:] if re.match(r"\d{4}-", ln) else ln[1:]
    return out


def fib_v4(pid):
    try:
        in_main = False
        for ln in open(f"/proc/{pid}/net/fib_triestat"):
            if ln.startswith("Main:"):
                in_main = True
            elif ln.startswith("Local:"):
                in_main = False
            elif in_main and "Prefixes:" in ln:
                return int(ln.split()[1])
    except (FileNotFoundError, ValueError):
        pass
    return -1


def rss_mb(pid):
    s = open(f"/proc/{pid}/status").read()
    return int(re.search(r"VmRSS:\s+(\d+)", s)[1]) / 1024


class Ns:
    def __init__(self):
        self.p = spawn_proc(["unshare", "-n", "sleep", "1000000"])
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
    def __init__(self, cmd):
        self.p = spawn_proc(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
        self.lines, self.cv = [], threading.Condition()
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for ln in self.p.stdout:
            with self.cv:
                self.lines.append(ln.split())
                self.cv.notify_all()

    def want(self, word, t=120):
        end = time.monotonic() + t
        with self.cv:
            while True:
                for i, ln in enumerate(self.lines):
                    if ln and ln[0] == word:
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
    mac = lambda i: f"02:00:00:00:{k:02x}:{i:02x}"
    a.sh(f"ip link add {an} address {mac(1)} type veth peer name {bn} address {mac(2)} netns {b.p.pid}")
    for addr in a_addrs:
        a.sh(f"ip addr add {addr} dev {an}")
    a.sh(f"ip link set {an} up")
    for addr in b_addrs:
        b.sh(f"ip addr add {addr} dev {bn}")
    b.sh(f"ip link set {bn} up")


def has_route(dut_ns, prefix):
    r = subprocess.run(
        [*dut_ns.pre, "ip", "route", "list", "exact", prefix],
        capture_output=True, text=True, timeout=5)
    return bool(r.stdout.strip())


def bulk_canaries(count):
    """返回三个前缀用于检测批量撤销完成:第一条、中间、最后一条。"""
    def pfx(i):
        b = BULK_BASE_INT + (i << 8)
        return f"{b >> 24}.{(b >> 16) & 0xff}.{(b >> 8) & 0xff}.0/24"
    return [pfx(0), pfx(count // 2), pfx(count - 1)]


def run_one(tmp, dut_ns, flood_ns, marker_ns,
            tier, under_load, program, is_rbird,
            feed_bin, data_dir, peer_id, fill_pct, bulk_count):
    """跑一遍。返回 dict(含 delay_s, valid, ...);失败返回 None。"""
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
protocol bgp marker {{ local 192.0.2.5 as 64500; neighbor 192.0.2.10 as 64502; passive; {T}
  ipv4 {{ import all; export none; }}; }}
"""
    with open(f"{tmp}/bird.conf", "w") as f:
        f.write(dut_conf)

    sock = f"{tmp}/dut.ctl"
    for s in [sock]:
        try:
            os.unlink(s)
        except FileNotFoundError:
            pass

    # --- 启动 DUT ---
    extra = []
    if is_rbird:
        lim = f"{tmp}/rbird.limits"
        with open(lim, "w") as f:
            f.write("memory-limit = 1G\n")
        extra = ["--limits", lim]

    dut = spawn_proc(
        [*dut_ns.pre, program, "-f", "-c", f"{tmp}/bird.conf", "-s", sock,
         "-P", f"{tmp}/dut.pid", *extra],
        stdout=open(f"{tmp}/dut_out.log", "w"), stderr=subprocess.STDOUT)

    until("DUT 控制口出现", lambda: os.path.exists(sock) or dut.poll() is not None, 60)
    if dut.poll() is not None:
        return None

    # --- 启动 marker 对端(marker_peer.py,在 marker 命名空间) ---
    state_file = f"{tmp}/marker_state"
    for fn in [state_file, state_file + ".cmd", state_file + ".new"]:
        try:
            os.unlink(fn)
        except FileNotFoundError:
            pass

    if tier == "single":
        gen_base, gen_len, gen_count = "198.51.100.0", 24, 1
    else:
        gen_base, gen_len, gen_count = BULK_BASE, 24, bulk_count

    marker_args = [
        *marker_ns.pre, sys.executable, "-B", MARKER_PEER_PY,
        "192.0.2.10", "64502", "192.0.2.5", state_file,
        "--gen-base", gen_base, "--gen-len", str(gen_len), "--gen-count", str(gen_count),
    ]
    marker_proc = spawn_proc(marker_args,
        stdout=open(f"{tmp}/marker_out.log", "w"), stderr=subprocess.STDOUT)

    # 等 marker 宣告完成
    def marker_announced():
        if marker_proc.poll() is not None:
            return True  # 进程已退出,后面会检查
        try:
            with open(state_file) as f:
                return json.load(f).get("phase") == "announced"
        except (FileNotFoundError, json.JSONDecodeError, ValueError):
            return False

    until("marker 宣告完成", marker_announced, 120)
    if marker_proc.poll() is not None:
        print("  marker 对端进程异常退出", flush=True)
        dut.kill(); dut.wait()
        return None

    # --- 等标记路由进 DUT 内核 ---
    if tier == "single":
        check_prefix = MARKER_SINGLE
        until("marker 路由进内核", lambda: has_route(dut_ns, check_prefix), 30, 0.1)
    else:
        canaries = bulk_canaries(bulk_count)
        until("marker 路由进内核", lambda: all(has_route(dut_ns, c) for c in canaries), 60, 0.2)
    print(f"  marker 路由已进内核 ({tier})", flush=True)

    feed = None
    total = 0

    if under_load:
        # --- 启动 mrt_feed 灌全表 ---
        feed = Feed([*flood_ns.pre, feed_bin, "peer", "192.0.2.2:179", "64501", "46",
                     "192.0.2.2", "2001:db8::2", f"file={data_dir}/{peer_id}"])
        total_line = feed.want("ready", 120)
        total = int(total_line[1])
        print(f"  mrt_feed 准备好,{total} 条路由", flush=True)

        feed.cmd("announce")

        # 等内核 FIB 填充到目标百分比
        target = int(total * fill_pct / 100)
        print(f"  等内核 FIB 达到 {target} 条 ({fill_pct}% of {total})...", flush=True)
        until(f"FIB 达到 {fill_pct}%", lambda: fib_v4(dut.pid) >= target, 600, 0.2)
        fib_at_trigger = fib_v4(dut.pid)
        print(f"  FIB 已达 {fib_at_trigger} 条,触发撤销", flush=True)
    else:
        fib_at_trigger = fib_v4(dut.pid)
        print(f"  无负载模式,FIB {fib_at_trigger} 条,立即触发撤销", flush=True)

    # --- 触发:写 "withdraw" 到 marker 的 cmd 文件 ---
    trigger_time = time.monotonic()
    with open(state_file + ".cmd", "w") as f:
        f.write("withdraw")

    # 等 marker 写回 t0 时间戳
    def marker_withdrew():
        try:
            with open(state_file) as f:
                d = json.load(f)
                return d.get("phase") == "withdrawn"
        except (FileNotFoundError, json.JSONDecodeError, ValueError):
            return False
    until("marker 发出撤销", marker_withdrew, 30, 0.01)

    with open(state_file) as f:
        t0 = json.load(f)["t0"]

    # --- 轮询标记路由消失 ---
    if tier == "single":
        deadline = t0 + 120
        while has_route(dut_ns, MARKER_SINGLE):
            if time.monotonic() > deadline:
                print("  标记路由 120s 内未消失!", flush=True)
                break
            time.sleep(0.002)
    else:
        canaries = bulk_canaries(bulk_count)
        deadline = t0 + 120
        while any(has_route(dut_ns, c) for c in canaries):
            if time.monotonic() > deadline:
                print("  批量标记路由 120s 内未全部消失!", flush=True)
                break
            time.sleep(0.005)

    t1 = time.monotonic()
    delay = t1 - t0

    # --- 检查有效性 ---
    if tier == "single":
        marker_gone = not has_route(dut_ns, MARKER_SINGLE)
    else:
        marker_gone = not any(has_route(dut_ns, c) for c in bulk_canaries(bulk_count))

    fib_at_done = fib_v4(dut.pid)

    if under_load:
        valid = marker_gone and (fib_at_done < total)
    else:
        valid = marker_gone

    result = {
        "tier": tier,
        "under_load": under_load,
        "delay_s": round(delay, 6),
        "marker_gone": marker_gone,
        "fib_at_trigger": fib_at_trigger,
        "fib_at_done": fib_at_done,
        "total": total,
        "valid": valid,
        "rss_mb": round(rss_mb(dut.pid), 1),
        "trigger_to_t0_s": round(t0 - trigger_time, 6),
    }

    if under_load:
        result["fill_pct_actual_trigger"] = round(fib_at_trigger / total * 100, 1)
        result["fill_pct_actual_done"] = round(fib_at_done / total * 100, 1)

    # --- 清理 ---
    with open(state_file + ".cmd", "w") as f:
        f.write("quit")
    time.sleep(0.5)
    if marker_proc.poll() is None:
        marker_proc.kill()
    marker_proc.wait()
    if feed:
        feed.kill()
    dut.kill(); dut.wait()

    return result


def main():
    p = argparse.ArgumentParser(description="OVL-002 撤销延迟比对(修正版)")
    p.add_argument("mrt_feed", help="mrt_feed 二进制路径")
    p.add_argument("data_dir", help="MRT 数据目录")
    p.add_argument("rbird", help="rbird 二进制路径")
    p.add_argument("bird", help="官方 bird 二进制路径")
    p.add_argument("--peer", type=int, default=81)
    p.add_argument("--rounds", type=int, default=5, help="每个情景的有效遍数")
    p.add_argument("--fill-pct", type=int, default=40, help="FIB 填充百分比")
    p.add_argument("--out", default="/root/lab/withdraw-latency")
    p.add_argument("--tiers", choices=["single", "bulk", "both"], default="both")
    p.add_argument("--bulk-count", type=int, default=BULK_DEFAULT)
    a = p.parse_args()

    os.makedirs(a.out, exist_ok=True)

    # --- 建命名空间和网络(全局共用) ---
    print("建命名空间...", flush=True)
    dut_ns = Ns()
    flood_ns = Ns()
    marker_ns = Ns()

    # DUT <-> flood: 192.0.2.0/30
    veth(dut_ns, flood_ns, "eth0", "eth0",
         ["192.0.2.1/30", "2001:db8::1/64"],
         ["192.0.2.2/30", "2001:db8::2/64"], k=1)
    # DUT <-> marker: 192.0.2.8/30
    veth(dut_ns, marker_ns, "eth1", "eth0",
         ["192.0.2.5/30"],
         ["192.0.2.10/30"], k=2)

    print(f"命名空间就绪 (DUT={dut_ns.p.pid}, flood={flood_ns.p.pid}, marker={marker_ns.p.pid})", flush=True)

    # --- 情景组合 ---
    tiers = ["single", "bulk"] if a.tiers == "both" else [a.tiers]
    conditions = [True, False]  # under_load, then no_load
    programs = [("rbird", a.rbird, True), ("bird", a.bird, False)]

    all_results = {}

    for tier in tiers:
        for under_load in conditions:
            cond_name = "load" if under_load else "baseline"
            scenario = f"{tier}-{cond_name}"
            print(f"\n{'='*60}", flush=True)
            print(f"情景: {scenario}", flush=True)
            print(f"{'='*60}", flush=True)

            results = {"rbird": [], "bird": []}
            needed = {"rbird": a.rounds, "bird": a.rounds}
            round_num = 0

            while any(n > 0 for n in needed.values()):
                for name, prog, is_rbird in programs:
                    if needed[name] <= 0:
                        continue
                    round_num += 1
                    print(f"\n--- {scenario} 第 {round_num} 遍 ({name}) ---", flush=True)

                    import tempfile
                    tmp = tempfile.mkdtemp(prefix=f"wl-{scenario}-{name}-{round_num}-")

                    r = run_one(tmp, dut_ns, flood_ns, marker_ns,
                                tier, under_load, prog, is_rbird,
                                a.mrt_feed, a.data_dir, a.peer, a.fill_pct, a.bulk_count)

                    if r is None:
                        print(f"  启动失败,跳过", flush=True)
                        continue

                    r["round"] = round_num
                    r["program"] = name

                    if not r["marker_gone"]:
                        r["valid"] = False

                    if r["valid"]:
                        needed[name] -= 1
                        print(f"  有效: 延迟 {r['delay_s']:.6f}s, FIB {r['fib_at_trigger']}→{r['fib_at_done']}", flush=True)
                    else:
                        reason = []
                        if not r["marker_gone"]:
                            reason.append("标记未消失")
                        if under_load and r.get("fib_at_done", 0) >= r.get("total", 0):
                            reason.append("FIB 已满")
                        print(f"  作废: {', '.join(reason) or '未知'}", flush=True)

                    results[name].append(r)

                    fn = f"{a.out}/{scenario}-{name}-{round_num}.json"
                    with open(fn, "w") as f:
                        json.dump(r, f, indent=2)
                    print(f"  结果: {fn}", flush=True)

                    time.sleep(2)

            # 情景汇总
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
            all_results[scenario] = summary

            print(f"\n{scenario} 汇总:", flush=True)
            for name in ("rbird", "bird"):
                s = summary[name]
                if s["median_s"] is not None:
                    print(f"  {name}: 中位 {s['median_s']:.6f}s, [{s['min_s']:.6f}, {s['max_s']:.6f}], {s['valid_rounds']} 有效遍", flush=True)
                else:
                    print(f"  {name}: 无有效遍", flush=True)

    # --- 总汇总 ---
    fn = f"{a.out}/summary.json"
    with open(fn, "w") as f:
        json.dump(all_results, f, indent=2)
    print(f"\n总汇总: {fn}", flush=True)

    # 对比分析
    for tier in tiers:
        load_key = f"{tier}-load"
        base_key = f"{tier}-baseline"
        if load_key in all_results and base_key in all_results:
            print(f"\n{tier} 对比:", flush=True)
            for name in ("rbird", "bird"):
                lm = all_results[load_key][name]["median_s"]
                bm = all_results[base_key][name]["median_s"]
                if lm is not None and bm is not None:
                    ratio = lm / bm if bm > 0 else float("inf")
                    print(f"  {name}: 负载 {lm:.6f}s / 基线 {bm:.6f}s = {ratio:.1f}x", flush=True)

            # 核心比较:负载下 rbird vs bird
            rl = all_results[load_key]["rbird"]["median_s"]
            bl = all_results[load_key]["bird"]["median_s"]
            if rl is not None and bl is not None:
                if rl < bl:
                    print(f"  => rbird 负载下撤销更快 ({rl:.6f}s vs {bl:.6f}s)", flush=True)
                elif rl > bl:
                    print(f"  => rbird 负载下撤销更慢 ({rl:.6f}s vs {bl:.6f}s)", flush=True)
                else:
                    print(f"  => 相同", flush=True)

    for ns in (dut_ns, flood_ns, marker_ns):
        ns.kill()


if __name__ == "__main__":
    main()
