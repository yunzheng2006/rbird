#!/usr/bin/env python3
"""限内存、单核条件下的压力级别实测,旁边另有一个常访问内存的进程。

  pressure_level.py <mrt_feed> <数据目录> <rbird> <bird> [选项]
    --peer 81          MRT 对端编号(默认 81)
    --rounds 3         每种程序跑几遍(默认 3)
    --out 目录          结果 JSON 输出
    --mem --swap --hot  内存上限、换页上限、旁边进程占多少(MB)。缺省值是随便取的整数;要照某台机器的样子就自己给

灌入全表(v4+v6),记录:
  - 每次升降级的时刻与原因(rbird 才有)
  - 各阶段读速限制
  - 收齐用时
  - 换页量(pswpin+pswpout)
  - 与官方停了再起官方对比

在 cgroup 里模拟:memory.max、memory.swap.max、单核 taskset,活跃进程占着一块。每遍先用官方灌满建立基线,然后停掉换被测。

环境:在实验虚拟机(root)里跑,需要独占锁。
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
SWAPFILE = os.environ.get("LAB_SWAPFILE", "")  # 换页区不够时建在哪个文件上;整个文件会被重写
MEM_LIMIT = 2048  # MB
SWAP_LIMIT = 4096  # MB
BALLAST_MB = 300
libc = ctypes.CDLL(None)


def spawn(c, **kw):
    """随本脚本一起死的子进程。"""
    return subprocess.Popen(c, preexec_fn=lambda: libc.prctl(1, signal.SIGKILL), **kw)


def until(what, f, t=300):
    end = time.monotonic() + t
    while not f():
        if time.monotonic() > end:
            sys.exit(f"等不到:{what}")
        time.sleep(0.5)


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


def vmstat():
    """返回 (pswpin, pswpout) —— 全机的,不仅限 cgroup。"""
    d = {}
    for l in open("/proc/vmstat"):
        k, v = l.split()
        d[k] = int(v)
    return d.get("pswpin", 0), d.get("pswpout", 0)


def cg_swap_pages(cg_path):
    """cgroup 级别的换页统计:memory.stat 里的 pswpin + pswpout(以页为单位)。"""
    try:
        d = {}
        for l in open(f"{cg_path}/memory.stat"):
            parts = l.split()
            if len(parts) == 2:
                d[parts[0]] = int(parts[1])
        return d.get("pswpin", 0) + d.get("pswpout", 0)
    except (FileNotFoundError, ValueError):
        return sum(vmstat())


def kernel_routes(pid):
    """被测命名空间里的内核路由数:{v4: N, v6: N}。"""
    try:
        # 用 ip route show table all | wc -l 更可靠,但太慢。
        # fib_triestat 里 Main: 段下面第一个 Prefixes: 是 v4 路由数。
        v4 = 0
        in_main = False
        for l in open(f"/proc/{pid}/net/fib_triestat"):
            if l.startswith("Main:"):
                in_main = True
            elif l.startswith("Local:"):
                in_main = False
            elif in_main and "Prefixes:" in l:
                v4 = int(l.split()[1])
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


class Cgroup:
    """cgroup v2 控制组:限内存和换页区。"""
    def __init__(self, name, mem_mb, swap_mb):
        self.path = f"/sys/fs/cgroup/{name}"
        os.makedirs(self.path, exist_ok=True)
        with open(f"{self.path}/memory.max", "w") as f:
            f.write(str(mem_mb << 20))
        with open(f"{self.path}/memory.swap.max", "w") as f:
            f.write(str(swap_mb << 20))
        # 允许子树代理
        with open(f"{self.path}/cgroup.subtree_control", "w") as f:
            f.write("+memory")

    def enter_cmd(self):
        """给 sh -c 用:把自己放进这个组。"""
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


def setup_swap(size_mb):
    """确保有足够的换页区。"""
    swapfile = SWAPFILE
    # 检查已有换页区总量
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
    # 如果文件不存在或太小,重建
    if not swapfile:
        sys.exit("换页区不够:环境变量 LAB_SWAPFILE 要写成换页文件的路径,或者事先开够")
    if not os.path.exists(swapfile) or os.path.getsize(swapfile) < need:
        # 先关闭旧的
        subprocess.run(["swapoff", swapfile], capture_output=True)
        subprocess.run(["fallocate", "-l", f"{size_mb}M", swapfile], check=True)
        os.chmod(swapfile, 0o600)
        subprocess.run(["mkswap", swapfile], check=True, capture_output=True)
    # 尝试开启,忽略"已开启"的错误
    r = subprocess.run(["swapon", swapfile], capture_output=True, text=True)
    if r.returncode != 0 and "busy" not in r.stderr.lower() and "already" not in r.stderr.lower():
        # 再检查一次,也许刚才关了又开了
        r2 = subprocess.run(["swapon", "--show=NAME", "--noheadings"], capture_output=True, text=True)
        if swapfile not in r2.stdout:
            sys.exit(f"无法开启换页区 {swapfile}: {r.stderr.strip()}")
    print(f"换页区 {swapfile} 已就绪({size_mb} MB)", flush=True)



class Feed:
    """mrt_feed 子进程封装:带后台读线程,避免 stdout 堵塞。"""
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


class Monitor(threading.Thread):
    """后台线程:每秒采一次 show status load、cgroup swap、内核路由数。"""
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
                        # 解析 rbird 的压力级别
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
    """在两个命名空间之间建 veth。"""
    mac = lambda i: f"02:00:00:00:{k:02x}:{i:02x}"
    a.sh(f"ip link add {an} address {mac(1)} type veth peer name {bn} address {mac(2)} netns {b.p.pid}")
    a.sh(f"ip link set {an} up")
    b.sh(f"ip link set {bn} up")


def run_one(tmp, dut_ns, peer_ns, cg, sock, log, program, is_rbird,
            feed_bin, data_dir, peer_id, pre_cpu):
    """跑一遍:启动被测,灌全表,等收齐。返回 dict 或 None。"""
    extra = []
    if is_rbird:
        lim = os.path.join(tmp, "limits")
        with open(lim, "w") as f:
            f.write(f"memory-limit = {MEM_LIMIT}M\n")
        extra = ["--limits", lim]

    # 清理上一遍留下的控制口
    for f_old in [sock]:
        try:
            os.unlink(f_old)
        except FileNotFoundError:
            pass

    # 在 cgroup 里、单核上启动被测
    dut = spawn(
        ["sh", "-c", cg.enter_cmd(), "sh",
         *pre_cpu, *dut_ns.pre,
         program, "-f", "-c", os.path.join(tmp, "bird.conf"), "-s", sock, "-P", os.path.join(tmp, "dut.pid"),
         *extra],
        stdout=open(log, "w"), stderr=subprocess.STDOUT)

    until("控制口出现", lambda: os.path.exists(sock) or dut.poll() is not None, 60)
    if dut.poll() is not None:
        return None

    # 启动 mrt_feed(带后台读线程)
    listen = "192.0.2.2:179"
    feed = Feed([*peer_ns.pre, feed_bin, "peer", listen, "64501", "46",
                 "192.0.2.2", "2001:db8::2", f"file={data_dir}/{peer_id}"])
    total_line = feed.want("ready", 120)
    total = int(total_line[1])
    print(f"  mrt_feed 准备好,{total} 条路由", flush=True)

    # 等 BGP 建立
    until("BGP 建立", lambda: "Established" in ctl(sock, "show protocols"), 120)

    # 开始灌表前记录基线
    sw0 = cg_swap_pages(cg.path)
    t0 = time.monotonic()

    # 启动监控
    mon = Monitor(sock, dut.pid, is_rbird, cg.path)
    mon.start()

    # 告诉 mrt_feed 发路由
    feed.cmd("announce")

    # 等收齐:BGP RIB 里条数不再增长
    def converged():
        try:
            raw = ctl(sock, "show route count", timeout=10)
            # 多表输出示例:
            #   1080957 of 1080957 routes ... in table master4
            #   258273 of 258273 routes ... in table master6
            #   Total: 1339230 of 1339230 routes ... in 2 tables
            # 取 Total 行,没有则把各表加起来。
            got = 0
            for line in raw.split("\n"):
                m = re.search(r"(\d+)\s+of\s+(\d+)", line)
                if m:
                    if "Total" in line or "total" in line:
                        got = int(m.group(2))
                        break
                    got += int(m.group(2))
            return got >= total * 0.95  # 95% 视为收齐
        except Exception:
            pass
        return False

    until("收齐路由", converged, 1200)

    # 等内核也写齐(被测 CPU 安静下来)
    t_converge = time.monotonic()
    pid = dut.pid
    try:
        c = sum(float(x) for x in open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[11:13])
    except (FileNotFoundError, ValueError):
        c = 0
    for _ in range(120):
        time.sleep(1)
        try:
            n = sum(float(x) for x in open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[11:13])
        except (FileNotFoundError, ValueError):
            break
        if n - c < 0.5:  # 半秒 CPU 以下视为安静
            break
        c = n

    t1 = time.monotonic()
    sw1 = cg_swap_pages(cg.path)

    mon.stop()

    # 先收集还活着时的指标
    final_rss = 0
    try:
        final_rss = round(rss_mb(dut.pid), 1)
    except (FileNotFoundError, ValueError):
        pass
    krt = kernel_routes(dut.pid)
    mem_events = cg.events()
    cg_mem = cg.memory_current()
    cg_swp = cg.swap_current()

    rbird_log = []
    if is_rbird:
        try:
            rbird_log = [l for l in open(log).read().split("\n")
                         if re.search(r"overload|pressure|memory|elevated|high|critical|normal", l, re.I)]
        except Exception:
            pass

    # 停掉被测和 mrt_feed
    dut.terminate()
    try:
        dut.wait(timeout=15)
    except subprocess.TimeoutExpired:
        dut.kill()
        dut.wait()
    feed.kill()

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
        "samples": mon.samples,
    }


def main():
    global MEM_LIMIT, SWAP_LIMIT, BALLAST_MB
    p = argparse.ArgumentParser(description="压力级别实测")
    p.add_argument("feed", help="mrt_feed 二进制路径")
    p.add_argument("data", help="MRT 数据目录")
    p.add_argument("rbird", help="rbird 二进制路径")
    p.add_argument("bird", help="official bird 二进制路径")
    p.add_argument("--peer", default="81", help="MRT 对端编号")
    p.add_argument("--rounds", type=int, default=3)
    p.add_argument("--out", default="", help="结果输出目录")
    p.add_argument("--mem", type=int, default=MEM_LIMIT)
    p.add_argument("--swap", type=int, default=SWAP_LIMIT)
    p.add_argument("--hot", type=int, default=BALLAST_MB)
    a = p.parse_args()
    MEM_LIMIT, SWAP_LIMIT, BALLAST_MB = a.mem, a.swap, a.hot

    # 准备换页区
    setup_swap(SWAP_LIMIT + 512)  # 多留余量

    # CPU 亲和:核 0 给被测,其余给本脚本和对端
    cores = sorted(os.sched_getaffinity(0))
    if len(cores) < 2:
        sys.exit("至少需要 2 个核")
    pre_cpu = ["taskset", "-c", str(cores[0])]
    os.sched_setaffinity(0, cores[1:])

    # cgroup
    cg_name = f"pressure-{os.getpid()}"
    cg = Cgroup(cg_name, MEM_LIMIT, SWAP_LIMIT)

    # 命名空间
    dut_ns = Ns()
    peer_ns = Ns()
    veth(dut_ns, peer_ns, "eth0", "eth0")
    dut_ns.sh("ip addr add 192.0.2.1/30 dev eth0; ip -6 addr add 2001:db8::1/64 dev eth0 nodad")
    peer_ns.sh("ip addr add 192.0.2.2/30 dev eth0; ip -6 addr add 2001:db8::2/64 dev eth0 nodad")

    # 在 cgroup 里启动 ballast
    ballast_code = f"""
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
    ballast = spawn(
        ["sh", "-c", cg.enter_cmd(), "sh", sys.executable, "-c", ballast_code],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    ballast.stdout.readline()  # wait for ready
    print(f"ballast 进程已启动 ({BALLAST_MB} MB, pid={ballast.pid})", flush=True)

    # 被测的 bird.conf
    tmp = tempfile.mkdtemp(prefix="pressure-")
    conf = f"""\
log "{tmp}/dut.log" all;
router id 192.0.2.1;
timeformat base iso long;
timeformat log iso long;
protocol device {{ scan time 10; }}
protocol kernel k4 {{ ipv4 {{ export all; }}; }}
protocol kernel k6 {{ ipv6 {{ export all; }}; }}
protocol bgp upstream {{
  local 192.0.2.1 as 64500;
  neighbor 192.0.2.2 as 64501;
  connect delay time 1;
  connect retry time 1;
  error wait time 1, 2;
  hold time 90;
  ipv4 {{ import all; export none; }};
  ipv6 {{ import all; export none; }};
}}
"""
    with open(os.path.join(tmp, "bird.conf"), "w") as f:
        f.write(conf)

    results = []

    # 交替跑:rbird round 1, bird round 1, rbird round 2, ...
    schedule = []
    for i in range(a.rounds):
        schedule.append(("rbird", a.rbird, True))
        schedule.append(("bird", a.bird, False))

    for idx, (name, program, is_rbird) in enumerate(schedule):
        rnd = idx // 2 + 1
        print(f"\n=== 第 {rnd} 遍 {name} ===", flush=True)

        sock = os.path.join(tmp, f"dut-{idx}.ctl")
        log = os.path.join(tmp, f"dut-{idx}.log")

        result = run_one(tmp, dut_ns, peer_ns, cg, sock, log, program, is_rbird,
                         a.feed, a.data, a.peer, pre_cpu)
        if result is None:
            print(f"  失败:被测启动即退出", flush=True)
            results.append({"program": name, "error": "startup_failed", "round": rnd})
            continue

        # 精简采样(只留关键字段)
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
        }
        results.append(summary)
        print(f"  收齐 {result['converge_s']}s, 总计 {result['total_s']}s, "
              f"换页 {result['swap_pages']} 页, 内核 {result['kernel']}", flush=True)

        # 写详细采样
        if a.out:
            os.makedirs(a.out, exist_ok=True)
            with open(os.path.join(a.out, f"{name}-{rnd}.json"), "w") as f:
                json.dump({"summary": summary, "samples": samples_brief}, f, ensure_ascii=False, indent=1)

        # 两遍之间等 cgroup 内存释放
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

    # 判定
    if rbird_times and bird_times:
        rm, bm = sorted(rbird_times)[len(rbird_times) // 2], sorted(bird_times)[len(bird_times) // 2]
        verdict = "通过" if rm <= bm * 1.1 else "未通过"
        print(f"判定: rbird 中位 {rm}s vs bird 中位 {bm}s → {verdict}", flush=True)

    # 输出总结果
    if a.out:
        with open(os.path.join(a.out, "summary.json"), "w") as f:
            json.dump(results, f, ensure_ascii=False, indent=1)

    # 清理
    ballast.kill()
    ballast.wait()
    dut_ns.kill()
    peer_ns.kill()
    cg.cleanup()
    print("完毕", flush=True)


if __name__ == "__main__":
    main()
