#!/usr/bin/env python3
"""OVL-002 撤销与下一跳失效的延迟:灌表途中触发,量到内核里改完;与官方同场比,不慢于官方才算过。

  withdraw_latency.py <mrt_feed> <数据目录> <rbird> <bird> [选项]
    --peer 81          MRT 对端编号(默认 81)
    --rounds 5         每个情景的有效遍数(默认 5)
    --fill-pct 40      触发时的内核 FIB 填充百分比(默认 40)
    --out 目录          结果 JSON 输出
    --tiers single     只跑 single/bulk 其中一个(默认两个都跑)
    --kinds a,b        只跑其中几种(默认三种都跑)

三种触发:
  withdraw   对端发来真的撤销报文(marker_peer.py 自己拼,不用 birdc),量到路由从内核消失
  nh-gone    下一跳所在接口断开,没有备用路由,量到内核里不再指向那个接口(删掉或改成 unreachable)
  nh-backup  同上,但另一个对端有同样的前缀、下一跳在另一个接口上,量到换成备用
两档:single 1 条;bulk 5000 条。每种都另跑一份不灌表的对照。

下一跳那两种的做法:
  - 宣告路由的会话走 eth1,下一跳在 eth2(备用的在 eth3),按递归下一跳解析到直连路由;断的只是 eth2。
    会话不断,才是下一跳失效;会话要是也断了就作废。
  - 断的是对面那一头(掉载波),不是把本机的接口关掉:本机接口一关,内核自己就把路由删了,
    量不到程序。开头先跑一次反证:被测停住时断开,5 秒后路由必须一条不少还指着 eth2。
  - 备用路由用本地优先级压低,不能用 preference:官方先比 preference 再看下一跳可不可达,
    用 preference 压低的话主路由失效了也不会换过去。
  - 直连路由和灌的表同在 master4,与真实节点一样要排同一个队。

时刻:t0 在发报文 / 关接口之前取;内核状态由 fibwatch.py 直接问(一次几十微秒)。
批量档按均匀取的 64 条(含首尾)算 delay_s;all_s 是 5000 条逐条确认完的时刻,含查询本身的时间,只当上界。
120 秒还没改完记"没改",算不过,不算作废。撤完时表已灌完、会话断过、触发前路由不齐才是作废。

退出码:0 都不慢于官方;1 有慢的、没改的,或最终状态与官方不同;3 作废。
环境:在 E5 实验虚拟机(root)里跑,需要独占锁。
"""
import argparse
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
MARKER_PEER_PY = os.path.join(HERE, "marker_peer.py")
libc = ctypes.CDLL(None)

# --- 标记前缀 ---
MARKER_SINGLE = "198.51.100.0/24"
BULK_BASE = "100.64.0.0"
BULK_BASE_INT = struct.unpack("!I", socket.inet_aton(BULK_BASE))[0]
BULK_DEFAULT = 5000
LIMIT = 120  # 秒;到这时还没改完就记"没改"
KINDS = ["withdraw", "nh-gone", "nh-backup"]


def die(why):
    """环境或参数的问题:退出码 3,不与结论混用。"""
    print("作废:" + why, flush=True)
    sys.exit(3)


def spawn_proc(c, **kw):
    return subprocess.Popen(c, preexec_fn=lambda: libc.prctl(1, signal.SIGKILL), **kw)


def until(what, f, t=300, dt=0.5):
    end = time.monotonic() + t
    while not f():
        if time.monotonic() > end:
            die(f"等不到:{what}")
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
                "net.ipv6.route.max_size=10000000 "
                "net.ipv4.conf.all.ignore_routes_with_linkdown=0 net.ipv4.conf.default.ignore_routes_with_linkdown=0; ip link set lo up")

    def sh(self, c):
        r = subprocess.run([*self.pre, "sh", "-ec", c], capture_output=True, text=True, timeout=60)
        if r.returncode:
            die(f"命名空间命令失败:{c}\n{r.stderr}")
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


def veth(a, b, an, bn, a_addrs, b_addrs, k=1):
    mac = lambda i: f"02:00:00:00:{k:02x}:{i:02x}"
    a.sh(f"ip link add {an} address {mac(1)} type veth peer name {bn} address {mac(2)} netns {b.p.pid}")
    for addr in a_addrs:
        a.sh(f"ip addr add {addr} dev {an}")
    a.sh(f"ip link set {an} up")
    for addr in b_addrs:
        b.sh(f"ip addr add {addr} dev {bn}")
    b.sh(f"ip link set {bn} up")


class Watch:
    """fibwatch.py:在被测的命名空间里问内核。"""

    def __init__(self, dut_ns, path, prefixes):
        with open(path, "w") as f:
            f.write("\n".join(prefixes) + "\n")
        self.n = len(prefixes)
        self.p = spawn_proc([*dut_ns.pre, sys.executable, "-I", os.path.join(HERE, "fibwatch.py"), path],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
        self.read()

    def read(self):
        ln = self.p.stdout.readline()
        if not ln:
            die("fibwatch.py 退出了")
        return json.loads(ln)

    def look(self):
        self.p.stdin.write("look\n")
        return self.read()

    def all_on(self, dev):
        return self.look() == {dev: self.n}

    def start(self, seconds, *states):
        """先发命令让它盯着,再触发;结果用 read() 取。"""
        self.p.stdin.write(f"until {seconds} 64 {' '.join(states)}\n")

    def kill(self):
        self.p.kill()
        self.p.wait()


def prefixes(tier, count):
    if tier == "single":
        return [MARKER_SINGLE]
    return [socket.inet_ntoa(struct.pack("!I", BULK_BASE_INT + (i << 8))) + "/24" for i in range(count)]


def build():
    """每遍重建:上一遍的被测是强杀的,全表还留在内核里,接着用会一开始就"填够了"。"""
    dut_ns, flood_ns, marker_ns = Ns(), Ns(), Ns()
    veth(dut_ns, flood_ns, "eth0", "eth0", ["192.0.2.1/30", "2001:db8::1/64"], ["192.0.2.2/30", "2001:db8::2/64"], k=1)
    veth(dut_ns, marker_ns, "eth1", "eth0", ["192.0.2.5/30", "192.0.2.17/30"], ["192.0.2.6/30", "192.0.2.18/30"], k=2)
    veth(dut_ns, marker_ns, "eth2", "hop", ["192.0.2.9/30"], ["192.0.2.10/30"], k=3)
    veth(dut_ns, marker_ns, "eth3", "bak", ["192.0.2.13/30"], ["192.0.2.14/30"], k=4)
    return dut_ns, flood_ns, marker_ns


def run_one(tmp, dut_ns, flood_ns, marker_ns, kind, tier, under_load, program, is_rbird,
            feed_bin, data_dir, peer_id, fill_pct, bulk_count, frozen=False):
    """跑一遍。frozen:触发前把被测停住,只看内核自己会不会动那些路由,返回 5 秒后的现状。"""
    T = "connect delay time 1; connect retry time 1; error wait time 1, 2; hold time 90;"
    by_hop = kind != "withdraw"
    main_dev = "eth2" if by_hop else "eth1"
    gw = "gateway recursive; " if by_hop else ""
    conf = f"""\
log "{tmp}/dut.log" all;
router id 192.0.2.1;
timeformat base iso long;
timeformat log iso long;
protocol device {{ scan time 10; }}
protocol kernel k {{ ipv4 {{ export where source = RTS_BGP; }}; }}
protocol bgp flood {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; {T}
  ipv4 {{ import all; export none; }}; }}
protocol bgp marker {{ local 192.0.2.5 as 64500; neighbor 192.0.2.6 as 64502; passive; {T}
  ipv4 {{ {gw}import all; export none; }}; }}
"""
    if by_hop:
        conf += 'protocol direct { ipv4; interface "eth2", "eth3"; check link; }\n'
    if kind == "nh-backup":
        conf += f"""protocol bgp bak {{ local 192.0.2.17 as 64500; neighbor 192.0.2.18 as 64503; passive; {T}
  ipv4 {{ {gw}import filter {{ bgp_local_pref = 90; accept; }}; export none; }}; }}
"""
    with open(f"{tmp}/bird.conf", "w") as f:
        f.write(conf)
    extra = []
    if is_rbird:
        with open(f"{tmp}/rbird.limits", "w") as f:
            f.write("memory-limit = 1G\n")
        extra = ["--limits", f"{tmp}/rbird.limits"]

    sock = f"{tmp}/dut.ctl"
    dut = spawn_proc([*dut_ns.pre, program, "-f", "-c", f"{tmp}/bird.conf", "-s", sock, "-P", f"{tmp}/dut.pid", *extra],
                     stdout=open(f"{tmp}/dut_out.log", "w"), stderr=subprocess.STDOUT)
    until("DUT 控制口出现", lambda: os.path.exists(sock) or dut.poll() is not None, 60)
    if dut.poll() is not None:
        die("被测启动即退出:" + open(f"{tmp}/dut_out.log").read()[-500:])

    pfx = prefixes(tier, bulk_count)
    base = MARKER_SINGLE.split("/")[0] if tier == "single" else BULK_BASE
    procs = []

    def peer(name, addr, asn, remote, hop):
        state = f"{tmp}/{name}_state"
        x = spawn_proc([*marker_ns.pre, sys.executable, "-B", MARKER_PEER_PY, addr, asn, remote, state,
                        "--gen-base", base, "--gen-len", "24", "--gen-count", str(len(pfx)), *(["--next-hop", hop] if hop else [])],
                       stdout=open(f"{tmp}/{name}_out.log", "w"), stderr=subprocess.STDOUT)
        procs.append(x)
        until(f"{name} 宣告完成", lambda: x.poll() is not None or phase(state) == "announced", 120, 0.1)
        if x.poll() is not None:
            die(f"{name} 对端退出:" + open(f"{tmp}/{name}_out.log").read()[-500:])
        return state

    def phase(state):
        try:
            return json.load(open(state)).get("phase")
        except (FileNotFoundError, ValueError):
            return None

    def session():
        """会话那一行,带建立时刻:前后一样才说明中间没断过。"""
        return [ln.split() for ln in ctl(sock, "show protocols").split("\n") if ln.startswith(("marker ", "bak "))]

    watch = Watch(dut_ns, f"{tmp}/prefixes", pfx)
    procs.append(watch.p)
    state = peer("marker", "192.0.2.6", "64502", "192.0.2.5", "192.0.2.10" if by_hop else None)
    if kind == "nh-backup":
        peer("bak", "192.0.2.18", "64503", "192.0.2.17", "192.0.2.14")
        until("备用路由收齐", lambda: re.search(r"(\d+) of", ctl(sock, "show route count protocol bak table master4"))[1] == str(len(pfx)), 60, 0.2)
    until(f"标记路由在内核里且走 {main_dev}", lambda: watch.all_on(main_dev), 60, 0.2)

    cut = None
    if by_hop:
        cut = spawn_proc([*marker_ns.pre, sys.executable, "-I", os.path.join(HERE, "linkcut.py"), "hop"],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
        procs.append(cut)
        if cut.stdout.readline().strip() != "ready":
            die("linkcut.py 没起来")

    def finish():
        for x in procs:
            x.kill()
            x.wait()
        dut.kill()
        dut.wait()

    if frozen:
        os.kill(dut.pid, signal.SIGSTOP)
        cut.stdin.write("go\n")
        cut.stdout.readline()
        time.sleep(5)
        seen = (watch.look(), "NO-CARRIER" in dut_ns.sh("ip -o link show eth2"))
        finish()
        return seen

    feed, total = None, 0
    if under_load:
        feed = Feed([*flood_ns.pre, feed_bin, "peer", "192.0.2.2:179", "64501", "46",
                     "192.0.2.2", "2001:db8::2", f"file={data_dir}/{peer_id}"])
        procs.append(feed.p)
        total = int(feed.want("ready", 120)[1])
        until("灌表会话建立", lambda: "Established" in ctl(sock, "show protocols flood"), 60, 0.1)
    before = session()
    if feed:
        feed.cmd("announce")
        target = int(total * fill_pct / 100)
        until(f"FIB 达到 {fill_pct}%", lambda: fib_v4(dut.pid) >= target, 600, 0.05)
    at_trigger = fib_v4(dut.pid)
    held = watch.all_on(main_dev)  # 触发前必须都还在原来的路上

    # 触发
    watch.start(LIMIT, *{"withdraw": ["none"], "nh-gone": ["none", "unreachable"], "nh-backup": ["eth3"]}[kind])
    if by_hop:
        cut.stdin.write("go\n")
        t0 = float(cut.stdout.readline())
    else:
        with open(state + ".cmd", "w") as f:
            f.write("withdraw")
        until("marker 发出撤销", lambda: phase(state) == "withdrawn", 30, 0.01)
        t0 = json.load(open(state))["t0"]
    r = watch.read()
    at_done = later = fib_v4(dut.pid)
    if under_load:
        time.sleep(3)
        later = fib_v4(dut.pid)
    ends, after = watch.look(), session()

    why = []
    if not held:
        why.append("触发前标记路由不齐")
    if not before or before != after or any("Established" not in x for x in after):
        why.append(f"会话断过:{before} → {after}")
    if under_load and r["ok"] and later <= at_done + 1000:
        why.append("改完时已经灌完")
    result = {
        "kind": kind, "tier": tier, "under_load": under_load, "valid": not why, "why": why,
        "stuck": not r["ok"], "left": r["left"],
        "delay_s": round(r["t"] - t0, 6) if r["ok"] else LIMIT, "all_s": round(r["all_t"] - t0, 6) if r["ok"] else LIMIT,
        "ends": ends, "fib_at_trigger": at_trigger, "fib_at_done": at_done, "fib_3s_later": later,
        "total": total, "rss_mb": round(rss_mb(dut.pid), 1),
    }
    finish()
    return result


def main():
    p = argparse.ArgumentParser(description="OVL-002 撤销与下一跳失效的延迟")
    p.add_argument("mrt_feed", help="mrt_feed 二进制路径")
    p.add_argument("data_dir", help="MRT 数据目录")
    p.add_argument("rbird", help="rbird 二进制路径")
    p.add_argument("bird", help="官方 bird 二进制路径")
    p.add_argument("--peer", type=int, default=81)
    p.add_argument("--rounds", type=int, default=5, help="每个情景的有效遍数")
    p.add_argument("--fill-pct", type=int, default=40, help="FIB 填充百分比")
    p.add_argument("--out", default="/root/lab/withdraw-latency")
    p.add_argument("--tiers", choices=["single", "bulk", "both"], default="both")
    p.add_argument("--kinds", default=",".join(KINDS))
    p.add_argument("--bulk-count", type=int, default=BULK_DEFAULT)
    a = p.parse_args()
    kinds = a.kinds.split(",")
    if set(kinds) - set(KINDS) or a.rounds < 1 or not 64 <= a.bulk_count <= 16384:
        p.error("--kinds / --rounds / --bulk-count 不对")
    import onelock
    onelock.need()
    os.makedirs(a.out, exist_ok=True)
    tiers = ["single", "bulk"] if a.tiers == "both" else [a.tiers]
    programs = [("rbird", a.rbird, True), ("bird", a.bird, False)]

    def once(kind, tier, load, prog, is_rbird, **kw):
        tmp = tempfile.mkdtemp(prefix=f"wl-{kind}-{tier}-")
        nss = build()
        try:
            return run_one(tmp, *nss, kind, tier, load, prog, is_rbird,
                           a.mrt_feed, a.data_dir, a.peer, a.fill_pct, a.bulk_count, **kw)
        finally:
            for ns in nss:
                ns.kill()

    if set(kinds) - {"withdraw"}:
        seen = once("nh-gone", "bulk", False, a.bird, False, frozen=True)
        if seen != ({"eth2": a.bulk_count}, True):
            die(f"反证不成立:被测停住时断开下一跳接口,5 秒后(路由现状, 载波已掉)= {seen}")
        print("反证:被测停住时断开接口,载波没了,内核自己一条没动", flush=True)

    bad, table = [], {}
    for kind in kinds:
        for tier in tiers:
            for load in (True, False):
                name = f"{kind}-{tier}-{'load' if load else 'baseline'}"
                print(f"\n=== {name} ===", flush=True)
                got = {"rbird": [], "bird": []}
                n = 0
                while min(len([r for r in x if r["valid"]]) for x in got.values()) < a.rounds:
                    n += 1
                    if n > 3 * a.rounds:
                        die(f"{name}:作废太多")
                    for who, prog, is_rbird in programs:
                        if len([r for r in got[who] if r["valid"]]) >= a.rounds:
                            continue
                        r = once(kind, tier, load, prog, is_rbird)
                        r.update(program=who, round=n)
                        got[who].append(r)
                        with open(f"{a.out}/{name}-{who}-{n}.json", "w") as f:
                            json.dump(r, f, indent=1, ensure_ascii=False)
                        print(f"  第 {n} 遍 {who}:{'有效' if r['valid'] else '作废 ' + str(r['why'])},"
                              f"{'没改,剩 %d 条' % r['left'] if r['stuck'] else '%.4f 秒(全部 ≤ %.4f)' % (r['delay_s'], r['all_s'])},"
                              f"最终 {r['ends']},FIB {r['fib_at_trigger']}→{r['fib_at_done']}→{r['fib_3s_later']}", flush=True)
                        time.sleep(2)
                row = {}
                for who, x in got.items():
                    ok = [r for r in x if r["valid"]]
                    d = sorted(r["delay_s"] for r in ok)
                    row[who] = {"valid": len(ok), "void": len(x) - len(ok), "delays": d, "median_s": d[len(d) // 2], "max_s": d[-1],
                                "stuck": sum(r["stuck"] for r in ok), "ends": sorted({json.dumps(r["ends"], sort_keys=True) for r in ok})}
                table[name] = row
                r, b = row["rbird"], row["bird"]
                print(f"  中位:rbird {r['median_s']:.4f},官方 {b['median_s']:.4f};最长 {r['max_s']:.4f} / {b['max_s']:.4f};"
                      f"有效 {r['valid']}/{b['valid']},作废 {r['void']}/{b['void']}", flush=True)
                if r["stuck"]:
                    bad.append(f"{name}:rbird 有 {r['stuck']} 遍没改")
                if b["stuck"]:
                    die(f"{name}:官方也有 {b['stuck']} 遍没改,用例本身有问题")
                if r["ends"] != b["ends"]:
                    bad.append(f"{name}:最终状态不同,rbird {r['ends']},官方 {b['ends']}")
                if load and r["median_s"] > b["median_s"]:
                    bad.append(f"{name}:rbird 中位 {r['median_s']:.4f} 秒,慢于官方 {b['median_s']:.4f} 秒")

    with open(f"{a.out}/summary.json", "w") as f:
        json.dump(table, f, indent=1, ensure_ascii=False)
    print("\n" + ("不过:\n  " + "\n  ".join(bad) if bad else "都不慢于官方,最终状态相同"), flush=True)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    try:
        main()
    except Exception:  # 不让它以 1 退出,免得和"不过"混
        import traceback
        traceback.print_exc()
        die("脚本出错")
