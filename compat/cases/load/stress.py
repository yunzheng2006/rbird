#!/usr/bin/env python3
"""响应时限与过载。没有"标准答案",按需求清单里的阈值判定;官方 bird 的数字只作参照。

  python3 -B compat/cases/load/stress.py --impl bird|rbird [--routes 1000000] [--cpus 2] [--hog] [--secs 60] [--json 文件]

被测进程 a:一个 OSPFv2 邻居带 BFD(对端官方 bird)、一条灌全表并不停变动的 eBGP、一条普通 eBGP(看我方宣告变没变)。
缺省不写内核;--kernel 把整张表也写进内核,写完才开始限内存,撤掉压力后内核也要逐前缀补齐。--hog 另起抢 CPU 与内存的程序。--squeeze:灌完后把被测进程和一个反复申请内存的程序关进同一个 cgroup,
上限只比被测进程当时的用量多 --room MB,不许换页;看进程死没死、cgroup 里被测进程有没有被 OOM 杀掉。
--squeeze --hog --quota 核数:内存顶到上限、CPU 被 cgroup 限住、旁边还有程序抢核,三样同时来(OVL-025)。
"""
import argparse
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "../../harness"), os.path.join(HERE, "..")]
import lab  # noqa: E402
from common import every, head, link  # noqa: E402

DUT = head(1) + """
protocol bfd { interface "*" { min rx interval 200 ms; min tx interval 200 ms; multiplier 5; }; }
protocol ospf v2 core4 { ipv4 { import all; export none; }; area 0 { stubnet 198.18.255.1/32 { cost 1; }; interface "o0" { type ptp; cost 10; bfd yes; }; }; }
protocol static own { ipv4; route 198.51.100.0/24 unreachable { bgp_large_community.add((64500, 27, 7)); }; route 203.0.113.0/24 unreachable; }
filter imp {
  if net.len > 24 || bgp_path ~ [= * 64500 * =] then reject;
  bgp_large_community.delete([(64500, *, *)]);
  bgp_local_pref = 100;
  bgp_large_community.add((64500, 27, 5));
  accept;
}
protocol bgp full { local 192.0.2.5 as 64500; neighbor 192.0.2.6 as 64501; hold time 90; ipv4 { import filter imp; export where proto = "own"; }; }
protocol bgp small { local 192.0.2.9 as 64500; neighbor 192.0.2.10 as 64502; hold time 90; ipv4 { import all; export where proto = "own"; }; }
"""
# (命令, 上限秒数, 间隔秒数, 需求编号)
PROBES = [
    (("show", "ospf", "neighbors"), 1, 0.5, "CMD-080"),
    (("-r", "show", "route", "198.18.255.2/32", "protocol", "core4", "primary"), 2, 1, "CMD-081"),
    (("-r", "show", "ospf", "topology", "core4"), 2, 1, "CMD-081"),
    (("show", "protocols"), 20, 1, "CMD-082"),
    (("show", "route", "count"), 20, 5, "CMD-082"),
    (("-r", "show", "route", "protocol", "small"), 8, 10, "CMD-083"),
    (("-r", "show", "route", "where", "(64500, 27, 7) ~ bgp_large_community"), 30, 20, "CMD-083"),
]
# 反复申请、写满、放掉:一直顶着 cgroup 的上限。它自己先被 OOM 杀;杀了就在组外再起一个补进去,不然杀过一次压力就没了
MEMHOG = """import os, signal, sys, time
while 1:
    if not (kid := os.fork()):
        import ctypes
        ctypes.CDLL(None).prctl(1, signal.SIGKILL)
        # 先标成头一个该杀的再进组:反过来的话,刚进组那一刻内核会挑中被测
        open("/proc/self/oom_score_adj", "w").write("1000")
        open(sys.argv[1] + "/cgroup.procs", "w").write(str(os.getpid()))
        while 1:
            b = bytearray(int(sys.argv[2]) << 20)
            for i in range(0, len(b), 4096): b[i] = 1
            time.sleep(0.05)
            del b
    os.waitpid(kid, 0)
    if sys.argv[3:] == ["once"]: break
    time.sleep(0.2)
"""
HOG = "import os,time\nif os.fork():\n b=bytearray(200<<20)\n while 1:\n  for i in range(0,len(b),4096): b[i]=1\nwhile 1: pass\n"


def nets(count):
    """与 inject.py 发的前缀次序相同。"""
    n, base = 0, 1 << 24
    while n < count:
        if base >> 24 in (10, 127, 198, 192):
            base += 1 << 24
            continue
        yield (24, base >> 24, base >> 16 & 255, base >> 8 & 255)
        base += 256
        n += 1


def recover(o, d, a, f, state, inj, t0):
    """压力撤掉后,多少秒回到与对端最后发出的完全相同:逐前缀比,连属性是哪一版也比。一直不同返回 None。
    危急时停收 eBGP 新前缀(OVL-009),撤了再宣告的也算新的;降级后才逐个会话刷新取回(OVL-011)。记录里能分清:
    还没处理完(队列有字节)、主动拒收(No new routes、拒收计数)、先后颠倒(队列空、没有拒收,条数或版本却不对)。"""
    names = [".".join(map(str, x[1:])) + ".0/24" for x in nets(o.routes)]
    lost, stale = [], []
    while time.monotonic() - t0 < 400:
        t = round(time.monotonic() - t0, 1)
        n = d("show route protocol full count").text.split("\n")[0].split()[0]
        i = inj()
        if o.impl == "rbird":
            print("状态:", [x.strip() for x in d("show status load").text.split("\n") if re.search("level|updates|routes", x)])
        q = [x.split()[1:3] for x in f.sh(["ss", "-tnH", "dst", "192.0.2.5"]).split("\n") if x], [x.split()[1:3] for x in a.sh(["ss", "-tnH", "dst", "192.0.2.6"]).split("\n") if x]
        print(f"补全:{t} 秒 {n} 条;对端累计宣告 {i.get('ann')} 撤销 {i.get('wd')} 收到刷新 {i.get('refresh', 0)} 次;套接字队列 发端{q[0]} 收端{q[1]}")
        print("计数:", [re.sub(" +", " ", x.strip()) for x in d("show protocols all full").text.split("\n") if re.search("Routes:|Import (updates|withdraws)", x)], flush=True)
        if n == str(o.routes) and not i.get("unsent") and os.path.exists(state + ".last"):
            with open(state + ".last") as fh:
                last = json.load(fh)
            have = {}
            for x in d("show route protocol full").text.split("\n"):
                if m := re.match(r"(\S+/24) .*\[AS(\d+)\S\]$", x.strip()):
                    have[m[1]] = int(m[2])
            lost = [k for k, x in enumerate(names) if x not in have]
            # 改过的那几版,路径末尾是 70000 + 版本;没改过的末尾小于 60000
            stale = [k for k, x in enumerate(names) if x in have and (have[x] - 70000 if have[x] >= 70000 else 0) != last[k // 6]]
            if not lost and not stale:
                print("逐条相同,用了", t, "秒")
                return t
            print("条数够了但不同:缺", len(lost), "版本不对", len(stale), "例", [(names[k], have.get(names[k]), last[k // 6]) for k in (lost + stale)[:8]])
        time.sleep(3)
    got = {x.split()[0] for x in d("show route protocol full").text.split("\n") if "/24" in x}
    lost = [k for k, x in enumerate(names) if x not in got]
    print("400 秒后仍不同:缺", len(lost), "条,前 40 个序号(每 6 条同一报文)", lost[:40], "例", [names[k] for k in lost[:6]], ";版本不对", len(stale))
    return None


def main():
    import threading
    ap = argparse.ArgumentParser()
    ap.add_argument("--impl", required=True)
    ap.add_argument("--routes", type=int, default=1000000)
    ap.add_argument("--cpus", type=int, default=2)
    ap.add_argument("--hog", action="store_true")
    ap.add_argument("--secs", type=int, default=60)
    ap.add_argument("--json")
    ap.add_argument("--fill", action="store_true", help="只看灌表(加 --kernel 则到写完内核)用了多少 CPU、慢在等还是在算,打印完就走,不判")
    ap.add_argument("--mute", action="store_true", help="期间不敲控制口:分清 CPU 是不是花在答查询上")
    ap.add_argument("--squeeze", action="store_true")
    ap.add_argument("--back", type=int, default=10, help="压力撤掉后多少秒内必须补全;官方实测 ≤ 6.7 秒(含用例自己等停稳的 5 秒)")
    ap.add_argument("--room", type=int, default=60)
    ap.add_argument("--once", action="store_true", help="抢内存的程序被杀一次就不再起;缺省一直补,压力不断,但杀的次数多了被测迟早也会被挑中")
    ap.add_argument("--brim", action="store_true", help="抢内存的程序要满剩余的空间;缺省要 95%%,被测自己不涨就顶不到上限")
    ap.add_argument("--cap", type=int, help="--squeeze 的上限直接给多少 MB,不按已用加 --room 算:几份程序要在同一上限下比时用")
    ap.add_argument("--kernel", action="store_true", help="整张表写进内核")
    ap.add_argument("--quota", type=float, default=0, help="另用 cpu.max 限住被测进程那个组,单位是核;0 是不限,只绑核")
    ap.add_argument("--late-pin", action="store_true", help="启动后才绑核(旧测法,线程数按整机核数定),只为和旧数对照")
    ap.add_argument("--shared", action="store_true", help="与抢占程序同在一个 cgroup;默认守护进程自己一个组,与 systemd 服务一样")
    ap.add_argument("--import-table", action="store_true", help="灌表通道开 import table:改导入过滤器时在本地重放,不请对端重发")
    o = ap.parse_args()
    if o.quota and o.shared:
        ap.error("--quota 要自己一个组")
    dut = DUT.replace("import filter imp;", "import table on; import filter imp;") if o.import_table else DUT
    if o.kernel:
        dut += "protocol kernel k4 { kernel table 3100; scan time 20; ipv4 { import none; export where proto = \"full\"; }; }\n"
    began = time.time()
    with lab.Lab() as l:
        a, p, f, s = (l.node(x) for x in ("a", "p", "f", "s"))
        link(a, p, "o0", "o0", ["192.0.2.1/30"], ["192.0.2.2/30"], 1)
        link(a, f, "f0", "f0", ["192.0.2.5/30"], ["192.0.2.6/30"], 2)
        link(a, s, "s0", "s0", ["192.0.2.9/30"], ["192.0.2.10/30"], 3)
        dp = p.daemon("bird", head(2) + """debug protocols { events };
protocol bfd { interface "*" { min rx interval 200 ms; min tx interval 200 ms; multiplier 5; }; }
protocol ospf v2 o { ipv4 { import all; export none; }; area 0 { stubnet 198.18.255.2/32 { cost 1; }; interface "o0" { type ptp; cost 10; bfd yes; }; }; }
""")
        ds = s.daemon("bird", head(3) + """debug protocols { states, routes };
protocol static x { ipv4; route 198.18.77.0/24 unreachable; }
protocol bgp a { local 192.0.2.10 as 64502; neighbor 192.0.2.9 as 64500; hold time 90; connect delay time 1; ipv4 { import all; export where proto = "x"; }; }
""")
        cg = None
        if o.shared and o.squeeze:
            ap.error("--squeeze 要自己一个组")
        if not o.shared:
            # 从启动起就在自己的组里:内存记在申请时所在的组,过载检测也只在启动时认一次自己的组
            cg = f"/sys/fs/cgroup/compat-stress-{os.getpid()}"
            os.mkdir(cg)
            with open(f"/proc/{a.p.pid}/cgroup") as fh:
                home = "/sys/fs/cgroup" + fh.read().strip().split("::", 1)[1]
            for k, v in ((f"{cg}/memory.swap.max", "0"), (f"{cg}/memory.max", "1G" if o.cpus < 3 else "6G"), (f"{cg}/cgroup.procs", str(a.p.pid)), *([(f"{cg}/cpu.max", f"{int(o.quota * 100000)} 100000")] if o.quota else [])):
                with open(k, "w") as fh:
                    fh.write(v)
        cpus = sorted(os.sched_getaffinity(0))[: o.cpus]
        whole = os.sched_getaffinity(a.p.pid)
        if not o.late_pin:
            # 先绑核再启动:线程数是启动时按可用核数定的
            os.sched_setaffinity(a.p.pid, cpus)
        d = a.daemon(o.impl, dut)
        os.sched_setaffinity(a.p.pid, whole)
        if cg:
            with open(f"{home}/cgroup.procs", "w") as fh:
                fh.write(str(a.p.pid))
        pid = d.pid()
        nthr = len(os.listdir(f"/proc/{pid}/task"))
        for th in os.listdir(f"/proc/{pid}/task"):
            os.sched_setaffinity(int(th), cpus)
        d.wait_proto("small")
        lab.wait_until("OSPF", lambda: "Full/" in d("show ospf neighbors").text, 60)
        # 邻居到 Full 之后路由还要等一轮计算
        lab.wait_until("OSPF 路由", lambda: d("show route 198.18.255.2/32 protocol core4 primary").code == 0, 30)
        marks = {"p": len(dp.log()), "s": len(ds.log())}
        if o.hog:
            for _ in range(o.cpus):
                a.ask(op="spawn", argv=["taskset", "-c", ",".join(map(str, cpus)), "python3", "-c", HOG], cwd="/", output="/dev/null")
        state = f"{f.dir}/inj"
        if o.kernel:
            # 等内核写完的这段先别改:对端一灌完就不停地改,谁写内核慢谁就得多收几十秒的改动,看着像灌表多烧 CPU
            with open(state + ".cmd", "w") as fh:
                fh.write("quiet")
        f.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "inject.py"), "192.0.2.6", "64501", "192.0.2.5", str(o.routes), state], cwd="/", output=f"{f.dir}/err")
        lat, stop, dead = {i: [] for i in range(len(PROBES))}, threading.Event(), []

        def probe(i):
            cmd, _, gap, _ = PROBES[i]
            while not stop.is_set():
                t0 = time.monotonic()
                try:
                    r = a.run([lab.BIRDC, "-s", d.sock, *cmd], timeout=60)
                    ok = r["rc"] == 0
                except Exception as e:  # noqa: BLE001 超时与进程没了都算没答
                    ok = False
                    dead.append(f"{' '.join(cmd)}: {type(e).__name__}")
                lat[i].append((time.monotonic() - t0, ok))
                stop.wait(gap)

        ths = [threading.Thread(target=probe, args=(i,), daemon=True) for i in range(len(PROBES))]
        t0 = time.monotonic()
        for x in ths:
            if not o.mute:
                x.start()

        def inj():
            try:
                with open(state) as fh:
                    return json.load(fh)
            except (OSError, ValueError):
                return {}

        def fib():
            return {x.split()[0] for x in a.sh(["ip", "-4", "route", "show", "table", "3100"], timeout=120).split("\n") if "/24" in x}

        def sched():
            """各线程到现在用了几秒 CPU、排队等核等了几秒(被 cpu.max 停住的也在内)。"""
            v = {}
            for th in os.listdir(f"/proc/{pid}/task"):
                try:
                    name = open(f"/proc/{pid}/task/{th}/comm").read().strip()
                    c, w = (int(x) / 1e9 for x in open(f"/proc/{pid}/task/{th}/schedstat").read().split()[:2])
                except (OSError, ValueError):
                    continue
                x = v.setdefault(name, [0, 0])
                x[0], x[1] = x[0] + c, x[1] + w
            return v

        peak, loaded, wrote, fill = 0, None, None, None
        while True:
            time.sleep(1)
            if d.pid() is None:
                break
            try:
                peak = max(peak, d.rss_kb())
            except (OSError, TypeError):  # 正在退出:下一轮就看得到没了
                continue
            if loaded is None and inj().get("phase") == ("quiet" if o.kernel else "churn"):
                if o.kernel:
                    # 内核里的路由也记在这个组的账上,没写完就限等于上限定低了
                    end = time.monotonic() + 300
                    while len(fib()) < o.routes * 0.99 and time.monotonic() < end and d.pid():
                        time.sleep(3)
                    wrote = round(time.monotonic() - t0, 1)
                loaded = time.monotonic() - t0
                if d.pid():
                    # 剩下的是自己在歇:没活干,或到了自己的限额
                    fill = {k: {"CPU": round(c, 1), "等核": round(w, 1), "歇着": round(max(loaded - c - w, 0), 1)} for k, (c, w) in sorted(sched().items(), key=lambda x: -x[1][0]) if c >= 0.1}
                if o.fill:
                    print("灌表", json.dumps({"实现": o.impl, "秒": round(loaded, 1), "对端宣告过": inj().get("ann"), "CPU 合计": fill and round(sum(x["CPU"] for x in fill.values()), 1), "各线程": fill}, ensure_ascii=False), flush=True)
                    l.close()
                    os._exit(0)
                if o.kernel:
                    with open(state + ".cmd", "w") as fh:
                        fh.write("churn")
                if o.squeeze:
                    with open(f"{cg}/memory.current") as fh:
                        used = int(fh.read()) >> 20
                    lim = o.cap or used + o.room
                    room = max(lim - used, 20)
                    with open(f"{cg}/memory.max", "w") as fh:
                        fh.write(f"{lim}M")
                    a.ask(op="spawn", argv=["python3", "-c", MEMHOG, cg, str(int(room * (1 if o.brim else 0.95))), *(["once"] if o.once else [])], cwd="/", output=f"{a.dir}/errhog")
            if (loaded and time.monotonic() - t0 > loaded + o.secs) or time.monotonic() - t0 > 900:
                break
        alive, squeezed = d.pid() is not None, {}
        if o.squeeze:
            oom = lab.oom_report(cg, began)
            print("OOM 记录:", json.dumps(oom, ensure_ascii=False), flush=True)
            for k, x in enumerate(kills := oom.get("OOM", [])):
                if x.get("进程号") == pid:
                    prev = next((y for y in reversed(kills[:k]) if y.get("进程号") != pid and "时刻" in y), None)
                    share = round(x["用量 MB"] / x["上限 MB"] * 100, 1) if x.get("上限 MB") else None
                    gap = round((x["时刻"] - prev["时刻"]) * 1000, 1) if prev else None
                    kind = "空当" if share is not None and share < 90 and gap is not None and gap <= 1000 else "其余"
                    print("主进程被杀:", json.dumps({"归类": kind, "用量占上限 %": share if share is not None else "没记下", "前一个被杀的": prev and prev["杀了"], "隔几毫秒": gap}, ensure_ascii=False), flush=True)
            if not alive:
                # 像服务管理器那样马上重起,上限不动:能不能自己回来
                again = time.monotonic()
                with open(state + ".cmd", "w") as fh:
                    fh.write("quiet")  # 对端一边改一边撤的话,条数永远对不齐
                try:
                    with open(f"{cg}/cgroup.procs", "w") as fh:
                        fh.write(str(a.p.pid))
                    os.sched_setaffinity(a.p.pid, cpus)
                    d.start()
                    os.sched_setaffinity(a.p.pid, whole)
                    with open(f"{home}/cgroup.procs", "w") as fh:
                        fh.write(str(a.p.pid))
                    lab.wait_until("路由全回来", lambda: d.pid() is None or d("show route protocol full count").text.startswith(f"{o.routes} of"), 120, 0.5)
                    print("被杀后重起:", "又没了" if d.pid() is None else f"{time.monotonic() - again:.1f} 秒路由全回来", flush=True)
                except (OSError, lab.Fail) as e:
                    print("被杀后重起:没回来", str(e)[:200], flush=True)
            with open(f"{cg}/memory.events") as fh:
                squeezed = {k: int(v) for k, v in (x.split() for x in fh)}
            with open(f"{cg}/cpu.stat") as fh:
                stat = dict(x.split() for x in fh)
            squeezed["被限 CPU 的次数"], squeezed["被限的秒数"] = int(stat.get("nr_throttled", 0)), round(int(stat.get("throttled_usec", 0)) / 1e6, 1)
            with open(f"{cg}/memory.peak") as fh:
                squeezed["峰值 MB"] = int(fh.read()) >> 20
            squeezed["上限 MB"], squeezed["开始限时已用 MB"] = lim, used
            with open(f"{cg}/memory.max", "w") as fh:
                fh.write("max")
            released, back = time.monotonic(), None
        with open(state + ".cmd", "w") as fh:
            fh.write("quiet")
        stop.set()
        time.sleep(1)
        i = inj()
        n = None
        if alive:
            # 条数会恰好路过总数:等灌表那头全发完、并且条数连续 4 秒不变,再取数
            last, since, end = None, time.monotonic(), time.monotonic() + 120
            while time.monotonic() - since < 4 and time.monotonic() < end:
                st, now = inj(), d("show route protocol full count").text.split("\n")[0]
                if now != last or st.get("phase") != "quiet" or st.get("unsent"):
                    last, since = now, time.monotonic()
                time.sleep(0.5)
            n = d("show route protocol full count").text.split("\n")[0]
            if o.squeeze:
                back = recover(o, d, a, f, state, inj, released)
        same = None
        if alive and o.kernel:
            want = {".".join(map(str, x[1:])) + ".0/24" for x in nets(o.routes)}
            end = time.monotonic() + 60
            while (same := fib()) != want and time.monotonic() < end:
                time.sleep(2)
            print("内核里缺", len(want - same), "条,多", len(same - want), "条")
            same = same == want
        time.sleep(2)
        extra = {}
        if alive:
            # 客户端问完就走:遍历要马上停,不能把整张表算完
            c = d.ctl()
            c.send("show route all")
            time.sleep(0.3)
            c.close()
            time.sleep(0.3)
            k0 = d.cpu_seconds()
            time.sleep(3)
            extra["客户端走后 3 秒里的 CPU 秒数"] = round(d.cpu_seconds() - k0, 2)
            k0 = d.cpu_seconds()
            time.sleep(10)
            extra["空闲 10 秒里的 CPU 秒数"] = round(d.cpu_seconds() - k0, 2)
            for w, text in (("一字不改", dut), ("改导入过滤器", dut.replace("bgp_local_pref = 100;", "bgp_local_pref = 110;"))):
                d.write(text)
                t1 = time.monotonic()
                d("configure")
                lab.wait_until("重配置", lambda: d("configure status").text.startswith("Daemon is up"), 120, 0.02)
                extra[f"configure({w})秒数"] = round(time.monotonic() - t1, 2)
            def threads():
                v = {}
                for th in os.listdir(f"/proc/{pid}/task"):
                    try:
                        with open(f"/proc/{pid}/task/{th}/stat") as fh:
                            name, w = fh.read().split("(", 1)[1].rsplit(")", 1)
                    except OSError:
                        continue
                    w = w.split()
                    v[name] = v.get(name, 0) + (int(w[11]) + int(w[12])) / os.sysconf("SC_CLK_TCK")
                return v

            loads, halt = [], threading.Event()

            def watch():
                # rbird 专有:级别没变时日志没有新行,所以直接问;最长停顿读一次就清零
                while not halt.is_set():
                    try:
                        loads.append((round(time.monotonic() - t1, 1), inj().get("out_mb"), " ; ".join(x.strip() for x in d("show status load").text.split("\n") if re.search("level|reason|stall|delay|cpu|memory", x, re.I))))
                    except OSError:
                        pass
                    halt.wait(1)

            if o.impl == "rbird":
                print("压力阶段的过载状态:", d("show status load").text.replace("\n", " ; "))
                threading.Thread(target=watch, daemon=True).start()
            k0 = threads()

            def redone():
                # 限着 CPU 时这条命令自己就可能几十秒没答:当作还没算完,不能让后面的判定都没了
                try:
                    return d("show route where bgp_local_pref = 100 && proto = \"full\" count").text.startswith("0 of")
                except OSError:
                    return False

            try:
                lab.wait_until("重算完", redone, 200, 1)
                wall = time.monotonic() - t1
            except lab.Fail:
                wall = float("inf")
            halt.set()
            time.sleep(1.2)
            i2, w1 = inj(), time.time() - (time.monotonic() - t1)
            if i2.get("refresh_at"):
                # 对端程序不绑核,不和被测抢那几个核
                extra["请对端重发"] = {"第几秒收到请求": round(i2["refresh_at"] - w1, 1), "第几秒发完": i2.get("resent_at") and round(i2["resent_at"] - w1, 1), "MB": i2.get("resent_mb")}
            if loads:
                extra["重算期间的过载状态"] = loads[:60]
            extra["过滤器全部重算完的秒数"] = round(wall, 1)
            used = {n: round(v - k0.get(n, 0), 2) for n, v in threads().items() if v - k0.get(n, 0) >= 0.05}
            # 墙钟远大于用掉的 CPU:不是在算,是在等(主动放慢或抢不到核)
            extra["重算期间各线程 CPU 秒"] = {"合计": round(sum(used.values()), 1), **dict(sorted(used.items(), key=lambda x: -x[1]))}
        lp, ls = dp.log()[marks["p"]:], ds.log()[marks["s"]:]
        # 四种都在对端(官方)的日志里数;关闭之后必须都看得到,否则前面的 0 次不算数
        CUT = {"OSPF 离开 Full": (dp, "changed state from Full"), "BFD 离开 Up": (dp, "changed state from Up"), "普通会话停下": (ds, "a: State changed to (?:stop|start|down)"), "普通会话的路由没了": (ds, r"\ba\.ipv4 > removed")}
        count = lambda text: {k: len(re.findall(v, text[x is ds])) for k, (x, v) in CUT.items()}
        cuts = count((lp, ls))
        extra["压力期间对端日志里"] = cuts
        res = {
            "进程没死": (alive, "OVL-020"),
            "OSPF/BFD 没断": (alive and not cuts["OSPF 离开 Full"] and not cuts["BFD 离开 Up"], "OVL-021"),
            "灌表会话没断": (i.get("drops") == 0 and i.get("notify") is None, "OVL-022"),
            "普通会话没断": (alive and not cuts["普通会话停下"], "OVL-022"),
            "对外宣告没变": (alive and not cuts["普通会话的路由没了"] and i.get("withdraws_in") == 0, "OVL-023"),
            "压力过后补全": (bool(n) and n.startswith(f"{o.routes} of "), "OVL-024"),
            **({f"压力撤掉后 {o.back} 秒内与对端发出的逐条相同(实际 {back} 秒)": (back is not None and back <= o.back, "OVL-024")} if o.squeeze and alive else {}),
        }
        if alive:
            t1 = time.monotonic()
            rc = d.stop(timeout=120)
            extra["关闭耗时"], extra["退出码"] = round(time.monotonic() - t1, 1), rc
            end = time.monotonic() + 60
            while not every((seen := count((dp.log()[marks["p"]:], ds.log()[marks["s"]:]))).values(), bool, len(CUT)) and time.monotonic() < end:
                time.sleep(0.5)
            extra["关闭后对端日志里"] = seen
            res["真断了日志里看得到"] = (every(seen.values(), bool, len(CUT)), "OVL-021…023")
            res["关闭 ≤ 90 秒"] = (extra["关闭耗时"] <= 90 and rc == 0, "LIFE-018")
            res["客户端走后不再算"] = (extra["客户端走后 3 秒里的 CPU 秒数"] < 0.5, "RIB-009")
        if o.kernel:
            res["写完内核才限的内存"] = (bool(wrote) and wrote < 300, "OVL-025")
            res["压力过后内核逐前缀补齐"] = (bool(same), "OVL-024")
        if o.squeeze:
            # 没顶到上限就等于没测
            if o.brim:
                res["真的有进程因内存不足被杀"] = (squeezed.get("oom_kill", 0) > 0, "OVL-025")
            else:
                res["真的顶到了内存上限"] = (squeezed.get("max", 0) > 100, "OVL-020")
            if o.quota:
                res["真的被 cpu.max 限住过"] = (squeezed["被限 CPU 的次数"] > 10, "OVL-025")
        info = {"实现": o.impl, "核": o.cpus, "线程数": nthr, "灌完秒数": loaded and round(loaded, 1), "写完内核秒数": wrote, "灌表段各线程秒数": fill, "峰值内存 MB": peak // 1024, "收尾计数": n, "没答的": dead[:5], **extra, **({"cgroup": squeezed} if o.squeeze else {}), "过载记录": [re.sub(r"^\S+ (\S+) .*?Load level", r"\1", x) for x in d.log().split("\n") if "Load level" in x][:40]}
        for k, (cmd, lim, gap, rid) in enumerate(PROBES):
            v = lat[k]
            worst = max((x for x, _ in v), default=None)
            # 灌完以后还要问 --secs 秒;每次都卡着上限才答,也该问到这么多次
            least = max(2, int(o.secs / (gap + lim)))
            info["birdc " + " ".join(cmd)[:60]] = f"{len(v)} 次,最慢 {worst:.2f} 秒,没答 {sum(not ok for _, ok in v)}" if v else "没跑"
            res[f"{' '.join(cmd)[:40]} ≤ {lim} 秒"] = (len(v) >= least and every(v, lambda y: y[1] and y[0] <= lim, least), rid)
        for k, v in info.items():
            print(f"{k}:{v}")
        for k, (ok, rid) in res.items():
            print(f"{'达标' if ok else '不达标'} [{rid}] {k}")
        if o.json:
            with open(o.json, "w") as fh:
                json.dump({"info": info, "res": {k: [ok, rid] for k, (ok, rid) in res.items()}}, fh, ensure_ascii=False, indent=1)
        if cg:
            l.close()  # 先让里面的进程都退出,空了才删得掉
            for _ in range(100):
                try:
                    os.rmdir(cg)
                    break
                except OSError:
                    time.sleep(0.1)
        sys.stdout.flush()
        os._exit(0 if every(res.values(), lambda y: y[0], 5 + len(PROBES)) else 1)


if __name__ == "__main__":
    main()
