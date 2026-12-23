#!/usr/bin/env python3
"""响应时限与过载。没有"标准答案",按需求清单里的阈值判定;官方 bird 的数字只作参照。

  python3 -B compat/cases/load/stress.py --impl bird|rbird [--routes 1000000] [--cpus 2] [--hog] [--secs 60] [--json 文件]

被测进程 a:一个 OSPFv2 邻居带 BFD(对端官方 bird)、一条灌全表并不停变动的 eBGP、一条普通 eBGP(看我方宣告变没变)。
不写内核。--hog 另起抢 CPU 与内存的程序。--squeeze:灌完后把被测进程和一个反复申请内存的程序关进同一个 cgroup,
上限只比被测进程当时的用量多 --room MB,不许换页;看进程死没死、cgroup 里被测进程有没有被 OOM 杀掉。
"""
import argparse
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "../../harness"), os.path.join(HERE, "..")]
import lab  # noqa: E402
from common import head, link  # noqa: E402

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
# 反复申请、写满、放掉:一直顶着 cgroup 的上限
MEMHOG = "import time\nwhile 1:\n b=bytearray(%d<<20)\n for i in range(0,len(b),4096): b[i]=1\n time.sleep(0.05)\n del b\n"
HOG = "import os,time\nif os.fork():\n b=bytearray(200<<20)\n while 1:\n  for i in range(0,len(b),4096): b[i]=1\nwhile 1: pass\n"


def main():
    import threading
    ap = argparse.ArgumentParser()
    ap.add_argument("--impl", required=True)
    ap.add_argument("--routes", type=int, default=1000000)
    ap.add_argument("--cpus", type=int, default=2)
    ap.add_argument("--hog", action="store_true")
    ap.add_argument("--secs", type=int, default=60)
    ap.add_argument("--json")
    ap.add_argument("--squeeze", action="store_true")
    ap.add_argument("--room", type=int, default=60)
    o = ap.parse_args()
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
        d = a.daemon(o.impl, DUT)
        cpus = sorted(os.sched_getaffinity(0))[: o.cpus]
        pid = d.pid()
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
        f.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "inject.py"), "192.0.2.6", "64501", "192.0.2.5", str(o.routes), state], cwd="/", output=f"{f.dir}/err")
        lat, stop, dead = {i: [] for i in range(len(PROBES))}, threading.Event(), []

        def probe(i):
            cmd, _, every, _ = PROBES[i]
            while not stop.is_set():
                t0 = time.monotonic()
                try:
                    r = a.run([lab.BIRDC, "-s", d.sock, *cmd], timeout=60)
                    ok = r["rc"] == 0
                except Exception as e:  # noqa: BLE001 超时与进程没了都算没答
                    ok = False
                    dead.append(f"{' '.join(cmd)}: {type(e).__name__}")
                lat[i].append((time.monotonic() - t0, ok))
                stop.wait(every)

        ths = [threading.Thread(target=probe, args=(i,), daemon=True) for i in range(len(PROBES))]
        t0 = time.monotonic()
        for x in ths:
            x.start()

        def inj():
            try:
                with open(state) as fh:
                    return json.load(fh)
            except (OSError, ValueError):
                return {}

        peak, loaded, cg = 0, None, None
        while True:
            time.sleep(1)
            if d.pid() is None:
                break
            peak = max(peak, d.rss_kb())
            if loaded is None and inj().get("phase") == "churn":
                loaded = time.monotonic() - t0
                if o.squeeze:
                    cg = f"/sys/fs/cgroup/compat-squeeze-{os.getpid()}"
                    os.mkdir(cg)
                    hog = a.ask(op="spawn", argv=["python3", "-c", MEMHOG % int(o.room * 0.85)], cwd="/", output="/dev/null")["pid"]
                    lim = d.rss_kb() // 1024 + o.room
                    for k, v in (("memory.swap.max", "0"), ("memory.max", f"{lim}M"), ("cgroup.procs", str(d.pid())), ("cgroup.procs", str(hog))):
                        with open(f"{cg}/{k}", "w") as fh:
                            fh.write(v)
            if (loaded and time.monotonic() - t0 > loaded + o.secs) or time.monotonic() - t0 > 600:
                break
        alive, squeezed = d.pid() is not None, {}
        if cg:
            with open(f"{cg}/memory.events") as fh:
                squeezed = {k: int(v) for k, v in (x.split() for x in fh)}
            with open(f"{cg}/memory.peak") as fh:
                squeezed["峰值 MB"] = int(fh.read()) >> 20
            squeezed["上限 MB"] = lim
            with open(f"{cg}/memory.max", "w") as fh:
                fh.write("max")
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
            for w, text in (("一字不改", DUT), ("改导入过滤器", DUT.replace("bgp_local_pref = 100;", "bgp_local_pref = 110;"))):
                d.write(text)
                t1 = time.monotonic()
                d("configure")
                lab.wait_until("重配置", lambda: d("configure status").text.startswith("Daemon is up"), 120, 0.02)
                extra[f"configure({w})秒数"] = round(time.monotonic() - t1, 2)
            lab.wait_until("重算完", lambda: d("show route where bgp_local_pref = 100 && proto = \"full\" count").text.startswith("0 of"), 200, 1)
            extra["过滤器全部重算完的秒数"] = round(time.monotonic() - t1, 1)
        lp, ls = dp.log()[marks["p"]:], ds.log()[marks["s"]:]
        res = {
            "进程没死": (alive, "OVL-020"),
            "OSPF/BFD 没断": (alive and "changed state from Full" not in lp, "OVL-021"),
            "灌表会话没断": (i.get("drops") == 0 and i.get("notify") is None, "OVL-022"),
            "普通会话没断": (alive and "State changed to stop" not in ls and "session closed" not in ls, "OVL-022"),
            "对外宣告没变": (alive and "a.ipv4 > removed" not in ls and i.get("withdraws_in") == 0, "OVL-023"),
            "压力过后补全": (bool(n) and n.startswith(f"{o.routes} of "), "OVL-024"),
        }
        if alive:
            t1 = time.monotonic()
            rc = d.stop(timeout=120)
            extra["关闭耗时"], extra["退出码"] = round(time.monotonic() - t1, 1), rc
            res["关闭 ≤ 90 秒"] = (extra["关闭耗时"] <= 90 and rc == 0, "LIFE-018")
            res["客户端走后不再算"] = (extra["客户端走后 3 秒里的 CPU 秒数"] < 0.5, "RIB-009")
        if cg:
            # 没顶到上限就等于没测
            res["真的顶到了内存上限"] = (squeezed.get("max", 0) > 100, "OVL-020")
        info = {"实现": o.impl, "核": o.cpus, "灌完秒数": loaded and round(loaded, 1), "峰值内存 MB": peak // 1024, "收尾计数": n, "没答的": dead[:5], **extra, **({"cgroup": squeezed} if cg else {})}
        for k, (cmd, lim, _, rid) in enumerate(PROBES):
            v = lat[k]
            worst = max((x for x, _ in v), default=None)
            info["birdc " + " ".join(cmd)[:60]] = f"{len(v)} 次,最慢 {worst:.2f} 秒,没答 {sum(not ok for _, ok in v)}" if v else "没跑"
            res[f"{' '.join(cmd)[:40]} ≤ {lim} 秒"] = (bool(v) and all(ok and x <= lim for x, ok in v), rid)
        for k, v in info.items():
            print(f"{k}:{v}")
        for k, (ok, rid) in res.items():
            print(f"{'达标' if ok else '不达标'} [{rid}] {k}")
        if o.json:
            with open(o.json, "w") as fh:
                json.dump({"info": info, "res": {k: [ok, rid] for k, (ok, rid) in res.items()}}, fh, ensure_ascii=False, indent=1)
        sys.stdout.flush()
        os._exit(0 if all(ok for ok, _ in res.values()) else 1)


main()
