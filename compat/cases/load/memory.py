#!/usr/bin/env python3
"""限内存的过载:从启动起就关在自己的 cgroup 里灌全表,旁边另有程序抢内存抢 CPU(OVL-020…025、CMT-043)。

  python3 -B compat/cases/load/memory.py [--routes 1000000] [--room 8] [--cpus 0] [--secs 120] [--json 文件]

先不限内存跑一遍,记下峰值和灌完后的全部路由;再把上限定成峰值加 --room MB,同一套配置重来。抢占的程序自己就要十来 MB,
所以余下的只有几 MB:刚好装得下,又一直停在"危急"(缺省不拒收、不丢弃,真装不下就该被杀,那由别的用例管):
灌表、持续改动 --secs 秒,途中提交一份带倒计时的配置,看到点回退推迟没有;然后放开上限、停掉抢占的程序,
等它自己补全,与第一遍逐条对照。--cpus N 再把 CPU 限到 N 核(OVL-025)。

只测 rbird:官方没有过载保护,上限低于用量时必然被杀。不写内核。全程约 (灌表 + secs) × 2 加几分钟,独占虚拟机。
"""
import argparse
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "../../harness"), os.path.join(HERE, "..")]
import lab  # noqa: E402
from common import every, head, link  # noqa: E402

BFD = 'protocol bfd { interface "*" { min rx interval 200 ms; min tx interval 200 ms; multiplier 5; }; }\n'
DUT = head(1) + BFD + """
protocol ospf v2 core4 { ipv4 { import all; export none; }; area 0 { stubnet 198.18.255.1/32 { cost 1; }; interface "o0" { type ptp; cost 10; bfd yes; }; }; }
protocol static own { ipv4; route 198.51.100.0/24 unreachable { bgp_large_community.add((64500, 27, 7)); }; route 203.0.113.0/24 unreachable; }
filter imp { if net.len > 24 then reject; bgp_large_community.add((64500, 27, 5)); accept; }
protocol bgp full { local 192.0.2.5 as 64500; neighbor 192.0.2.6 as 64501; hold time 90; ipv4 { import filter imp; export where proto = "own"; }; }
protocol bgp small { local 192.0.2.9 as 64500; neighbor 192.0.2.10 as 64502; hold time 90; ipv4 { import all; export where proto = "own"; }; }
"""
# 倒计时那一份:只多一条不对外宣告的静态路由
TRY = DUT + "protocol static trial { ipv4; route 198.18.200.0/24 unreachable; }\n"
COUNTDOWN = 10
MEMHOG = "import time\nwhile 1:\n b=bytearray(%d<<20)\n for i in range(0,len(b),4096): b[i]=1\n time.sleep(0.05)\n del b\n"
CPUHOG = "while 1: pass\n"


def digest(d):
    """全部路由的 (条数, 摘要)。持续改动只在路径末尾添一个 7xxxx 的 AS,去掉后与改动了几轮无关。"""
    p = subprocess.Popen([lab.BIRDC, "-r", "-s", d.sock, "show", "route", "all", "protocol", "full"], stdout=subprocess.PIPE, text=True)
    n, total, cur = 0, 0, None

    def add():
        nonlocal n, total
        if cur:
            n += 1
            # 逐条摘要相加:与列出的先后无关
            total = (total + int.from_bytes(hashlib.blake2b("|".join(cur).encode(), digest_size=16).digest(), "big")) % (1 << 128)

    for x in p.stdout:
        if m := re.match(r"(\d+\.\d+\.\d+\.\d+/\d+) ", x):
            add()
            cur = [m[1]]
        elif cur and (m := re.match(r"\s+(BGP\.\w+): (.*)", x)):
            cur.append(m[1] + "=" + (re.sub(r" 7\d{4,}$", "", m[2]) if m[1] == "BGP.as_path" else m[2]))
    add()
    p.wait()
    return n, f"{total:032x}"


class Boxed(lab.Daemon):
    """在指定的组里启动。"""

    def inside(self, g):
        self.wrap = f"{self.dir}/start.sh"
        with open(self.wrap, "w") as f:
            f.write(f'#!/bin/sh\necho $$ > {g.path}/cgroup.procs\nexec {os.path.abspath(lab.BIRD if self.impl == "bird" else lab.rbird_path())} "$@"\n')
        os.chmod(self.wrap, 0o755)

    bin = property(lambda self: self.wrap)


class Group:
    def __init__(self, name):
        self.path = f"/sys/fs/cgroup/rbird-{name}-{os.getpid()}"
        with open("/sys/fs/cgroup/cgroup.subtree_control", "w") as f:
            f.write("+memory +cpu")
        os.mkdir(self.path)
        self.since = time.time()

    def set(self, k, v):
        with open(f"{self.path}/{k}", "w") as f:
            f.write(str(v))

    def get(self, k):
        with open(f"{self.path}/{k}") as f:
            return f.read()

    def report(self):
        return lab.oom_report(self.path, self.since)

    def events(self):
        return {k: int(v) for k, v in (x.split() for x in self.get("memory.events").splitlines())}


def once(o, limit):
    """跑一遍;limit 是上限 MB,None 不限。返回 (情况, 判定)。"""
    info, ok = {}, {}
    with lab.Lab() as l:
        a, p, f, s = (l.node(x) for x in ("a", "p", "f", "s"))
        link(a, p, "o0", "o0", ["192.0.2.1/30"], ["192.0.2.2/30"], 1)
        link(a, f, "f0", "f0", ["192.0.2.5/30"], ["192.0.2.6/30"], 2)
        link(a, s, "s0", "s0", ["192.0.2.9/30"], ["192.0.2.10/30"], 3)
        dp = p.daemon("bird", head(2) + "debug protocols { events };\n" + BFD + 'protocol ospf v2 o { ipv4 { import all; export none; }; area 0 { stubnet 198.18.255.2/32 { cost 1; }; interface "o0" { type ptp; cost 10; bfd yes; }; }; }\n')
        ds = s.daemon("bird", head(3) + """debug protocols { states, routes };
protocol static x { ipv4; route 198.18.77.0/24 unreachable; }
protocol bgp a { local 192.0.2.10 as 64502; neighbor 192.0.2.9 as 64500; hold time 90; connect delay time 1; ipv4 { import all; export where proto = "x"; }; }
""")
        d = a.daemon("rbird", DUT, start=False)
        d.__class__ = Boxed
        g = Group("limited" if limit else "free")
        g.set("memory.swap.max", 0)
        hogs = []
        if limit:
            g.set("memory.max", f"{limit}M")
            if o.cpus:
                g.set("cpu.max", f"{o.cpus * 100000} 100000")
        # 从第一条指令起就在组里:中途移进去的话,已有的内存不算,监视线程也还看着原来的组
        d.inside(g)
        d.start()
        if limit:
            for code in [MEMHOG % 4] + [CPUHOG] * (o.cpus or 1):
                h = a.ask(op="spawn", argv=["python3", "-c", code], cwd="/", output="/dev/null")["pid"]
                g.set("cgroup.procs", h)
                hogs.append(h)
        d.wait_proto("small", timeout=60)
        lab.wait_until("OSPF", lambda: "Full/" in d("show ospf neighbors").text, 60)
        lab.wait_until("OSPF 路由", lambda: d("show route 198.18.255.2/32 protocol core4 primary").code == 0, 30)
        marks = len(dp.log()), len(ds.log())
        state = f"{f.dir}/inj"
        f.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "inject.py"), "192.0.2.6", "64501", "192.0.2.5", str(o.routes), state], cwd="/", output=f"{f.dir}/err")

        def inj():
            try:
                with open(state) as fh:
                    return json.load(fh)
            except (OSError, ValueError):
                return {}

        slow, stop = [0.0, 0], threading.Event()

        def probe():
            while not stop.is_set():
                t = time.monotonic()
                try:
                    r = a.run([lab.BIRDC, "-s", d.sock, "show", "ospf", "neighbors"], timeout=60)["rc"]
                except Exception:  # noqa: BLE001
                    r = -1
                slow[0], slow[1] = max(slow[0], time.monotonic() - t), slow[1] + (r != 0)
                stop.wait(0.5)

        th = threading.Thread(target=probe, daemon=True)
        th.start()
        t0, peak, loaded, alive = time.monotonic(), 0, None, True
        back = None
        while alive:
            time.sleep(0.5)
            alive = d.pid() is not None
            if not alive:
                break
            peak = max(peak, d.rss_kb())
            now = time.monotonic() - t0
            if loaded is None and inj().get("phase") == "churn":
                loaded = now
            if limit and o.freeze and loaded and now > loaded + 2:
                # 反证:把进程停住几秒,OSPF、BFD 那条必须判得出来
                os.kill(d.pid(), signal.SIGSTOP)
                time.sleep(o.freeze)
                os.kill(d.pid(), signal.SIGCONT)
                o.freeze = 0
            if loaded and back is None and now > loaded + min(20, o.secs / 3):
                back = rollback(d) if limit else {}
            if loaded is None and limit and int(now) % 10 == 0:
                info["灌表途中"] = d("show status load").text[:400]
            if (loaded and now > loaded + o.secs) or now > 1200:
                break
        ev = g.events()
        info.update({"灌完秒数": loaded and round(loaded, 1), "进程峰值 MB": peak // 1024, "上限 MB": limit, "cgroup": ev, "控制口最慢": round(slow[0], 2), "控制口没答": slow[1], "回退": back})
        # 压力过去
        for h in hogs:
            os.kill(h, 9)
        g.set("memory.max", "max")
        g.set("cpu.max", "max 100000")
        with open(state + ".cmd", "w") as fh:
            fh.write("quiet")
        t1 = time.monotonic()
        n, sig = 0, None
        if alive:
            last, since = None, time.monotonic()
            # 补全要等降级延时与冷却;条数到齐并且 10 秒不再变才取
            while time.monotonic() - t1 < 900:
                now = d("show route protocol full count").text.split(" ")[0]
                if now != last or inj().get("phase") != "quiet" or inj().get("unsent"):
                    last, since = now, time.monotonic()
                elif time.monotonic() - since > 10 and now == str(o.routes):
                    break
                time.sleep(1)
            info["补全秒数"] = round(time.monotonic() - t1 - 10, 1)
            n, sig = digest(d)
        stop.set()
        i = inj()
        lp, ls = dp.log()[marks[0]:], ds.log()[marks[1]:]
        # 各出现几次,都看对端的日志。平时必须全是 0;反证里要看到它们真的会出现,否则"没有"不说明什么
        seen = info["对端日志里"] = {
            "OSPF 离开 Full": lp.count("changed state from Full"),
            "BFD 离开 Up": len(re.findall(r"Session to \S+ changed state from Up", lp)),
            "普通会话停下": ls.count("a: State changed to stop"),
            "普通会话的路由没了": ls.count("a.ipv4 > removed"),
        }
        ok = {
            "进程没死、没有被 OOM 杀": (alive and not ev.get("oom_kill"), "OVL-020"),
            "OSPF、BFD 没断": (alive and not seen["OSPF 离开 Full"] and not seen["BFD 离开 Up"], "OVL-021"),
            "灌表会话没断": (i.get("drops") == 0 and i.get("notify") is None, "OVL-022"),
            "普通会话没断": (alive and not seen["普通会话停下"], "OVL-022"),
            "对外宣告没变": (alive and not seen["普通会话的路由没了"] and i.get("withdraws_in") == 0, "OVL-023"),
            "补全": (n == o.routes, "OVL-024"),
        }
        if limit:
            log = d.log()
            info["级别日志"] = [x.split(" ", 2)[2][:110] for x in log.splitlines() if "Load level" in x][:12]
            ok["真的到了危急"] = ("memory critical" in log, "有效性")
            ok["到点回退不推迟"] = (bool(back) and back.get("迟了", 99) <= 3, "CMT-043")
            ok["手动回退不推迟"] = (bool(back) and back.get("undo 秒", 99) <= 3, "CMT-043")
        info["条数"], info["摘要"] = n, sig
        if d.pid():
            d.stop(timeout=120)
        info["收尾"] = g.report()
    os.rmdir(g.path)
    return info, ok


def rollback(d):
    """过载途中:提交带倒计时的配置不确认;再提交一次马上 undo。返回各用了多久。"""
    out = {"当时": d("show status load").text[:300]}
    there = lambda: d("show route 198.18.200.0/24").code != 8001
    d.write(TRY)
    t = time.monotonic()
    out["应答"] = d(f"configure timeout {COUNTDOWN}").text.split("\n")[-1]
    out["提交秒"] = round(time.monotonic() - t, 2)
    # 倒计时从命令执行起算,应答前后都可能,按晚的算
    t = time.monotonic()
    try:
        lab.wait_until("新配置生效", there, 60)
        lab.wait_until("到点回退", lambda: not there(), COUNTDOWN + 60)
        out["迟了"] = round(time.monotonic() - t - COUNTDOWN, 2)
        d("configure")
        lab.wait_until("新配置又生效", there, 60)
        t = time.monotonic()
        d("configure undo")
        lab.wait_until("手动回退", lambda: not there(), 60)
        out["undo 秒"] = round(time.monotonic() - t, 2)
    except lab.Fail as e:
        out["没完成"] = str(e)
    d.write(DUT)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--routes", type=int, default=1000000)
    ap.add_argument("--room", type=int, default=8)
    ap.add_argument("--cap", type=int, help="直接给上限(MB);没到危急就按那遍的峰值除以 0.96 重来,最多三遍")
    ap.add_argument("--freeze", type=int, default=0, help="反证用:限内存那遍灌完后把进程停住这么多秒")
    ap.add_argument("--cpus", type=int, default=0)
    ap.add_argument("--secs", type=int, default=120)
    ap.add_argument("--json")
    o = ap.parse_args()
    free, ok0 = once(o, None)
    print("不限内存:", json.dumps(free, ensure_ascii=False))
    if not every(ok0.values(), lambda x: x[0], 6):
        print("不限内存时就不过,后面没有意义:", {k: v for k, (v, _) in ok0.items()})
        sys.exit(2)
    cap = o.cap or free["进程峰值 MB"] + o.room
    for _ in range(3):
        got, ok = once(o, cap)
        print(f"限内存(上限 {cap} MB):", json.dumps(got, ensure_ascii=False))
        if ok["真的到了危急"][0] or not got["摘要"] or o.freeze or o.room < 0:
            break
        # 限着的时候峰值与不限时不同(限了 CPU 尤其),照实测的重定,让它正好越过 95%
        print("没到危急,这一遍不算,按它的峰值重定上限")
        cap = int(got["进程峰值 MB"] / 0.96)
    ok["与没有压力时逐条相同"] = (got["摘要"] == free["摘要"], "OVL-024")
    hit = ok["真的到了危急"][0]
    for k, (good, rid) in ok.items():
        print(f"{('达标' if good else '不达标') if hit else '没测到'} [{rid}{' + OVL-025' if o.cpus else ''}] {k}")
    if o.json:
        with open(o.json, "w") as fh:
            json.dump({"free": free, "limited": got, "res": {k: [bool(v), r] for k, (v, r) in ok.items()}}, fh, ensure_ascii=False, indent=1)
    sys.stdout.flush()
    os._exit(0 if every(ok.values(), lambda x: x[0], 10) else 1 if hit else 3)


if __name__ == "__main__":
    main()
