#!/usr/bin/env python3
"""负载升高时,把整张表发给新会话、写进内核各要多久(OVL-034)。

  python3 -B compat/cases/load/feed.py [--routes 1000000] [--times 3] [--only 平常,抢占] 名字=程序 …
程序写 bird 就是官方,必须带上它作对照。每一遍里各份程序、各种情形轮着跑,同一份输入。

表先装好(一路对端,--routes 条)。每种情形:先把级别逼上去,再让一个只收的对端连进来,从会话建立量到它收齐;
然后把 kernel 协议关掉再打开,从下命令量到内核里一条不少。情形:
  平常    不加压力
  抢占    被测和几个空转的程序关进同一个组,合起来只给一核;另一路落选的对端不停地换整张表的属性
  偏高 高 危急   组的内存上限一直跟着占用调,保持在占用的 1/0.78、1/0.90、1/0.965
  一瞬    先把被测压到 5% 核 2 秒,逼它排起队来,放开以后马上连
限内存按各自此刻的占用定,官方也一样:要比的是同样紧的时候,不是同样多的内存。

判据:
  1 停在偏高、高的:收齐、写齐都不超过同场官方在同一种压力下的 1.5 倍(各取中位);
  2 停在危急的:做得完,会话不断。用时照报;
  3 "一瞬":收齐比同一份程序"平常"时最多多 2 秒;
  4 按日志里那一段实际停留最久(八成以上)的级别归档,不按想造成的归;哪一级一遍都没有就是没测到,不算过。
反证:下发按固定间隔放慢的那版(每 2/10/50 毫秒 64 条)必须不过第 1 条。
表太小时上限的余量只有几百 KB,会被杀:至少 20 万条。
写内核,独占虚拟机。用时只在允许取性能数字的那台上算数。
"""
import argparse
import json
import os
import re
import statistics
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "../../harness"), os.path.join(HERE, "..")]
import lab  # noqa: E402
from swap import threads  # noqa: E402
from common import head, link  # noqa: E402
from memory import BFD, CPUHOG, Boxed, Group  # noqa: E402

ORDER = ["normal", "elevated", "high", "critical"]
# 情形: (内存占到上限的几成, 要到的级别)
SQUEEZE = {"偏高": (0.78, 1), "高": (0.90, 2), "危急": (0.965, 3)}
CASES = ["平常", "抢占", "偏高", "高", "危急", "一瞬"]
HOGS = 4
runs = 0


def ospf(k):
    """和旁边一个官方邻居跑 OSPF 加 BFD,看抢占时断不断。"""
    return BFD + f'protocol ospf v2 o {{ ipv4 {{ import all; export none; }}; area 0 {{ stubnet 198.18.255.{k}/32 {{ cost 1; }}; interface "o0" {{ type ptp; cost 10; bfd yes; }}; }}; }}\n'


def take(local, asn, peer, n, state):
    """连上去只收,记下会话建立的时刻和收齐的时刻。"""
    import swap

    dial = swap.dial

    def noted(*a):
        while True:
            try:
                s = dial(*a)
                break
            except OSError:
                time.sleep(0.01)
        swap.save(state + ".at", time.monotonic())
        return s

    swap.dial = noted
    swap.receiver(local, asn, peer, n, state)
    swap.save(state + ".gone", time.monotonic())


def read(path):
    return json.load(open(path)) if os.path.exists(path) else None


def once(o, impl, prog, case):
    global runs
    runs += 1
    g = Group(f"feed{runs}")
    try:
        return run(o, impl, prog, case, g)
    finally:
        # 里面的进程刚被收走,组要过一会儿才空
        for _ in range(100):
            try:
                os.rmdir(g.path)
                break
            except OSError:
                time.sleep(0.1)


def run(o, impl, prog, case, g):
    # 名字=程序@键=值,键=值:附加的 rbird.limits
    prog, _, extra = prog.partition("@")
    os.environ["RBIRD"] = prog
    r = o.last = {}
    with lab.Lab() as l:
        a, f = l.node("a"), l.node("f")
        ips = ["192.0.2.10", "192.0.2.11", "192.0.2.12"]
        link(a, f, "f0", "f0", ["192.0.2.1/24"], [x + "/24" for x in ips], 1)
        conf = head(1) + "".join(f"protocol bgp s{i} {{ local 192.0.2.1 as 64500; neighbor {ips[i]} as {64510 + i}; hold time 240; connect delay time 1; ipv4 {{ import all; export none; }}; }}\n" for i in range(2))
        conf += f"protocol bgp out {{ local 192.0.2.1 as 64500; neighbor {ips[2]} as 64600; hold time 240; connect delay time 1; ipv4 {{ import none; export all; }}; }}\n"
        conf += "protocol kernel k { disabled; ipv4 { import none; export all; }; }\n"
        n = None
        if o.near:
            q = l.node("p")
            link(a, q, "o0", "o0", ["198.18.8.1/30"], ["198.18.8.2/30"], 2)
            conf += ospf(1)
            n = q.daemon("bird", head(2) + "debug protocols { events, states };\n" + ospf(2))
        d = a.daemon(impl, conf, start=False)
        d.__class__ = Boxed
        g.set("memory.swap.max", 0)
        d.inside(g)
        if extra:
            with open(f"{d.dir}/rbird.limits", "a") as fh:
                fh.write("\n".join(x.replace("=", " = ", 1) for x in extra.split(",")) + "\n")
        d.start()
        pid = d.pid()
        if impl == "rbird":
            # 各线程实际的 nice:配置写了不等于生效
            r["nice"] = {n: v for n, v in sorted((open(f"/proc/{pid}/task/{t}/comm").read().strip(), int(open(f"/proc/{pid}/task/{t}/stat").read().rsplit(")", 1)[1].split()[16])) for t in os.listdir(f"/proc/{pid}/task"))}

        def wait(what, fn, most):
            t = time.monotonic()
            while not fn():
                if d.pid() != pid:
                    raise lab.Fail(f"等{what}时进程没了 {g.report()}")
                if time.monotonic() - t > most:
                    raise lab.Fail(f"{most} 秒还没{what}")
                time.sleep(0.02)
            return time.monotonic()

        states = [f"{f.dir}/s{i}" for i in range(2)]
        me, src = os.path.abspath(__file__), os.path.join(HERE, "swap.py")
        for i, s in enumerate(states):
            f.ask(op="spawn", argv=["python3", "-B", src, "sender", ips[i], str(64510 + i), "192.0.2.1", str(o.routes), s], cwd="/", output=f"{f.dir}/err{i}")
        if n:
            lab.wait_until("邻居", lambda: "Full/" in n("show ospf neighbors").text and "Up" in n("show bfd sessions").text, 60)
        wait("装好表", lambda: all((read(s) or {}).get("ready") == 1 for s in states), 240)
        # 分开数每一路:带 --near 时表里还有 OSPF 的几条,看总数永远对不上
        wait("进表", lambda: all(re.search(rf"^{o.routes} of ", d(f"show route count protocol s{i}").text, re.M) for i in range(2)), 120)

        moves, over = [], threading.Event()

        def tail():
            n = 0
            while not over.wait(0.03):
                try:
                    x = [y for y in d.log().split("\n")[:-1] if "Load level" in y]
                except FileNotFoundError:
                    return  # 出了错,实验目录已经收走
                moves.extend((time.monotonic(), re.sub(r".*Load level ", "", y)) for y in x[n:])
                n = max(n, len(x))

        if impl == "rbird":
            threading.Thread(target=tail, daemon=True).start()

        grade = lambda x: ORDER.index(x.split(":")[0])

        def now():
            return grade(moves[-1][1]) if moves else 0

        def stay(t0, t1):
            """这段时间各级别停留了多少秒。"""
            at, cur, out = t0, next((grade(x) for t, x in moves[::-1] if t <= t0), 0), {}
            for t, v in [(t, grade(x)) for t, x in moves if t0 < t <= t1] + [(t1, None)]:
                out[ORDER[cur]] = round(out.get(ORDER[cur], 0) + t - at, 3)
                at, cur = t, v
            return out

        # 落选那一路不停换表,给分片找活干;记每次从下令到它自己发完要多久
        turns = []

        def churn():
            v = 0
            while not over.wait(0.05):
                x = read(states[1]) or {}
                if v and len(turns) < v and f"v{v}" in x.get("sent", {}):
                    turns.append(x["sent"][f"v{v}"] - at)
                if x.get("ready") == v + 1:
                    v += 1
                    at = time.monotonic()
                    with open(states[1] + ".cmd.new", "w") as fh:
                        fh.write(str(v))
                    os.rename(states[1] + ".cmd.new", states[1] + ".cmd")

        time.sleep(3 if o.routes >= 500000 else 1)
        goal = 0
        if case == "抢占":
            goal = 1
            for _ in range(HOGS):
                g.set("cgroup.procs", a.ask(op="spawn", argv=["python3", "-c", CPUHOG], cwd="/", output="/dev/null")["pid"])
            g.set("cpu.max", "100000 100000")
            threading.Thread(target=churn, daemon=True).start()
        elif case in SQUEEZE:
            part, goal = SQUEEZE[case]
            r["占用 MB"] = round(int(g.get("memory.current")) / 1e6)

            if o.fixed:
                # 几份 rbird 用同一个上限:各按自己的定,占得多的反而宽
                cap = int(o.cap * 1e6) if o.cap else o.caps.setdefault((impl, case), int(int(g.get("memory.current")) / part))
                g.set("memory.max", cap)
                r["起 自身"] = round(next(int(x.split()[1]) for x in g.get("memory.stat").splitlines() if x.startswith("anon ")) / 1e6, 2)

                def watch():
                    # 被杀的那遍也要有数:边跑边记各项最高,连同最后一刻的
                    top = r["最高"] = {}
                    while not over.wait(0.01):
                        try:
                            m = {k: int(v) for k, v in (x.split() for x in g.get("memory.stat").splitlines())}
                            m["total"] = int(g.get("memory.current"))
                        except (OSError, ValueError):
                            return
                        now_ = {k: round(m[k] / 1e6, 1) for k in ("total", "anon", "sock", "slab", "kernel")}
                        if now_["anon"] > 1:
                            r["最后"] = now_
                        for k, v in now_.items():
                            top[k] = max(top.get(k, 0), v)

                threading.Thread(target=watch, daemon=True).start()
                r["上限 MB"] = round(cap / 1e6, 1)

            def tight():
                # 下发、写内核都会让占用涨:上限跟着调,一直保持同样紧,不然偏高会自己变成危急
                while not over.is_set():
                    g.set("memory.max", int(int(g.get("memory.current")) / part))
                    over.wait(0.05)

            if not o.fixed:
                threading.Thread(target=tight, daemon=True).start()
        elif case == "一瞬":
            goal = 1
            g.set("cpu.max", "5000 100000")
            threading.Thread(target=churn, daemon=True).start()
            time.sleep(2)
            g.set("cpu.max", "max 100000")
        if impl == "rbird" and goal and case != "一瞬":
            # 等不到就照样量,最后按"没到"算
            end = time.monotonic() + 30
            while now() < goal and time.monotonic() < end:
                time.sleep(0.05)

        slow = []

        def knock():
            # 主线程多久答一次话
            while not over.wait(0.2):
                t = time.monotonic()
                try:
                    d("show status")
                except (OSError, lab.Fail):
                    return
                slow.append(time.monotonic() - t)

        if n:
            threading.Thread(target=knock, daemon=True).start()
        mark, used = len(n.log()) if n else 0, threads(pid)
        out = f"{f.dir}/out"
        f.ask(op="spawn", argv=["python3", "-B", me, "take", ips[2], "64600", "192.0.2.1", str(o.routes), out], cwd="/", output=f"{f.dir}/errout")
        r["走到"] = "发给对端"
        most = o.most * (4 if case == "危急" else 1)
        wait("建立会话", lambda: read(out + ".at"), 60)
        t0 = read(out + ".at")
        wait("收齐", lambda: (read(out) or {}).get("0"), most)
        t1 = read(out)["0"]
        r["收齐"], r["收齐停留"] = round(t1 - t0, 2), stay(t0, t1)
        if o.fixed:
            # 自身占用分段记:收齐那刻、停半秒以后、写内核期间。差几百 KB 时光看被没被杀分不出来
            anon = lambda: round(next(int(x.split()[1]) for x in g.get("memory.stat").splitlines() if x.startswith("anon ")) / 1e6, 2)
            r["自身 MB"] = {"起": r["起 自身"], "收齐": anon()}
            time.sleep(0.5)
            r["自身 MB"]["停半秒"] = anon()
            r["自身 MB"]["下发最高"], r["最高"]["anon"] = r["最高"]["anon"], 0
        r["收齐时各线程 CPU 秒"] = {k: round(v - used.get(k, 0), 2) for k, v in sorted(threads(pid).items()) if v - used.get(k, 0) >= 0.05}

        def fib():
            # 只取主表。没有自定义规则时本地表和主表共用一棵树,同一批路由两处各列一遍,加起来就数了两次
            return int(re.search(r"^Main:.*?Prefixes:\s+(\d+)", a.sh(["cat", "/proc/net/fib_triestat"]), re.S | re.M)[1])

        if case != "一瞬":
            r["走到"] = "写内核"
            base, t2 = fib(), time.monotonic()
            d("enable k")
            def done():
                r["写进几条"] = fib() - base
                return r["写进几条"] >= o.routes

            t3 = wait("写齐", done, most)
            r["走到"] = "做完"
            r["写齐"], r["写齐停留"] = round(t3 - t2, 2), stay(t2, t3)
        over.set()
        if turns:
            r["换表一遍 秒"] = [round(x, 2) for x in turns]
        if n:
            r["控制口最慢 秒"] = round(max(slow, default=0), 2)
            # 邻居那头看到的:断开、掉出 Full
            r["邻居断过"] = len(re.findall(r"(?:BFD session down|Neighbor \S+ on \S+ changed state from Full|from Full to)", n.log()[mark:]))
        r["会话断过"] = os.path.exists(out + ".gone") or sum(read(s)["drops"] for s in states) > 0
        r["变动"] = [x[:100] for _, x in moves][:8]
        r["碰到上限 次"], r["最高 MB"] = g.events()["max"], round(int(g.get("memory.peak")) / 1e6, 1)
        r["升过"] = max((grade(x) for _, x in moves), default=0)
        time.sleep(0.2)
        g.set("cpu.max", "max 100000")
        g.set("memory.max", "max")
        d.stop(timeout=120)
    return r


def main_level(stay):
    """停留最久的级别,而且要占到八成;来回变的不归任何一档。"""
    k = max(stay, key=stay.get)
    return ORDER.index(k) if stay[k] >= 0.8 * sum(stay.values()) else None


def judge(o, got):
    """返回 [(过没过, 说明)];`None` 是没测到。按那一段实际停留的级别归档,不按想造成的级别。"""
    out = []
    mid = lambda v: round(statistics.median(v), 2) if v else None
    for n, prog in o.progs:
        if prog == "bird":
            continue
        rows = [(c, r) for c in o.cases for r in got.get((n, c), [])]
        out.append((not any(r["会话断过"] for _, r in rows), f"{n} 会话没断"))
        for k in ("收齐", "写齐"):
            calm = mid([r[k] for r in got.get((n, "平常"), [])])
            for lv, name in ((1, "偏高"), (2, "高"), (3, "危急")):
                hit = [(c, r[k]) for c, r in rows if c not in ("平常", "一瞬") and main_level(r[k + "停留"]) == lv]
                if not hit:
                    out.append((None, f"{n} {name} {k}:没有哪一遍停在这一级"))
                    continue
                if lv == 3:
                    out.append((True, f"{n} 危急 {k}:做完了,{mid([x for _, x in hit])} 秒,平常 {calm} 秒"))
                    continue
                # 与官方比同一种压力下的
                for c in dict.fromkeys(c for c, _ in hit):
                    x, y = mid([v for q, v in hit if q == c]), mid([r[k] for r in got.get(("bird", c), [])])
                    out.append((None if y is None else x <= 1.5 * y, f"{n} {name}({c}){k}:{x} 秒,官方 {y} 秒"))
        rs = got.get((n, "一瞬"), [])
        if rs:
            x, y = mid([r["收齐"] for r in rs if r["升过"]]), mid([r["收齐"] for r in got.get((n, "平常"), [])])
            out.append((None if x is None or y is None else x <= y + 2, f"{n} 一瞬:{x} 秒,平常 {y} 秒"))
    return out


def main():
    if sys.argv[1:2] == ["take"]:
        x = sys.argv[2:]
        return take(x[0], int(x[1]), x[2], int(x[3]), x[4])
    ap = argparse.ArgumentParser()
    ap.add_argument("--routes", type=int, default=1000000)
    ap.add_argument("--times", type=int, default=3)
    ap.add_argument("--most", type=int, default=120, help="一段最多等多少秒,危急是它的四倍;等不到就是不过")
    ap.add_argument("--fixed", action="store_true", help="上限只定一次,几份 rbird 用同一个:看谁在哪一档先被杀")
    ap.add_argument("--near", action="store_true", help="旁边加一个 OSPF 加 BFD 的邻居,并不停敲控制口")
    ap.add_argument("--cap", type=float, default=0, help="配合 --fixed:直接给上限(MB)。写内核会把内核里的路由也记到组的账上,逐档扫才看得出谁先装不下")
    ap.add_argument("--only", default=",".join(CASES))
    ap.add_argument("progs", nargs="+")
    o = ap.parse_args()
    o.progs = [("bird", "bird") if x == "bird" else tuple(x.split("=", 1)) for x in o.progs]
    o.cases = o.only.split(",")
    got, bad, o.caps = {}, False, {}
    dead = []
    for t in range(o.times):
        for c in o.cases:
            # 次序每遍倒一下,免得总是同一份先跑
            for n, prog in o.progs[::-1] if t % 2 else o.progs:
                try:
                    r = once(o, "bird" if prog == "bird" else "rbird", "" if prog == "bird" else prog, c)
                except lab.Fail as e:
                    # 官方没有过载保护,内存紧成这样可能被杀,不算我们的
                    bad |= prog != "bird"
                    dead.append(f"{n} {c}:{str(e).split(' {')[0]}")
                    print(f"第 {t + 1} 遍 {c} {n}:失败 {e}", json.dumps(o.last, ensure_ascii=False), flush=True)
                    continue
                got.setdefault((n, c), []).append(r)
                print(f"第 {t + 1} 遍 {c} {n}", json.dumps(r, ensure_ascii=False), flush=True)
    for x in dead:
        print("没做完", x)
    if o.fixed:
        # 只看谁被杀,用时不判
        sys.exit(1 if bad else 0)
    res = judge(o, got)
    for ok, what in res:
        print({True: "达标", False: "不达标", None: "没测到"}[ok], what)
    sys.exit(0 if not bad and all(ok for ok, _ in res) else 1)


if __name__ == "__main__":
    main()
