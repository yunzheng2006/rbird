#!/usr/bin/env python3
"""只有一个核、旁边还有零星负载时,对端断开重连、重灌整张表:对端多久收齐,内核多久写完(OVL-034,首台那一档)。

  python3 -B compat/cases/load/onecore.py [--routes 1000000] [--times 5] [--side 10] bird 名字=程序 …
被测绑在 0 号核上(起来之前就绑:线程数按看得见的核数定);旁路负载绑同一个核,每 100 毫秒忙 --side 毫秒,不和它同组。
灌表的、收的、旁听的都在别的核。两路对端各 --routes 条,第一路胜出;另有一路只收;整张表写进内核。
每遍:先把两路都关掉,等内核里它们的路由一条不剩(不等的话,旧的没撤干净,条数会提前到),再按次序打开,从第一条打开的命令
算起。次序甲:先开胜出那路,另一路来了内核不用动;次序乙:先开落选那路,之后整张表要换一遍。先开的那路一收齐就开另一路。
两路一起开(同时)时走哪条不一定,官方用时差近一倍,中位近乎碰运气,只作参考。小规模已核对:甲每条写一次,乙写两次。
  收齐   只收的那路全部收到
  写齐   旁听内核的变更通知,最后一条写进去的时刻;静下来以后整表核对一次条数和下一跳,丢过通知的那遍作废重跑
顺带报:关掉到内核清空的用时,被测各线程的 CPU 秒,旁路负载自己实际得到多少 CPU。

判据:两种次序各自判、都要过;收齐、写齐各取中位,都不超过同场官方,最长照列。官方每遍要核对走的是该走的那条:甲平均每条写
进内核约一次,乙约两次;不对的作废重跑,并报作废几遍。旁路负载实得不到该得的八成,或会话多断过,不算数。
反证:--stop 0.3 让被测每秒停住 0.3 秒,必须不过。
环境变量照传给被测;KNOBS='名字:K=V,K=V/名字2:K=V' 只给某一份。写内核,独占虚拟机,至少 4 个核。
"""
import argparse
import json
import os
import re
import signal
import statistics
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "../../harness"), os.path.join(HERE, "..")]
import lab  # noqa: E402
from common import head, link  # noqa: E402
from swap import hop, threads, written  # noqa: E402

SIDE = "import sys,time\nb=float(sys.argv[1])/1000\nn=time.monotonic()\nwhile 1:\n e=time.thread_time()+b\n while time.thread_time()<e: pass\n n=max(n+0.1,time.monotonic())\n time.sleep(max(0,n-time.monotonic()))\n"


def read(path):
    return json.load(open(path)) if os.path.exists(path) else {}


def wait(what, fn, most=600, every=0.02):
    lab.wait_until(what, fn, most, every)


def once(o, impl, prog, order):
    os.environ["RBIRD"] = prog
    whole = os.sched_getaffinity(0)
    mine, ear = {min(whole)}, {max(whole)}
    rest = whole - mine - ear
    me = os.path.join(HERE, "swap.py")
    with lab.Lab() as l:
        a, f = l.node("a"), l.node("f")
        ips = ["192.0.2.10", "192.0.2.11", "192.0.2.12"]
        link(a, f, "f0", "f0", ["192.0.2.1/24"], [x + "/24" for x in ips], 1)
        t = "hold time 240; connect delay time 1; connect retry time 1; error wait time 1, 2;"
        conf = head(1) + "".join(f"protocol bgp s{i} {{ local 192.0.2.1 as 64500; neighbor {ips[i]} as {64510 + i}; {t} ipv4 {{ import all; export none; }}; }}\n" for i in range(2))
        conf += f"protocol bgp out {{ local 192.0.2.1 as 64500; neighbor {ips[2]} as 64600; {t} ipv4 {{ import none; export all; }}; }}\n"
        conf += "protocol kernel k { ipv4 { import none; export all; }; }\n"
        d = a.daemon(impl, conf, start=False)
        os.sched_setaffinity(f.p.pid, rest)
        os.sched_setaffinity(a.p.pid, mine)
        d.start()
        os.sched_setaffinity(a.p.pid, rest)
        pid = d.pid()
        for x in os.listdir(f"/proc/{pid}/task"):
            if os.sched_getaffinity(int(x)) != mine:
                raise lab.Fail("被测没绑在那一个核上")
        fib = f"{a.dir}/fib"
        a.ask(op="spawn", argv=["taskset", "-c", str(max(whole)), "python3", "-B", me, "fibwatch", fib], cwd="/", output=f"{a.dir}/errfib")
        states, out = [f"{f.dir}/s{i}" for i in range(2)], f"{f.dir}/out"
        f.ask(op="spawn", argv=["python3", "-B", me, "receiver", ips[2], "64600", "192.0.2.1", str(o.routes), out], cwd="/", output=f"{f.dir}/errout")
        for i, s in enumerate(states):
            f.ask(op="spawn", argv=["python3", "-B", me, "sender", ips[i], str(64510 + i), "192.0.2.1", str(o.routes), s], cwd="/", output=f"{f.dir}/err{i}")
        gw = hop(ips[0], 0)
        count = lambda g: [int(x) for x in a.sh(["python3", "-B", me, "fibcount", g], timeout=60).split()]
        full = lambda: count(gw) == [o.routes] * 2

        def kernel(since):
            at = None

            def look():
                nonlocal at
                at = written(fib, [gw], since, full)
                return at is not None

            wait("写进内核", look, every=0.2)
            return at

        wait("装好表", lambda: all(read(s).get("ready") == 1 for s in states) and "0" in read(out))
        kernel(0)
        side = None
        if o.side:
            side = a.ask(op="spawn", argv=["taskset", "-c", str(min(whole)), "python3", "-c", SIDE, str(o.side)], cwd="/", output="/dev/null")["pid"]
        time.sleep(3)
        over = threading.Event()

        def hold():
            while not over.is_set():
                os.kill(pid, signal.SIGSTOP)
                time.sleep(o.stop)
                os.kill(pid, signal.SIGCONT)
                over.wait(1 - o.stop)

        if o.stop and impl == "rbird":
            threading.Thread(target=hold, daemon=True).start()
        busy = lambda: sum(threads(side).values()) if side else 0
        try:
            # 关掉
            t0, b0 = time.monotonic(), busy()
            d('disable "s*"')
            wait("内核清空", lambda: all(count(hop(x, 0))[0] == 0 for x in ips[:2]), every=0.5)
            clear = time.monotonic() - t0
            time.sleep(3)
            # 打开
            wrote0 = [read(fib)["写"].get(hop(x, 0), [0])[0] for x in ips[:2]]
            c0, t1 = threads(pid), time.monotonic()
            if order == "同时":
                d('enable "s*"')
            else:
                # 收的那路全部收到先开的这一路,马上开另一路
                one, mark = (0, "0") if order == "甲" else (1, "-1")
                d(f"enable s{one}")
                wait("先开的那路收齐", lambda: read(out).get(mark, 0) > t1)
                d(f"enable s{1 - one}")
            wait("收齐", lambda: read(out).get("0", 0) > t1)
            got = read(out)["0"]
            wrote = kernel(t1)
            c1, end, b1 = threads(pid), time.monotonic(), busy()
            # 每条平均写进内核几次:经胜出那路的、经落选那路的
            times = [round((read(fib)["写"].get(hop(x, 0), [0])[0] - n) / o.routes, 2) for x, n in zip(ips, wrote0)]
        finally:
            over.set()
        r = {"收齐": round(got - t1, 2), "写齐": round(wrote - t1, 2), "清空": round(clear, 1), "次序": order, "写了几遍": times}
        r["CPU 秒"] = {k: round(v - c0.get(k, 0), 2) for k, v in sorted(c1.items()) if v - c0.get(k, 0) >= 0.05}
        r["旁路实得"] = round((b1 - b0) / (end - t0) * 1000 / o.side / 10, 2) if side else None
        r["丢了几次"] = read(fib)["丢"]
        r["会话多断了"] = sum(read(s)["drops"] for s in states) - 2
        r["级别变动"] = [re.sub(r".*Load level ", "", x)[:80] for x in d.log().split("\n") if "Load level" in x][:8]
        d.stop(timeout=120)
    return r


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--routes", type=int, default=1000000)
    ap.add_argument("--times", type=int, default=5)
    ap.add_argument("--side", type=float, default=10, help="旁路负载每 100 毫秒忙多少毫秒,0 是不加")
    ap.add_argument("--order", default="甲,乙", help="甲:先开胜出那路;乙:先开落选那路;同时:一起开,只作参考")
    ap.add_argument("--stop", type=float, default=0, help="反证:被测每秒停住这么多秒")
    ap.add_argument("progs", nargs="+")
    o = ap.parse_args()
    progs = [("bird", "") if x == "bird" else tuple(x.split("=", 1)) for x in o.progs]
    knobs = dict(x.split(":", 1) for x in filter(None, os.environ.pop("KNOBS", "").split("/")))
    orders = o.order.split(",")
    got, bad, void = {(n, q): [] for n, _ in progs for q in orders}, False, dict.fromkeys(orders, 0)
    right = {"甲": lambda x: 0.98 <= sum(x) <= 1.1, "乙": lambda x: sum(x) >= 1.9 and x[1] >= 0.95, "同时": lambda x: True}
    for t in range(o.times):
        for q in orders:
            for n, p in progs[t % len(progs):] + progs[:t % len(progs)]:
                mine = dict(x.split("=", 1) for x in filter(None, knobs.get(n, "").split(",")))
                was = {k: os.environ.get(k) for k in mine}
                os.environ.update(mine)
                try:
                    for _ in range(3):
                        r = once(o, "rbird" if p else "bird", p, q)
                        if r["丢了几次"]:
                            why = "旁听丢过通知"
                        elif not p and not right[q](r["写了几遍"]):
                            why = "官方没走该走的那条"
                            void[q] += 1
                        else:
                            break
                        print(f"第 {t + 1} 遍 {q} {n} {why},作废重跑", json.dumps(r, ensure_ascii=False), flush=True)
                    else:
                        sys.exit(f"{q} {n} 三次都作废")
                finally:
                    for k, v in was.items():
                        os.environ.pop(k, None) if v is None else os.environ.update({k: v})
                got[n, q].append(r)
                print(f"第 {t + 1} 遍 {q} {n}", json.dumps(r, ensure_ascii=False), flush=True)
    mid = lambda n, q, k: round(statistics.median(r[k] for r in got[n, q]), 2)
    for q in orders:
        print(f"次序{q}:官方走错作废 {void[q]} 遍" + (",只作参考" if q == "同时" else ""))
        for n, p in progs:
            rs = got[n, q]
            why = [w for w, x in (("旁路负载没得到该得的", any(r["旁路实得"] is not None and r["旁路实得"] < 0.8 for r in rs)), ("会话多断过", any(r["会话多断了"] for r in rs))) if x]
            for k in ("收齐", "写齐"):
                v = [r[k] for r in rs]
                text = f"{q} {n} {k}:中位 {mid(n, q, k)} 秒({min(v)}–{max(v)})"
                if not p or ("bird", q) not in got:
                    print(text, *why)
                    continue
                ok = mid(n, q, k) <= mid("bird", q, k) and not why
                bad |= not ok and q != "同时"
                print("参考" if q == "同时" else "达标" if ok else "不达标", f"{text},官方的 {mid(n, q, k) / mid('bird', q, k):.2f} 倍", *why)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
