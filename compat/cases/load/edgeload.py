#!/usr/bin/env python3
"""边缘节点的形状:一个核加零星旁路负载,一家上游送两族全表,几路 iBGP 送来大量落选的,断开重连后多久进表、多久写完内核。

  python3 -B compat/cases/load/edgeload.py --up 1000000,200000 --rr 200000,50000 [--times 5] [--order 甲,乙] bird 名字=程序 …
会话(都是两族):
  up     eBGP 上游,--up 条(v4,v6),全部最优
  rr0/1  两路 iBGP,各 --rr 条,都是上游也有的前缀,本地优先级更低,落选;下一跳要递归解析。每族另有一条独有的(发送端用 edge.py 的)
  small  --small 路 iBGP,建立着,什么也不送
  dead   --dead 路,对面没人,一直在重试
往外只发自己的十几条静态路由,别的都被导出过滤器挡下:没有哪一路收全表。整张表写进内核。
被测绑一个核,旁路负载绑同一个核(见 onecore.py)。每遍:上游和两路 iBGP 全关掉,等内核里它们的路由一条不剩,再按次序打开,从第一条
打开的命令算起。甲:先开上游,进表后马上开两路 iBGP;乙:先开 iBGP,进表后马上开上游,同样的前缀要从 iBGP 换到上游。两路 iBGP 固定
先后:rr0 进表了才开 rr1。一起开时谁先到不定,官方有时会多写一遍内核。
  进表   上游两族的已收条数都到齐。每 0.5 秒问一次 show protocols all up(只报计数,不翻表),记敲下和答完两个时刻:官方忙的时候
         答得慢,都用答完会偏向我们,所以我们取头一次看到到齐的"答完",官方取那一次的"敲下"
  写齐   旁听内核通知,最后一条写进去的时刻,静下来后整表核对一次。不靠查询
第一遍停稳以后,把路由表(去掉时刻)和内核逐条算出摘要,和同一次序的官方比:条数到齐不等于内容对。
查询也占 CPU:每种次序最后另跑一遍不查询的,和有查询的对照写齐,不参加判定。乙里它每步多等 2 秒,所以对照的是从开上游那一刻起的。
两者之差超过同一份程序各遍之间的波动(最长减最短)时,写齐以不查询的为准。

判据:两种次序各自判、都要过;进表、写齐各取中位,都不超过同场官方,最长照列。进表过了不能顶写齐;内容要与官方相同。每遍核对官方写了几遍内核:甲里经 iBGP 的只有
那几条独有的,乙里经 iBGP 的正好一路那么多;不对的作废重跑,报作废几遍。旁路负载实得不到八成、会话多断过、丢过通知,都不算数。
反证:--stop 0.6 让被测每秒停住 0.6 秒,用时必须不过;--bend 让它改掉一条落选路由的属性,内容必须不过。写内核,独占虚拟机,至少 4 个核。
--bend 必须指出正是那一条。两种反证分开跑,一起加就分不清是哪样不过。
退出码:0 全过;1 内容相同,用时不过;2 内容不同;3 没判成:作废到底、旁路或会话不合格、缺一方、参数不对、程序出错。
"""
import argparse
import gzip
import hashlib
import json
import os
import re
import signal
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "../../harness"), os.path.join(HERE, "..")]
import lab  # noqa: E402
import swap  # noqa: E402
from common import head, link  # noqa: E402
from edge import feeder  # noqa: E402
from onecore import SIDE, read, wait  # noqa: E402

OWN = 14


def routes(sock):
    """整张表逐条:前缀、来自哪条会话、全部属性。时刻去掉。"""
    p = subprocess.Popen([lab.BIRDC, "-s", sock, "show route all"], stdout=subprocess.PIPE, text=True)
    net, block = "", []
    for x in p.stdout:
        first = x[0] != "\t" and re.search(r"\[(\S+) [\d:.-]+", x)
        if not first:
            if x[0] in "\t ":
                block.append(" ".join(x.split()))
            continue
        if block:
            yield block
        net = x[:20].strip() if x[0] != " " else net
        rest = x[20:] if x[0] == " " else x[len(net):]
        block = [net, first[1], " ".join(re.sub(r"(\[\S+) [\d:. -]+(?=[\] f])", r"\1 ", rest).split())]
    if block:
        yield block
    if p.wait():
        raise lab.Fail("查整张表没查成")


def mark(line):
    return int.from_bytes(hashlib.blake2b(line.encode(), digest_size=8).digest(), "big")


def digest(sock, keep):
    """路由表和内核逐条存进 keep.表、keep.内核,各打印条数和摘要(与次序无关:逐条的散列相加)。"""

    def kernel():
        for v in "46":
            t = subprocess.run(["ip", f"-{v}", "route", "show", "table", "main", "proto", "bird"], stdout=subprocess.PIPE, text=True, check=True).stdout
            for x in t.splitlines():
                yield [x.split()[1 if x.startswith(("unreachable", "blackhole", "prohibit")) else 0], "内核", " ".join(x.split())]

    for what, rows in (("表", routes(sock)), ("内核", kernel())):
        n = total = 0
        with gzip.open(f"{keep}.{what}", "wt", compresslevel=1) as f:
            for r in rows:
                line = "\x1f".join(r)
                n, total = n + 1, total + mark(line)
                f.write(line + "\n")
        print(n, f"{total % (1 << 64):016x}")


def differ(ours, theirs, most=5):
    """两份逐条存下来的比一比:头几条不同的是哪条前缀、来自哪条会话、两边各是什么样。"""

    def lines(p):
        with gzip.open(p, "rt") as f:
            for x in f:
                yield x.rstrip("\n")

    left = []
    for a, b in ((ours, theirs), (theirs, ours)):
        have = {mark(x) for x in lines(b)}
        left.append({})
        for x in lines(a):
            if mark(x) not in have:
                net, who, text = x.split("\x1f", 2)
                left[-1].setdefault((net, who), []).append(text.replace("\x1f", " | "))
    keys = sorted(set(left[0]) | set(left[1]))
    print(f"  不同的有 {len(keys)} 条,列前 {min(most, len(keys))} 条" if keys else "  逐条都有,只是重复的条数不同")
    for k in keys[:most]:
        print(f"  {k[0]} 来自 {k[1]}")
        for name, side in (("被测", left[0]), ("官方", left[1])):
            print(f"    {name}:", *(side.get(k) or ["没有这条,或与对方某条相同"]))


def once(o, impl, prog, order, ask=True, keep=None):
    os.environ["RBIRD"] = prog
    whole = os.sched_getaffinity(0)
    mine, ear = {min(whole)}, {max(whole)}
    rest = whole - mine - ear
    me, src = os.path.abspath(__file__), os.path.join(HERE, "swap.py")
    with lab.Lab() as l:
        a, f = l.node("a"), l.node("f")
        ips = [f"192.0.2.{10 + i}" for i in range(3 + o.small)]
        link(a, f, "f0", "f0", ["192.0.2.1/24", "2001:db8::1/64"], [y for x in ips for y in (x + "/24", f"{swap.hop6(x, 0)}/64")], 1)
        t = "hold time 240; connect delay time 1; connect retry time 1; error wait time 1, 2;"
        chans = "".join(f"ipv{x} {{ import all; export filter own; }}; " for x in (4, 6))
        conf = head(1) + "filter own { if proto ~ \"own*\" then accept; reject; }\n"
        conf += 'protocol direct { ipv4; ipv6; interface "f0"; }\n'
        for x, net in ((4, "198.51.100.{}/32"), (6, "2001:db8:ffff::{}/128")):
            conf += f"protocol static own{x} {{ ipv{x}; " + "".join(f"route {net.format(i + 1)} unreachable; " for i in range(OWN)) + "}\n"
            conf += f"protocol kernel k{x} {{ ipv{x} {{ import none; export where source != RTS_DEVICE; }}; }}\n"
        names = ["up", "rr0", "rr1"] + [f"small{i}" for i in range(o.small)] + [f"dead{i}" for i in range(o.dead)]
        for i, n in enumerate(names):
            ip = ips[i] if i < len(ips) else f"192.0.2.{200 + i}"
            bent = chans.replace("import all;", "import filter { if net = 1.0.0.0/24 then bgp_med = 7; accept; };", 1) if o.bend and impl == "rbird" and n == "rr1" else chans
            conf += f"protocol bgp {n} {{ local 192.0.2.1 as 64500; neighbor {ip} as {64510 if n == 'up' else 64500}; {t} {bent}}}\n"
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
        a.ask(op="spawn", argv=["taskset", "-c", str(max(whole)), "python3", "-B", src, "fibwatch", fib], cwd="/", output=f"{a.dir}/errfib")
        states = [f"{f.dir}/s{i}" for i in range(3)]
        for i, (asn, n) in enumerate(((64510, o.up), (64500, o.rr), (64500, o.rr))):
            f.ask(op="spawn", argv=["python3", "-B", me, "feeder", ips[i], str(asn), *map(str, n), str(i), states[i]], cwd="/", output=f"{f.dir}/err{i}")
        for i in range(o.small):
            f.ask(op="spawn", argv=["python3", "-B", src, "receiver", ips[3 + i], "64500", "192.0.2.1", "1000000000", f"{f.dir}/r{i}", "v6=1"], cwd="/", output=f"{f.dir}/errr{i}")
        gws = [[ip, str(swap.hop6(ip, 0))] for ip in ips[:3]]
        # iBGP 独有的那条 v6,edge.py 的 feeder 把末位照字面拼进地址(11 就是 ::11),整表用的是数值(::b):两个都要数
        for g in gws[1:]:
            g.append("2001:db8::" + g[0].rpartition(".")[2])
        count = lambda g: [int(x) for x in a.sh(["python3", "-B", src, "fibcount", *g], timeout=60).split()]
        # 内核里每族:走上游的、总数。总数里另有自己的那几条、两路 iBGP 各自独有的一条
        full = lambda: count(gws[0]) == [o.up[0], o.up[0] + OWN + 2, o.up[1], o.up[1] + OWN + 2]
        size = {"up": sum(o.up), "rr0": sum(o.rr) + 2, "rr1": sum(o.rr) + 2}

        def kernel(since):
            at = None

            def look():
                nonlocal at
                at = swap.written(fib, gws[0], since, full)
                return at is not None

            wait("写进内核", look, every=0.2)
            return at

        def got(name):
            """这条会话两族一共收下多少条。"""
            return sum(int(x) for x in re.findall(r"Routes:\s+(\d+) imported", d(f"show protocols all {name}").text))

        wait("进表", lambda: all(got(n) == x for n, x in size.items()), every=0.5)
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
        busy = lambda: sum(swap.threads(side).values()) if side else 0
        wrote = lambda: [sum(read(fib)["写"].get(g, [0])[0] for g in gs) for gs in gws]
        try:
            t0, b0 = time.monotonic(), busy()
            for n in names[:3]:
                d(f"disable {n}")
            wait("内核清空", lambda: all(x == 0 for g in gws for x in count(g)[::2]), every=0.5)
            clear = time.monotonic() - t0
            time.sleep(3)
            ups = [read(x)["ups"] for x in states]
            sent = lambda i: (x := read(states[i]))["ups"] > ups[i] and x["发完于"] > t1
            w0, c0, t1 = wrote(), swap.threads(pid), time.monotonic()
            # 一步一步开,前一步进表了才开下一步。两路 iBGP 分开开:一起开时谁先到不定,官方有时会多写一遍
            steps = [["up"], ["rr0", "rr1"]] if order == "甲" else [["rr0"], ["rr1"], ["up"]]
            seen, asks = {}, []

            def look(n):
                """问一次;头一次看到到齐时记下敲下和答完的时刻。"""
                at = time.monotonic()
                x = got(n)
                asks.append(time.monotonic() - at)
                if x == size[n]:
                    seen.setdefault(n, (at, time.monotonic()))
                return n in seen

            for k, step in enumerate(steps):
                if "up" in step:
                    upat = time.monotonic()
                for n in step:
                    d(f"enable {n}")
                if k + 1 == len(steps) and "up" not in step:
                    break  # 后开的落选路由不影响要量的
                if ask:
                    wait("进表", lambda: all([look(n) for n in step]), every=0.5)
                elif k + 1 < len(steps):
                    # 不查询的那遍只知道对端发完没有,路上还有一段,多等 2 秒
                    wait("发完", lambda: all(sent(names.index(n)) for n in step))
                    time.sleep(2)
            end = kernel(t1)
            c1 = swap.threads(pid)
            wait("全部进表", lambda: all(got(n) == size[n] for n in size), every=0.5)
            stop, b1 = time.monotonic(), busy()
            # 旁听的每 0.1 秒才存一次盘,读早了会少数最后几条,把好的一遍当成走错
            time.sleep(0.5)
            w1 = wrote()
        finally:
            over.set()
        r = {"进表 敲下、答完": [round(x - t1, 2) for x in seen["up"]] if ask else None, "写齐": round(end - t1, 2), "开上游起写齐": round(end - upat, 2), "清空": round(clear, 1), "次序": order}
        if asks:
            r["查询 次数、最慢"] = [len(asks), round(max(asks), 2)]
        if keep:
            side and os.kill(side, signal.SIGSTOP)
            time.sleep(3)
            x = a.sh(["python3", "-B", me, "digest", d.sock, keep], timeout=600).split()
            r["表"], r["内核"] = x[:2], x[2:]
        r["写进内核几条"] = [y - x for x, y in zip(w0, w1)]
        r["CPU 秒"] = {k: round(v - c0.get(k, 0), 2) for k, v in sorted(c1.items()) if v - c0.get(k, 0) >= 0.05}
        r["旁路实得"] = round((b1 - b0) / (stop - t0) * 1000 / o.side / 10, 2) if side else None
        r["丢了几次"] = read(fib)["丢"]
        r["会话多断了"] = sum(read(s)["ups"] for s in states) - 6
        r["级别变动"] = [re.sub(r".*Load level ", "", x)[:80] for x in d.log().split("\n") if "Load level" in x][:8]
        d.stop(timeout=120)
    return r


def right(o, r):
    """官方走的是不是该走的那条。"""
    up, *ibgp = r["写进内核几条"]
    near = lambda x, want: abs(x - want) <= 0.02 * want
    # 独有的那几条两种次序都要写:两路、两族各一条
    return near(up, sum(o.up)) and (sum(ibgp) == 4 if r["次序"] == "甲" else near(sum(ibgp) - 4, sum(o.rr)))


def main():
    if sys.argv[1:2] == ["digest"]:
        return digest(*sys.argv[2:4])
    if sys.argv[1:2] == ["feeder"]:
        x = sys.argv[2:]
        return feeder(x[0], *map(int, x[1:5]), x[5])
    pair = lambda s: [int(x) for x in s.split(",")]
    ap = argparse.ArgumentParser()
    ap.add_argument("--up", type=pair, default=[1000000, 200000])
    ap.add_argument("--rr", type=pair, default=[200000, 50000])
    ap.add_argument("--small", type=int, default=2)
    ap.add_argument("--dead", type=int, default=2)
    ap.add_argument("--times", type=int, default=5)
    ap.add_argument("--side", type=float, default=10, help="旁路负载每 100 毫秒忙多少毫秒,0 是不加")
    ap.add_argument("--order", default="甲,乙")
    ap.add_argument("--stop", type=float, default=0, help="反证:被测每秒停住这么多秒")
    ap.add_argument("--bend", action="store_true", help="反证:被测把一条落选路由的属性改掉,条数不变,内容那条必须不过")
    ap.add_argument("progs", nargs="+")
    o = ap.parse_args()
    progs = [("bird", "") if x == "bird" else tuple(x.split("=", 1)) for x in o.progs]
    knobs = dict(x.split(":", 1) for x in filter(None, os.environ.pop("KNOBS", "").split("/")))
    orders = o.order.split(",")
    got, void = {(n, q): [] for n, _ in progs for q in orders}, dict.fromkeys(orders, 0)
    # 内容不同的、用时不过的、不能算数的、判过几项
    content = slow = spoilt = judged = 0
    keeps = tempfile.TemporaryDirectory(prefix="edgeload-", dir=os.getcwd())
    keep = lambda n, q: f"{keeps.name}/{n}-{q}"
    quiet = {}
    # 最后多一遍不查询的
    for t in range(o.times + 1):
        ask = t < o.times
        for q in orders:
            for n, p in progs[t % len(progs):] + progs[:t % len(progs)]:
                mine = dict(x.split("=", 1) for x in filter(None, knobs.get(n, "").split(",")))
                was = {k: os.environ.get(k) for k in mine}
                os.environ.update(mine)
                try:
                    for _ in range(3):
                        r = once(o, "rbird" if p else "bird", p, q, ask, keep(n, q) if t == 0 else None)
                        why = "旁听丢过通知" if r["丢了几次"] else "官方没走该走的那条" if not p and not right(o, r) else ""
                        if not why:
                            break
                        void[q] += "官方" in why
                        print(f"第 {t + 1} 遍 {q} {n} {why},作废重跑", json.dumps(r, ensure_ascii=False), flush=True)
                    else:
                        raise lab.Fail(f"{q} {n} 三次都作废")
                finally:
                    for k, v in was.items():
                        os.environ.pop(k, None) if v is None else os.environ.update({k: v})
                if not ask:
                    quiet[n, q] = r["开上游起写齐"]
                    print(f"不查询 {q} {n}", json.dumps(r, ensure_ascii=False), flush=True)
                    continue
                # 从严:我们取答完,官方取敲下
                r["进表"] = r["进表 敲下、答完"][1 if p else 0]
                got[n, q].append(r)
                print(f"第 {t + 1} 遍 {q} {n}", json.dumps(r, ensure_ascii=False), flush=True)
    mid = lambda n, q, k: round(statistics.median(r[k] for r in got[n, q]), 2)
    for q in orders:
        print(f"次序{q}:官方走错作废 {void[q]} 遍;从开上游算起的写齐,有查询的中位对不查询的一遍:" + ",".join(f"{n} {mid(n, q, '开上游起写齐')} 对 {quiet[n, q]}" for n, _ in progs))
        for n, p in progs:
            rs = got[n, q]
            why = [w for w, x in (("旁路负载没得到该得的", any(r["旁路实得"] is not None and r["旁路实得"] < 0.8 for r in rs)), ("会话多断过", any(r["会话多断了"] for r in rs))) if x]
            spoilt += bool(why)
            if p and ("bird", q) in got:
                x, y = rs[0], got["bird", q][0]
                for k in ("表", "内核"):
                    same = x[k] == y[k]
                    content += not same
                    print("达标" if same else "不达标", f"{q} {n} 内容 {k}:{'相同' if same else '不同'},{x[k]} 对官方 {y[k]}")
                    if not same:
                        differ(f"{keep(n, q)}.{k}", f"{keep('bird', q)}.{k}")
            for k in ("进表", "写齐"):
                v = [r[k] for r in rs]
                text = f"{q} {n} {k}:中位 {mid(n, q, k)} 秒({min(v)}–{max(v)})"
                if not p or ("bird", q) not in got:
                    print(text, *why)
                    continue
                ok = mid(n, q, k) <= mid("bird", q, k)
                judged += 1
                slow += not ok
                print("达标" if ok else "不达标", f"{text},官方的 {mid(n, q, k) / mid('bird', q, k):.2f} 倍", *why)
    if not judged:
        print("没判:要官方(bird)和被测都在")
    return 2 if content else 3 if spoilt or not judged else 1 if slow else 0


if __name__ == "__main__":
    # 出错、作废、参数不对一律 3:不能和"用时不过"、"内容不同"混在一起
    try:
        code = main()
    except SystemExit as e:
        code = 3 if e.code else 0
    except Exception:
        traceback.print_exc()
        code = 3
    sys.exit(code)
