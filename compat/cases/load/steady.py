#!/usr/bin/env python3
"""稳定运行时恰好贴着"危急"线的机器,重启后从头收几路全表:多久收齐、峰值多少、有没有被杀;收齐之后平时的变化有没有被拖慢。

  python3 -B compat/cases/load/steady.py [--peers 5] [--routes 500000] [--at 96] [--group 6] [--normal] [--json 文件]
先不限跑一遍,记下收齐后稳定的占用;再把上限定成 占用 ÷ --at%,从启动第一条指令起就关在里面,从头收。
上限各按自己的稳定占用算;官方用 --impl bird 跑,别的 rbird 用 RBIRD 指过去,看是谁多用的。

两种判法:
  极端(缺省,上限 = 占用 ÷ 0.96):可以碰到上限,但不许被杀、会话不许断、路由逐条相同,碰到时限速必须已经生效;
    碰到几次、那时各类内存各占多少只记不判。
  正常部署(--normal):另外把每一路的属性整表换一遍,再逐路、最后全部断线重连;全程一次也不许碰到上限。分两步跑:
    --normal --measure 文件 [--impl bird]   不限内存,做完上面那些再静置到占用不动了(至少 5 分钟),记稳定占用和峰值
    --normal --base 文件 [--cap-of 文件]    限内存;上限是 --base 里稳定占用的 1.2 倍,给了 --cap-of 就等于那份(官方的)稳定占用
余量只认内核自己记的 memory.peak:隔一会儿采一次样看不到尖峰。
"""
import argparse
import json
import os
import re
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "../../harness"), os.path.join(HERE, "..")]
import lab  # noqa: E402
from common import head, link  # noqa: E402
from memory import Boxed, Group  # noqa: E402
from share import digest  # noqa: E402


def conf(n):
    return head(1) + "".join(f"protocol bgp s{i} {{ local 192.0.2.1 as 64500; neighbor 192.0.2.{i + 10} as {64510 + i}; hold time 90; ipv4 {{ import all; export none; }}; }}\n" for i in range(n))


def once(o, limit):
    info = {"上限 MB": limit and round(limit / 1e6, 1)}
    with lab.Lab() as l:
        a, f = l.node("a"), l.node("f")
        link(a, f, "f0", "f0", ["192.0.2.1/24"], [f"192.0.2.{i + 10}/24" for i in range(o.peers)], 1)
        d = a.daemon(o.impl, conf(o.peers), start=False)
        d.__class__ = Boxed
        g = Group("steady" if limit else "free2")
        g.set("memory.swap.max", 0)
        if limit:
            g.set("memory.max", int(limit))
        d.inside(g)
        d.start()
        pid = d.pid()
        base = d.rss_kb() * 1024
        # /sys/class/net 看到的是整台机器的网卡,/proc/net 才是这个命名空间的
        rx = lambda: int(re.search(r"f0: *(\d+)", a.sh(["cat", "/proc/net/dev"]))[1])
        rx0 = rx()
        trail = []
        states = [f"{f.dir}/inj{i}" for i in range(o.peers)]
        for i, s in enumerate(states):
            with open(s + ".cmd", "w") as fh:
                fh.write("quiet")
            f.ask(op="spawn", argv=["env", f"INJECT_GROUP={o.group}", "python3", "-B", os.path.join(HERE, "inject.py"), f"192.0.2.{i + 10}", str(64510 + i), "192.0.2.1", str(o.routes), s], cwd="/", output=f"{f.dir}/err{i}")
        begun = time.monotonic()
        peak, stop, levels = [0, 0], threading.Event(), {}

        # 官方没有这一段;旧程序没有"放开"那一行
        load = lambda: d("show status load").text.split("\n") if o.impl == "rbird" else []
        level = lambda: next((x.split()[2] for x in load()[:1]), "没有")
        turns = lambda: next((int(m[1]) for x in load() if (m := re.search(r"changed (\d+) times", x))), None)

        # 0.2 秒一次的采样看不到尖峰:内核自己记的峰值、碰到上限的次数,连同那时各类内存各占多少
        hits, most = [], {}
        kinds = ("anon", "anon_thp", "file", "sock", "kernel", "slab")
        # 回收掉的是什么:从文件缓存收的还是从程序自己的内存收的,收走以后又读回来多少;套接字那边有没有因此丢包
        TAKEN = ("pgscan_direct", "pgsteal_direct", "pgsteal_kswapd", "workingset_refault_file", "workingset_refault_anon", "pswpout", "pgmajfault", "thp_fault_alloc", "thp_collapse_alloc", "inactive_file", "active_file")
        TCP = ("RcvPruned", "PruneCalled", "TCPRcvQDrop", "TCPRcvCollapsed", "TCPMemoryPressures", "TCPBacklogDrop")

        def taken():
            v = {k: int(n) for k, n in (x.split() for x in g.get("memory.stat").splitlines()) if k in TAKEN}
            x = [y.split() for y in a.sh(["cat", "/proc/net/netstat"]).splitlines() if y.startswith("TcpExt:")]
            v.update({k: int(n) for k, n in zip(*x) if k in TCP})
            return v

        # 每秒一条:在做哪一步、组用了多少、各类内存、程序自己的分项账。被杀前涨的是什么看它
        rows, stage = [], info.setdefault("步", ["收全表"])

        def watch():
            seen, last = 0, -1.0
            while not stop.is_set():
                try:
                    st = {k: int(v) for k, v in (x.split() for x in g.get("memory.stat").splitlines()) if k in kinds}
                    for k, v in st.items():
                        most[k] = max(most.get(k, 0), v)
                    n = g.events()["max"]
                    if n > seen:
                        hits.append((round(time.monotonic() - begun, 1), n - seen, {k: round(v / 1e6, 1) for k, v in st.items()}, level()))
                        seen = n
                    peak[0] = max(peak[0], d.rss_kb() * 1024)
                    text = load()
                    x = next((y.split()[2] for y in text[:1]), "没有")
                    now = time.monotonic() - begun
                    if now - last >= 1:
                        last = now
                        use = [y.split(":", 1)[1].split() for y in text if y.startswith("Usage:")]
                        use = {" ".join(y[2:]): round(float(y[0]) / {"kB": 1e3, "B": 1e6}.get(y[1], 1), 1) for y in use}
                        rows.append((round(now), stage[-1], round(int(g.get("memory.current")) / 1e6, 1), {k: round(v / 1e6, 1) for k, v in st.items()}, {k: v for k, v in use.items() if v >= 0.5}, x))
                    levels[x] = levels.get(x, 0) + 0.2
                    trail.append((round(time.monotonic() - begun), round(int(g.get("memory.current")) / 1e6, 1), x))
                except Exception:  # noqa: BLE001
                    pass
                stop.wait(0.2)

        threading.Thread(target=watch, daemon=True).start()
        full, alive, drops, before = None, True, 0, taken()
        try:
            count = lambda i: int(d(f"show route protocol s{i} count").text.split(" ")[0])
            t0 = time.monotonic()
            while time.monotonic() - t0 < 400:
                alive = d.pid() == pid
                if not alive:
                    break
                if all(count(i) == o.routes for i in range(o.peers)):
                    full = time.monotonic() - t0
                    break
                time.sleep(0.5)
            info["收齐秒数"] = full and round(full, 1)
            if alive and full:
                time.sleep(o.rest)
                info["稳定占用 MB"] = [round(d.rss_kb() / 1e3, 1), round(int(g.get("memory.current")) / 1e6, 1)]
                info["每收 1 字节多占"] = round((d.rss_kb() * 1024 - base) / max(1, rx() - rx0), 1)
                info["限速放开与收回"] = next((x.split(":", 1)[1].strip() for x in load() if x.startswith("Reading limit")), "没有")
                info["稳定时"] = level()
                # 平时的变化:一个对端不停改 20 秒再停,看停下之后多久追平
                stage.append("一路不停改")
                with open(states[0] + ".cmd", "w") as fh:
                    fh.write("churn")
                a0, t1 = json.load(open(states[0]))["ann"], time.monotonic()
                series = info["改动期间(秒, 组 MB, 进程 MB, 记账 MB)"] = []
                swapped = lambda: (json.load(open(states[0]))["ann"] - a0) // o.group
                # 索引要换掉几十万份属性才翻倍,限速时几十秒到不了:给了 --swaps 就一直改到够数(只在限内存那遍)
                more = lambda: limit and o.swaps and swapped() < o.swaps and time.monotonic() - t1 < 600
                while time.monotonic() - t1 < (o.churn if limit else min(o.churn, 20)) or more():
                    # 记账那几项里:分片一项含路由、属性和索引,跳一下就是哪张表翻倍了
                    use = [x.split(":", 1)[1].split() for x in load() if x.startswith("Usage:")]
                    use = {" ".join(x[2:]): round(float(x[0]) / {"kB": 1e3, "B": 1e6}.get(x[1], 1), 1) for x in use}
                    series.append((round(time.monotonic() - t1, 1), round(int(g.get("memory.current")) / 1e6, 1), round(d.rss_kb() / 1e3, 1), {k: v for k, v in use.items() if v >= 1}))
                    time.sleep(1)
                # 分片那项记账一秒里涨得最多的一次:索引整张翻倍时约 2.5 MB,平时每秒零点几
                shard = [(x[0], sum(v for k, v in x[3].items() if k.startswith("rib shard"))) for x in series]
                info["分片记账最大一跳(MB, 第几秒)"] = max(((round(b[1] - a[1], 1), b[0]) for a, b in zip(shard, shard[1:])), default=(0, 0))
                info["分片记账头尾 MB"] = [shard[0][1], shard[-1][1]]
                keep, top = [], 0
                for x in series:
                    # 太长就只留每 10 秒一行和涨了 1 MB 以上的
                    if len(series) <= 30 or not keep or x[0] - keep[-1][0] >= 10 or x[1] >= top + 1:
                        keep.append(x)
                    top = max(top, x[1])
                series[:] = keep
                info["换掉的属性份数"] = swapped()
                info["改动期间每秒宣告"] = round((json.load(open(states[0]))["ann"] - a0) / (time.monotonic() - t1))
                with open(states[0] + ".cmd", "w") as fh:
                    fh.write("quiet")
                t1 = time.monotonic()
                quiet = lambda: json.load(open(states[0]))
                while time.monotonic() - t1 < 120:
                    s = quiet()
                    if s["phase"] == "quiet" and not s.get("unsent"):
                        break
                    time.sleep(0.2)
                info["改动停后追平秒数"] = round(time.monotonic() - t1, 1)
                info["改动轮数"] = quiet()["rounds"]
                time.sleep(3)
                n0 = turns()
                time.sleep(o.watch)
                if n0 is not None:
                    info["全程切换次数"] = turns()
                    info["改动之后切换次数"] = info["全程切换次数"] - n0
                if o.normal:
                    drops = whole(o, d, states, count, info)
                    if o.measure:
                        info["起"] = begun
                        settled(o, d, g, info)
                        del info["起"]
                alive = d.pid() == pid
        except (OSError, lab.Fail, TypeError):
            # 多半是进程没了,控制口连不上;停在哪一步看已经记下的
            if d.pid() == pid:
                raise
            alive = False
            info["没了的时候"] = f"开始后 {time.monotonic() - t0:.0f} 秒"
        stop.set()
        ev = g.events()
        info["收尾"] = g.report()
        top = int(g.get("memory.peak"))
        info["峰值 MB(进程, 组;组的是内核记的)"] = [round(peak[0] / 1e6, 1), round(top / 1e6, 1)]
        info["余量 MB"] = limit and round((int(limit) - top) / 1e6, 1)
        info["碰到上限次数"] = ev["max"]
        # 每一步里组占用最高的那一秒;没活下来的再给最后 30 秒
        best = {}
        for x in rows:
            if x[1] not in best or x[2] > best[x[1]][2]:
                best[x[1]] = x
        info["每步最高的一秒(秒, 步, 组 MB, 各类 MB, 记账 MB, 级别)"] = list(best.values())
        if not alive or ev["oom_kill"]:
            info["最后 30 秒"] = rows[-30:]
        info["回收与丢包(全程增加)"] = {k: v - (0 if k.endswith("active_file") else before.get(k, 0)) for k, v in taken().items()}
        info["各类内存最多时 MB"] = {k: round(v / 1e6, 1) for k, v in most.items()}
        info["碰到上限(秒, 次, 那时各类 MB, 级别)"] = hits[:20]
        info["到过高或危急"] = len(re.findall(r"Load level \w+: memory (?:high|critical)", d.log())) + sum(k in ("high", "critical") for k in levels)
        info["各级停留秒数"] = {k: round(v) for k, v in levels.items()}
        st = [json.load(open(s)) for s in states]
        if not alive:
            info["最后几次采样(秒, 组 MB, 级别)"] = trail[-15:]
            info["末尾日志"] = [x[:160] for x in d.log().splitlines()[-6:]]
        ok = {
            "没被杀": alive and not ev["oom_kill"],
            "收齐": bool(full),
            "会话没断": all(s["drops"] == drops and (drops or s["notify"] is None) for s in st),
        }
        if alive and full:
            info["摘要"] = [digest(d, f"s{i}") for i in range(1, o.peers)]
        if d.pid():
            d.stop(timeout=60)
    os.rmdir(g.path)
    return info, ok


def whole(o, d, states, count, info):
    """每一路都把整张表的属性换一遍,再逐路断线重连,最后全部一起。返回每一路该断几次。

    重连后对端从头发最初那一份,所以最后的表仍该和不限时逐条相同。
    """
    st = lambda i: json.load(open(states[i]))
    stage = info["步"]
    stage.append("整表换属性")

    def tell(x):
        for s in states:
            with open(s + ".cmd", "w") as fh:
                fh.write(x)

    def until(what, f, most=300):
        t = time.monotonic()
        while not f():
            if time.monotonic() - t > most:
                now = [(count(i), st(i)["phase"], st(i)["drops"], st(i).get("unsent")) for i in range(o.peers)]
                raise lab.Fail(f"{most} 秒还没{what}:{now}")
            time.sleep(0.5)
        return round(time.monotonic() - t, 1)

    n = o.routes // o.group // 100 + 2
    first = [st(i)["rounds"] for i in range(o.peers)]
    tell("churn")
    info["五路整表换属性用时"] = until("换完", lambda: all(st(i)["rounds"] - first[i] >= n for i in range(o.peers)))
    tell("quiet")
    until("停下", lambda: all(st(i)["phase"] == "quiet" and not st(i).get("unsent") for i in range(o.peers)))
    back = lambda i, k: st(i)["drops"] == k and st(i)["phase"] == "quiet" and not st(i).get("unsent") and count(i) == o.routes
    used = info["断线重连用时(逐路, 最后全部一起)"] = []
    for i in range(o.peers):
        stage.append(f"s{i} 断线重连")
        d(f"restart s{i}")
        used.append(until("重连收齐", lambda: back(i, 1)))
    stage.append("全部断线重连")
    d("restart all")
    used.append(until("一起重连收齐", lambda: all(back(i, 2) for i in range(o.peers))))
    stage.append("静置")
    time.sleep(o.rest)
    return 2


def settled(o, d, g, info):
    """静置到两分钟里上下不到 1%,至少 5 分钟,最多 15 分钟。返回组的占用(字节)。"""
    v, t0 = [], time.monotonic()
    while (t := time.monotonic() - t0) < 900:
        v.append((t, int(g.get("memory.current"))))
        near = [x for s, x in v if s >= t - 120]
        if t >= o.calm and max(near) - min(near) <= max(near) / 100:
            break
        time.sleep(5)
    info["长跑稳定占用 MB"] = [round(v[-1][1] / 1e6, 1), round(d.rss_kb() / 1024 * 1.048576, 1)]
    info["稳定值取在"] = f"收全表、五路整表换属性、六次断线重连之后再静置 {v[-1][0]:.0f} 秒;启动后 {time.monotonic() - info['起'] :.0f} 秒"
    info["静置途中(秒, 组 MB)"] = [(round(s), round(x / 1e6, 1)) for s, x in v[::6]]
    huge = next((int(x.split()[1]) for x in g.get("memory.stat").splitlines() if x.startswith("anon_thp ")), 0)
    info["稳定时大页 MB"] = round(huge / 1e6, 1)


def normal(o):
    show = lambda i: json.dumps({k: v for k, v in i.items() if k not in ("摘要", "步", "改动期间(秒, 组 MB, 进程 MB, 记账 MB)")}, ensure_ascii=False)
    if o.measure:
        got, ok = once(o, None)
        print(f"{o.impl} 不限内存", show(got), {k: v for k, v in ok.items() if not v} or "都好")
        with open(o.measure, "w") as fh:
            json.dump(got, fh, ensure_ascii=False)
        sys.exit(0 if all(ok.values()) else 2)
    base = json.load(open(o.base))
    stable = lambda f: json.load(open(f))["长跑稳定占用 MB"][0] * 1e6
    cap = stable(o.cap_of) if o.cap_of else stable(o.base) * 1.2
    got, ok = once(o, cap)
    ok["一次也没碰到上限"] = got["碰到上限次数"] == 0
    # 级别从日志数,0.2 秒一次的采样会漏掉短的
    ok["限速一次也没触发"] = got["到过高或危急"] == 0
    ok["逐条与不限时相同"] = base["摘要"] == json.loads(json.dumps(got.get("摘要")))
    print("上限取自", "官方稳定占用" if o.cap_of else "稳定占用 × 1.2", show(got))
    if cap < 64 << 20:
        print("注意:上限低于声明的最低支持值 64 MiB")
    for k, v in ok.items():
        print("达标" if v else "不达标", k)
    sys.exit(0 if all(ok.values()) else 1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--peers", type=int, default=5)
    ap.add_argument("--routes", type=int, default=500000)
    ap.add_argument("--at", type=int, default=96)
    ap.add_argument("--group", type=int, default=6, help="每条 UPDATE 几个前缀;900 是塞满")
    ap.add_argument("--rest", type=int, default=12, help="收齐后停多少秒算稳定")
    ap.add_argument("--churn", type=int, default=20)
    ap.add_argument("--swaps", type=int, default=0, help="限内存那遍一直改到换掉这么多份属性,最多 10 分钟")
    ap.add_argument("--jump", action="store_true", help="必须看到索引翻倍的那一跳,否则等于没测到")
    ap.add_argument("--watch", type=int, default=30, help="改动之后再看多少秒")
    ap.add_argument("--impl", choices=("rbird", "bird"), default="rbird")
    ap.add_argument("--normal", action="store_true", help="正常部署,见上")
    ap.add_argument("--calm", type=int, default=300, help="取稳定占用前至少静置多少秒;小表试跑才改短")
    ap.add_argument("--measure", help="不限内存量一遍,存成这个文件")
    ap.add_argument("--base", help="拿它比逐条结果、算上限")
    ap.add_argument("--cap-of", help="上限改用这份里的稳定占用")
    ap.add_argument("--json")
    o = ap.parse_args()
    if o.normal:
        return normal(o)
    free, ok0 = once(o, None)
    if not all(ok0.values()):
        print("不限时就不过:", ok0, free)
        sys.exit(2)
    print("不限", json.dumps({k: v for k, v in free.items() if k != "摘要"}, ensure_ascii=False), flush=True)
    got, ok = once(o, max(free["稳定占用 MB"]) * 1e6 * 100 / o.at)
    if o.impl == "rbird":
        ok["稳定时落在危急"] = "critical" in got.get("稳定时", "")
        # 变化停在对端那里、没有全数读进来,才算真的慢下来了;光看级别说明不了
        ok["限速已经生效"] = got.get("改动期间每秒宣告", 1 << 30) < free["改动期间每秒宣告"] / 2 and all(x[3] in ("high", "critical") for x in got["碰到上限(秒, 次, 那时各类 MB, 级别)"])
    if free.get("全程切换次数") is not None:
        ok["限速不来回跳"] = got.get("全程切换次数", 99) <= 12 and got.get("改动之后切换次数", 99) <= 2
    ok["实测倍数不超过留的 16 倍"] = free["每收 1 字节多占"] <= 16
    if o.swaps:
        ok["换够了份数"] = got.get("换掉的属性份数", 0) >= o.swaps
        # 上限按比例留了几 MB 的空,整张索引翻倍那一下(2.5 MB)顶不死,所以直接看跳了多少
        ok["分片记账一秒里最多涨 1 MB"] = got.get("分片记账最大一跳(MB, 第几秒)", (99, 0))[0] <= 1
        ok["一次也没碰到上限"] = got["碰到上限次数"] == 0
    if o.jump:
        ok["索引确实翻倍了"] = got.get("分片记账最大一跳(MB, 第几秒)", (0, 0))[0] >= 2
    ok["100 秒内收齐"] = bool(got["收齐秒数"]) and got["收齐秒数"] <= 100
    ok["逐条与不限时相同"] = free["摘要"] == got.get("摘要")
    print("贴着危急", json.dumps({k: v for k, v in got.items() if k != "摘要"}, ensure_ascii=False))
    for k, v in ok.items():
        print("达标" if v else "不达标", k)
    if o.json:
        with open(o.json, "w") as fh:
            json.dump([free, got, ok], fh, ensure_ascii=False, indent=1)
    sys.exit(0 if all(ok.values()) else 1)


if __name__ == "__main__":
    main()
