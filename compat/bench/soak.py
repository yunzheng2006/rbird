#!/usr/bin/env python3
"""几小时长跑:整机形状下轮换三种状态,看内存、句柄、线程、计数会不会慢慢变。

  python3 compat/bench/soak.py <配置目录> <mrt_feed> <数据目录> <被测程序> [--hours 4] [--phase 300] [--limit 100000]
     [--rate 500] [--live memlive.so]     只在专用实验机里跑;环境与参数见 shape.py

每一轮:
- calm:什么都不做
- churn:重放真实更新,每秒 --rate 条
- flap:每 3 秒弄坏一样再恢复:断一个 OSPF 口的线、断一个 BGP 会话,轮着来
- 复原:全部会话断开重连、重新灌一遍,停稳。这时的状态应当与第一轮完全一样

到 --hours、并且跑够 --rounds 轮之后,最近 5 轮的峰值都没创新高才停,最多跑到 --most 小时。
每 30 秒输出一行采样,每轮给一次本轮峰值(轮初把 VmHWM 清零)。每轮复原后存一份路由表、内核、各对端手里的路由,与第一轮逐条比;不同就记下来。
`--limit` 限每个对端的条数:要的是跑得久、断得多,不是表大。
`--live` 给一个预加载库(写 MEMLIVE 指定的文件),直接数没释放的字节,不受分配器缓存影响。

内存按每轮 calm 末尾的值和每轮峰值判,从第 1 轮起按轮做直线拟合,三条都要过:
1. 斜率不到误差的 2 倍;到了就外推一个月,涨幅不超过稳定占用的 5%。折算:每轮更新 rate×phase 条,真机平均每秒约 30 条,
   一个月 7776 万条,除一下就是多少轮;断线真机少得多,不用它折(每轮断几十次,只会高估)。
2. 按大小分的各档没有一直只涨不跌的;有就列出来,由人查清是什么、到哪里为止。
3. 峰值最近 5 轮没有创新高。
另按 plateau.py 判常驻停不停得住(OVL-033),要 20 轮以上,只列结果,不影响返回值。

返回 1:进程没了、有会话恢复不了、句柄或线程数变了、复原后与第一轮不同,或上面三条有没过的。
"""
import argparse
import collections
import glob
import json
import os
import random
import re
import statistics
import subprocess
import sys
import tempfile
import time

import cuts
import plateau

import shape  # 导入时就换进独立的网络命名空间,不是专用实验机直接退出


def own_group(dut, out):
    """让被测独占一个控制组:起它之前先进组,之后记的账才算在组上。返回替它启动的脚本。"""
    g = f"/sys/fs/cgroup/soak-{os.getpid()}"
    os.mkdir(g)
    if not os.path.exists(g + "/memory.current"):
        os.rmdir(g)
        return dut
    with open(out + "/dut", "w") as f:
        f.write(f'#!/bin/sh\necho $$ > {g}/cgroup.procs || exit 1\nexec {os.path.abspath(dut)} "$@"\n')
    os.chmod(out + "/dut", 0o755)
    return out + "/dut"


def sample(r, live):
    pid = r.pid
    st = open(f"/proc/{pid}/status").read()
    g = lambda k: int(re.search(rf"{k}:\s+(\d+)", st)[1])
    ran = open(f"/proc/{pid}/stat").read().rpartition(")")[2].split()[11:13]  # 用户态、内核态,时钟滴答
    fds = collections.Counter(re.sub(r"\d+", "N", os.readlink(p)) for p in glob.glob(f"/proc/{pid}/fd/*") if os.path.islink(p))
    text = shape.ctl(r.sock, "show memory")
    d = {k: re.search(rf"{n}:\s+(\S+ +\S+)", text)[1] for k, n in (("tables", "Routing tables"), ("attrs", "Route attributes"))}
    d |= {"at": round(time.time(), 1), "cpu": sum(map(int, ran)) / os.sysconf("SC_CLK_TCK"), "rss": g("VmRSS"), "anon": g("RssAnon"), "hwm": g("VmHWM"), "threads": g("Threads"), "fds": sum(fds.values()), "maps": sum(1 for _ in open(f"/proc/{pid}/maps"))}
    # 透明大页(KiB):内核合成大页时会把已经还给系统的零头一起占上,常驻自己涨,与没释放的对不上时先看它
    d["huge"] = int(re.search(r"AnonHugePages:\s+(\d+)", open(f"/proc/{pid}/smaps_rollup").read())[1])
    # 控制组账上的占用(字节):大页还掉一部分后,整块要等内核拆开才销账,进程的常驻里看不出来
    g = open(f"/proc/{pid}/cgroup").read().strip().rpartition("::")[2]
    if g.startswith("/soak-"):
        g = "/sys/fs/cgroup" + g
        stat = dict(x.split() for x in open(g + "/memory.stat"))
        d |= {"cg": int(open(g + "/memory.current").read()), "cg_anon": int(stat["anon"]), "cg_file": int(stat["file"]), "cg_kernel": int(stat.get("kernel", 0))}
    if live and os.path.exists(live):
        x = open(live).read().strip().split("\n")[-1].split("|")
        if len(x) == 2 and len(x[0].split()) == 7:
            d["calls"], d["live"], d["blocks"], d["free"], d["heap"], d["mapped"] = map(int, x[0].split()[1:])
            # 常驻着却没分配出去的。free(mallinfo 的 fordblks)把已经还给系统的页也算空着,偏大,只留作参考。
            # 自己映射内存、不走 malloc 的程序(官方就是)这个数没有意义
            d["idle"] = d["anon"] * 1024 - d["live"]
            d["grew"] = x[1].split()[:60]
    return d, fds


def counts(r):
    """停稳后应当每轮都一样的数。"""
    t = shape.ctl(r.sock, "show protocols all")
    routes = {}
    for k in r.c.bgp:
        m = re.search(rf"^{k} .*?(?=^\S|\Z)", t, re.M | re.S)
        routes[k] = re.findall(r"Routes:\s+(.*)", m[0]) if m else None
    return {"routes": routes, "tables": shape.ctl(r.sock, "show route count").strip().split("\n"), "kernel": shape.kernel(r.pid)}


def settle(r, t=300):
    shape.until("OSPF 恢复", r.full, t)
    shape.until("BGP 恢复", lambda: not r.down(), t)
    shape.quiet(r.pid)


def joined(r, say, t=120):
    """全部断开之后,等每个对端自己说连上了。只看我方显示已建立不够:断开的报文可能正好丢在断路的那几秒里,
    我方那条是旧连接,要等到下一次保活才发现(官方也这样),这时对端手里没有连接,表送不出去。等了多久记下来。"""
    t0, late = time.monotonic(), {}
    for k, f in r.feeds.items():
        was = time.monotonic()
        with f.cv:
            f.cv.wait_for(lambda: any(l[:1] == ["connected"] for l in f.lines), max(0, t0 + t - time.monotonic()))
            if not any(l[:1] == ["connected"] for l in f.lines):
                raise SystemExit(f"{k}:全部断开后 {t} 秒没连回来")
        if time.monotonic() - was > 1:  # 真等过它的才记
            late[k] = round(time.monotonic() - t0)
    if late:
        say(late=late, unit="全部断开 5 秒之后又过了几秒才连回来")


def feed(r, say, only=None):
    """灌表并确认真的写进了连接;没写成的等一等再来,仍不成就停。"""
    for k, f in r.feeds.items():
        if not f.total or (only and k != only):
            continue
        for n in range(4):
            with f.cv:
                f.lines[:] = [x for x in f.lines if x[:1] != ["sent"]]
            f.cmd("announce")
            if f.want("sent", 300)[1] == "true":
                break
            say(resend=k, times=n + 1)
            time.sleep(3)
        else:
            raise SystemExit(f"{k}:表送不出去")


def verdict(calm, peaks, per_round):
    """三条判据。calm:每轮静止末尾的采样;peaks:每轮峰值(KiB);per_round:每轮重放多少条更新。返回 (各项数字, 没过的)。"""
    month = 30 * 86400 * 30 / per_round
    bad, out = [], {"month_rounds": round(month)}
    n = min(len(calm), len(peaks))
    series = {k: [s[k] for s in calm[1:n]] for k in ("rss", "live", "idle") if k in calm[0]} | {"peak": peaks[1:n]}
    if n < 7:
        return out, [f"只有 {n} 轮,判不了"]
    for k, y in series.items():
        x = list(range(1, n))
        f = statistics.linear_regression(x, y)
        mx = statistics.mean(x)
        err = (sum((b - f.slope * a - f.intercept) ** 2 for a, b in zip(x, y)) / (len(x) - 2) / sum((a - mx) ** 2 for a in x)) ** 0.5
        t = f.slope / err if err else 0.0 if not f.slope else 99.0
        grow = 100 * f.slope * month / statistics.mean(y)
        out[k] = {"slope": round(f.slope, 1), "err": round(err, 1), "t": round(t, 2), "month%": round(grow, 1), "swing": round(max(y) - min(y))}
        # 没还的只列数,看常驻涨在哪里;判不判看常驻
        if t >= 2 and grow > 5 and k != "idle":
            bad.append(f"{k}:斜率是误差的 {t:.1f} 倍,外推一个月涨 {grow:.0f}%")
    rows = [dict(v.split(":") for v in s.get("grew") or []) for s in calm[2:n]]
    for k in sorted({k for r in rows for k in r}, key=int):
        v = [int(r.get(k, 0)) for r in rows]
        if v[-1] > v[0] and all(b >= a for a, b in zip(v, v[1:])):
            bad.append(f"{k} 字节一档只涨不跌:{v}")
    late = max(peaks[-5:]) > max(peaks[:-5])
    out["peaks"] = [round(p / 1024, 1) for p in peaks]
    if late:
        bad.append("峰值最近 5 轮还在创新高")
    return out, bad


def main():
    p = argparse.ArgumentParser()
    p.add_argument("conf")
    p.add_argument("feed")
    p.add_argument("data")
    p.add_argument("dut")
    p.add_argument("--hours", type=float, default=4)
    p.add_argument("--most", type=float, default=0, help="最多跑几小时,缺省是 --hours 的 1.5 倍")
    p.add_argument("--rounds", type=int, default=0, help="至少跑多少轮,不受 --most 限制")
    p.add_argument("--phase", type=float, default=300)
    p.add_argument("--limit", type=int, default=100000)
    p.add_argument("--rate", type=int, default=500)
    p.add_argument("--live", default="")
    p.add_argument("--trace", default="", help="这些大小的块(逗号分开),每轮复原停稳后各存一份分配位置,见 memlive.c;会拖慢被测、多占内存,只用来查")
    p.add_argument("--set", default="")
    p.add_argument("--keep", default="")
    p.add_argument("--cuts", default="", help="逐次记断开后多久发现、多久连上;几份同场时都给同一个文件,官方把最长值写在里面,见 cuts.py")
    p.add_argument("--slow", type=float, default=35, help="配合 --cuts:超过官方最长值、又超过这么多秒的,留下抓包和两端日志")
    a = p.parse_args()
    a.dump = "yes"  # 让对端记下收到的每条路由
    out = tempfile.mkdtemp(prefix="soak-")
    live, env = "", ()
    if a.live:
        live = out + "/live"
        if a.trace:
            os.environ["MEMLIVE_TRACE"] = a.trace
        # 只给被测本身装上,别的子进程不带
        env = (("LD_PRELOAD", a.live), ("MEMLIVE", live), ("MEMLIVE_SECS", "10"), ("MEMLIVE_BASE", str(int(3 * a.phase))))
    bird = os.path.basename(a.dut) == "bird"
    a.dut = own_group(a.dut, out)
    r = shape.Rig(a, limit=a.limit, env=env)
    # 两个线程都写,一行一次写完
    say = lambda **x: (sys.stdout.write(json.dumps(x, ensure_ascii=False) + "\n"), sys.stdout.flush())
    watch = None
    bad, calm, first, rnd = [], [], None, random.Random(3)
    try:
        t0 = time.monotonic()
        hours = lambda: round((time.monotonic() - t0) / 3600, 3)
        feed(r, say)
        settle(r)
        if a.cuts:
            watch = cuts.Cuts(r, say, out, a.slow, os.path.abspath(a.cuts), bird)
            watch.start()
        base_fd = None
        cycle = 0
        ports = sorted(r.c.ospf)
        peaks = []
        climbing = lambda: len(peaks) < 7 or max(peaks[-5:]) > max(peaks[:-5])
        while hours() < a.hours or cycle < a.rounds or climbing() and hours() < (a.most or 1.5 * a.hours):
            with open(f"/proc/{r.pid}/clear_refs", "w") as f:
                f.write("5")
            for phase in ("calm", "churn", "flap"):
                r.rate(a.rate if phase == "churn" else 0)
                end, shown, n, gone = time.monotonic() + a.phase, 0, 0, set()
                while time.monotonic() < end:
                    if phase == "flap":
                        if n % 2:
                            k = rnd.choice([k for k in r.feeds if k not in gone] or list(r.feeds))
                            with r.feeds[k].cv:
                                r.feeds[k].lines.clear()
                            r.feeds[k].cmd("drop")
                            r.feeds[k].want("dropped")
                            gone.add(k)
                        else:
                            i = rnd.choice(ports)
                            r.net.d.sh(f"ip link set {i} down; sleep 1; ip link set {i} up")
                        n += 1
                    time.sleep(3)
                    # 连回来的对端照真的来:重新把表发一遍
                    for k in [k for k in gone if any(l[:1] == ["connected"] for l in list(r.feeds[k].lines))]:
                        gone.discard(k)
                        if r.feeds[k].total:
                            feed(r, say, k)
                    if r.dut.poll() is not None:
                        raise SystemExit(f"进程没了:退出码 {r.dut.returncode}\n{open(r.log).read()[-3000:]}")
                    if time.monotonic() - shown >= 30:
                        shown = time.monotonic()
                        s, _ = sample(r, live)
                        say(h=hours(), cycle=cycle, phase=phase, flaps=n, **s)
                # 对端那头读到的事件不用留着
                for f in r.feeds.values():
                    with f.cv:
                        f.lines.clear()
                if phase == "calm":
                    s, fds = sample(r, live)
                    # 主动归还内存的程序才有这一行:还过几次、多少、最久一次多久
                    back = re.search(r"Memory returned:\s*(.*)", shape.ctl(r.sock, "show status load")) if not bird else None
                    say(h=hours(), cycle=cycle, calm={k: s.get(k) for k in ("at", "cpu", "rss", "anon", "live", "idle", "huge", "cg_anon")}, returned=back and back[1])
                    # 空着的在哪里:每轮静止末尾存一份 malloc_info 和 smaps
                    if live:
                        open(live + ".info", "w").close()
                    with open(f"{out}/smaps.{cycle}", "w") as f, open(f"/proc/{r.pid}/smaps") as g:
                        f.write(g.read())
                    calm.append((hours(), s))
                    now = (s["threads"], dict(fds))
                    if cycle == 1:
                        base_fd = now
                    elif base_fd and now != base_fd:
                        bad.append(f"第 {cycle} 轮:线程或句柄变了 {base_fd} -> {now}")
                        say(bad=bad[-1])
            r.rate(0)
            settle(r)
            for f in r.feeds.values():
                with f.cv:
                    f.lines.clear()
                f.cmd("drop")
                f.want("dropped")
            time.sleep(5)
            joined(r, say)
            settle(r)
            feed(r, say)
            settle(r)
            to = f"{out}/{'first' if first is None else 'now'}"
            r.dump(to)
            c = counts(r)
            if a.trace:
                open(live + ".ask", "w").close()
                shape.until("存下分配位置", lambda: not os.path.exists(live + ".ask"), 60)
                say(cycle=cycle, settled={k: v for k, v in sample(r, live)[0].items() if k != "grew"})
            if first is None:
                first = c
            else:
                x = subprocess.run([sys.executable, os.path.join(shape.HERE, "../bestdiff.py"), "diff", out + "/first", to], capture_output=True, text=True)
                diff = [os.path.basename(f) for f in glob.glob(out + "/first/to-*") if open(f).read() != open(f"{to}/{os.path.basename(f)}").read()]
                same = {k: c[k] == first[k] for k in c}
                say(h=hours(), cycle=cycle, back=x.stdout.strip().split("\n")[-1], peers_differ=diff, same=same)
                if x.returncode or diff or not all(same.values()):
                    bad.append(f"第 {cycle} 轮复原后与第一轮不同:{x.stdout[:1500]} {diff} {same}")
                    if not all(same.values()):
                        say(first=first, now=c)
            peaks.append(sample(r, live)[0]["hwm"])
            say(h=hours(), cycle=cycle, peak=peaks[-1], done={k: v for k, v in sample(r, live)[0].items() if k in ("at", "cpu", "rss", "anon", "idle")})
            cycle += 1
        num, no = verdict([s for _, s in calm], peaks, a.rate * a.phase)
        say(verdict=num, unit="rss、peak 是 KiB,live、idle(常驻着却没分配出去的)是字节,斜率按轮", failed=no)
        bad += no
        say(plateau=plateau.judge([s["rss"] / 1024 for _, s in calm]), unit="MiB,每轮静止末尾的常驻,判法见 plateau.py")
        if watch and watch.failed:
            bad.append("断开用时没记全:" + watch.failed)
        log = open(r.log).read()
        say(cycles=cycle, bug=len(re.findall("<(?:BUG|FATAL)>", log)), log_bytes=len(log), bad=bad)
    finally:
        if watch:
            watch.close()
        r.close()
        for g in glob.glob(f"/sys/fs/cgroup/soak-{os.getpid()}"):
            os.rmdir(g)
    sys.exit(bool(bad))


main()
