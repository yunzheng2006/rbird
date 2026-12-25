#!/usr/bin/env python3
"""24 条会话同时猛灌,每条都全表往外发(边收边发)(OVL-008 补测场二)。

  python3 -B compat/cases/load/broadcast.py [--sessions 24] [--each 10000] [--secs 60]
     [--limits 100,0] [--times 3] [--impl rbird,bird]

表规模沿用原 OVL-008 那场(官方峰值约 45 MB,每条约 1 万条),"每条都全表"指那张表,不是 112 万条。
与 crowd.py 的核心区别:全部 --sessions 条会话都是 eBGP,各发各的路由(各自的 AS 路径不同);
每条会话 `export all`,被测收到的路由要往全部其它会话发出去。这样 24 路既是喂的也是收的,
量的是"边收边发"时的内存。

做法:
  1. --limits 里写 0 的:不限内存跑一遍,量停稳时占用;
  2. --limits 里写 100 的:先确认官方在 100 MB 下能跑完;跑不完就按同一比例放宽限额,两边相同;
  3. 限内存那一遍和不限内存各跑 --times 遍,官方同场轮流。

判据:
  - 不被 OOM 杀
  - 不断会话
  - 停手后每条路由是最后一版(内容齐全)

反证(两场共用):把 memory-limit 设到极大(100G)使接收窗口总上限失效,内存必须冲高、判红。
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
from memory import Boxed, Group  # noqa: E402

# ── 喂表子进程:全部 eBGP,各灌各的路由,export all 让被测往外发 ──────

FEED = r'''
import json, os, select, socket, struct, sys, time
S, EACH, SECS, OUT = int(sys.argv[1]), int(sys.argv[2]), float(sys.argv[3]), sys.argv[4]
msg = lambda t, b=b"": b"\xff" * 16 + struct.pack("!HB", 19 + len(b), t) + b
VERS = 6
def table(k, ver):
    """第 k 路的第 ver 版整表:每路有自己的前缀段和 AS。"""
    o = []
    for i in range(0, EACH, 5):
        a = b"\x40\x01\x01\0\x40\x02\x06\x02\x01" + struct.pack("!I", 64501 + k) + b"\x40\x03\x04\xc0\0\2" + bytes([10 + k]) + b"\xc0\x08\x04" + struct.pack("!HH", 65010, ver)
        n = b"".join(b"\x18" + struct.pack("!I", (20 << 24) + ((k * EACH + j) << 8))[:3] for j in range(i, min(i + 5, EACH)))
        o.append(msg(2, struct.pack("!HH", 0, len(a)) + a + n))
    return b"".join(o)
tabs = [[table(k, v) for v in range(VERS + 1)] for k in range(S)]
class C:
    def __init__(s, k):
        s.k, s.pos, s.ver, s.sent, s.end, s.got, s.gap, s.last = k, 0, 0, 0, None, 0, 0, time.monotonic()
        a = 64501 + k
        s.s = socket.create_connection(("192.0.2.1", 179), 20, (f"192.0.2.{10 + k}", 0))
        s.s.sendall(msg(1, struct.pack("!BHH", 4, 23456, 90) + socket.inet_aton(f"192.0.2.{10 + k}") + b"\x0e\x02\x0c\x01\x04\0\x01\0\x01\x41\x04" + struct.pack("!I", a)) + msg(4))
        b = b""
        while b"\x00\x13\x04" not in b: b += s.s.recv(4096)
        s.s.setblocking(False)
cs = [C(k) for k in range(S)]
t0, stop, done, beat = time.monotonic(), None, 0, time.monotonic()
def save(phase):
    json.dump({"阶段": phase, "发了合计 MB": round(sum(c.sent for c in cs) / max(0.1, (stop or time.monotonic()) - t0) / 1e6, 2),
               "收了合计 MB": round(sum(c.got for c in cs) / 1e6),
               "断开": {c.k: c.end for c in cs if c.end},
               "最久没收到报文秒": round(max(max(c.gap, time.monotonic() - c.last) for c in cs), 1)},
              open(OUT + ".new", "w"), ensure_ascii=False)
    os.rename(OUT + ".new", OUT)
say = 0
while True:
    now = time.monotonic()
    if stop is None and now - t0 > SECS: stop = now
    if now > say: say = now + 1; save("灌" if stop is None else "收尾" if any(c.pos >= 0 for c in cs if not c.end) else "停")
    up = [c for c in cs if not c.end]
    if not up: save("全断"); time.sleep(600)
    busy = [c for c in up if c.pos >= 0]
    r, w, _ = select.select([c.s for c in up], [c.s for c in busy], [], 0.05)
    for c in up:
        if c.s in r:
            try: b = c.s.recv(1 << 18); c.end = None if b else "对方关了"; c.got += len(b)
            except BlockingIOError: b = b""
            except OSError as e: b = b""; c.end = str(e)
            if b:
                c.gap = max(c.gap, now - c.last); c.last = now
                if len(b) == 21 and b[18] == 3: c.end = "NOTIFICATION " + b[19:21].hex()
        if c.pos >= 0 and c.s in w and not c.end:
            t = tabs[c.k][VERS if c.ver == -1 else c.ver % VERS]
            try: n = c.s.send(memoryview(t)[c.pos:c.pos + (1 << 17)])
            except BlockingIOError: n = 0
            except OSError as e: c.end = str(e); n = 0
            c.pos += n; c.sent += n if stop is None else 0
            if c.pos >= len(t):
                if c.ver == -1: c.pos = -1
                elif stop is not None: c.pos, c.done, c.ver = 0, c.ver, -1
                else: c.pos, c.ver = 0, c.ver + 1
    if now > beat + 25:
        beat = now
        for c in up:
            if c.pos < 0:
                try: c.s.send(msg(4))
                except OSError as e: c.end = str(e)
'''


def once(o, limit_mb, impl):
    """跑一遍。limit_mb 是 None(不限)或整数 MB。"""
    limit = int(limit_mb * 1e6) if limit_mb else None
    with lab.Lab() as l:
        a, f = l.node("a"), l.node("f")
        link(a, f, "e0", "e0", ["192.0.2.1/24"],
             [f"192.0.2.{10 + k}/24" for k in range(o.sessions)], 1)
        # 全部 eBGP,export all:收到的路由往别的会话发出
        conf = head() + "".join(
            f"protocol bgp p{k} {{ local 192.0.2.1 as 64500; "
            f"neighbor 192.0.2.{10 + k} as {64501 + k}; passive; hold time 90; "
            f"ipv4 {{ import all; next hop self; export all; }}; }}\n"
            for k in range(o.sessions))
        total = o.sessions * o.each
        d = a.daemon(impl, conf, start=False)
        d.__class__ = Boxed
        g = Group("bc" + ("L" if limit else "F"))
        g.set("memory.swap.max", 0)
        if limit:
            g.set("memory.max", limit)
        d.inside(g)

        if impl == "rbird":
            if o.nolimit:
                # 反证:memory-limit 设到极大,使接收窗口总上限失效
                d.write(f"state-dir = {d.dir}/state\nmemory-limit = 100G\n", "rbird.limits")
            else:
                d.write(f"state-dir = {d.dir}/state\nmemory-limit = 800M\n", "rbird.limits")

        d.start()
        out = f"{f.dir}/res"
        f.ask(op="spawn", argv=[sys.executable, "-c", FEED, str(o.sessions), str(o.each), str(o.secs), out], cwd="/", output=f"{f.dir}/err")

        levels, r, alive, end = [], {}, True, time.monotonic() + o.secs * 4 + 240
        t0, top, trail, ask, socks = time.monotonic(), {}, [], 0, []

        while time.monotonic() < end and alive and r.get("阶段") not in ("停", "全断"):
            time.sleep(0.05)
            alive = d.pid() is not None
            m = dict(x.split() for x in g.get("memory.stat").splitlines())
            now = {"总": int(g.get("memory.current")), "自己": int(m["anon"]),
                   "套接字": int(m["sock"]), "内核": int(m.get("kernel", m.get("slab", "0")))}
            for k, v in now.items():
                top[k] = max(top.get(k, 0), v)
            trail.append((round(time.monotonic() - t0, 2), *(round(v / 1e6, 1) for v in now.values())))
            if os.path.exists(out):
                with open(out) as fh:
                    r = json.load(fh)
            if alive and impl == "rbird" and time.monotonic() > ask:
                ask = time.monotonic() + 0.2
                try:
                    x = re.search(r"Memory level:\s+(\S+)", d("show status load").text)
                except (lab.Fail, OSError):
                    x = None
                if x and (not levels or levels[-1][1] != x[1]):
                    levels.append((round(time.monotonic() - t0, 1), x[1]))

        if not r:
            raise lab.Fail("灌的那头没写出结果:" + open(f"{f.dir}/err").read()[-1500:])

        n = -1
        if alive and r["阶段"] == "停":
            try:
                lab.wait_until("最后一版收齐",
                               lambda: int(d("show route where bgp_community ~ [(65010, 6)] count").text.split()[0]) == total,
                               120, 1)
                n = total
            except lab.Fail:
                n = int(d("show route where bgp_community ~ [(65010, 6)] count").text.split()[0])
            time.sleep(10)
            # 导出给每个对端几条(问被测);对端真收到的只有字节数,见"收了合计 MB"
            info_out = []
            for k in range(o.sessions):
                try:
                    c = int(d(f"show route export p{k} count").text.split()[0])
                except (lab.Fail, OSError, ValueError):
                    c = -1
                info_out.append(c)
            # 每个对端该收到其它 (sessions-1) 路的路由
            expected = (o.sessions - 1) * o.each
            if not every(info_out, lambda c: c == expected, o.sessions):
                n = -2

        ev = g.events()
        first = next((x[0] for x in trail if x[1] > trail[0][1] + 1 and x[3] > 0.1), None)
        full_t = next((x[0] for x in trail if limit and x[1] > limit / 1e6 * 0.98), None)
        gone = trail[-1][0] if not alive else None

        info = {
            **r,
            "impl": impl,
            "开始涨、顶到上限、没了(秒)": [first, full_t, gone],
            "进程还在": alive,
            "级别": levels[:12],
            "各项最高 MB": {k: round(v / 1e6, 1) for k, v in top.items()},
            "过程": [x for i, x in enumerate(trail)
                    if x[1] and (i < 24 and i % 3 == 0
                                 or i % max(1, len(trail) // 12) == 0)][:22],
            "上限 MB": limit_mb,
            "最高 MB": round(int(g.get("memory.peak")) / 1e6, 1),
            "停稳 MB": round(int(g.get("memory.current")) / 1e6, 1),
            "限额事件": ev,
            "最后一版条数": n,
            "导出给各对端的条数(被测自己数的)": info_out if alive and r["阶段"] == "停" else [],
            "nolimit": o.nolimit,
        }

        ok = {
            "没被杀": alive and not ev["oom_kill"],
            "会话一个没断": not r.get("断开"),
            "停手后每条都是最后一版": n == total,
        }

        if impl == "rbird":
            has_high = any(x[1] in ("high", "critical") for x in levels)
            if not has_high and limit:
                print("(没升到过高:余量够,限速没用上)")

        status = "过" if every(ok.values(), bool, 3) else "不过:" + "、".join(k for k, v in ok.items() if not v)
        print(f"== {impl} 上限 {limit_mb or '无'} MB {'(无窗口上限)' if o.nolimit else ''}:", status, flush=True)
        for k, v in ok.items():
            print("  达标" if v else "  不达标", k)
        print(impl, json.dumps(info, ensure_ascii=False), flush=True)

        if alive:
            d.stop(timeout=120)

    try:
        os.rmdir(g.path)
    except OSError:
        pass
    return info, ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sessions", type=int, default=24)
    ap.add_argument("--each", type=int, default=10000, help="每条会话发几条(沿用原 OVL-008 那档)")
    ap.add_argument("--secs", type=float, default=60)
    ap.add_argument("--limits", default="100,0", help="限额 MB 列表,0 表示不限")
    ap.add_argument("--times", type=int, default=3)
    ap.add_argument("--impl", default="rbird,bird")
    ap.add_argument("--nolimit", action="store_true", help="关掉接收窗口总上限(反证)")
    ap.add_argument("--json", help="结果追加写到这个文件")
    o = ap.parse_args()
    if o.sessions < 2 or o.each < 1 or o.times < 1:
        sys.exit("至少两条会话、每条至少发一条、至少一遍,不然没东西可查")
    impls = o.impl.split(",")
    limits = [float(x) or None for x in o.limits.split(",")]
    got = json.load(open(o.json)) if o.json and os.path.exists(o.json) else {}

    # 先确认官方在限额下能跑完
    if 100 in [x for x in limits if x]:
        print("== 先确认官方在 100 MB 下能跑完")
        bird_r, bird_ok = once(o, 100, "bird")
        if not every(bird_ok.values(), bool, 3):
            print("== 官方 100 MB 下跑不完,需要放宽限额")
            # 量不限时的峰值,按同一比例放宽
            bird_free, _ = once(o, None, "bird")
            steady = bird_free["停稳 MB"]
            ratio = 100.0 / steady if steady > 0 else 1
            new_limit = round(steady / ratio * (100 / 45), 1)  # 按原来 45 MB→100 MB 的同一比例
            print(f"== 官方不限时 {steady:.1f} MB,放宽到 {new_limit:.0f} MB")
            limits = [x if x is None else new_limit for x in limits]
        got.setdefault("bird_100mb_check", []).append({"ok": every(bird_ok.values(), bool, 3),
                                                        "peak": bird_r["最高 MB"]})

    rc, sums = [], {}
    for limit_mb, t in ((mb, t) for t in range(o.times) for mb in limits):
        for impl in impls[:: 1 if t % 2 == 0 else -1]:
            r, ok = once(o, limit_mb, impl)
            key = f"{impl}_{limit_mb or 'free'}{'_nolimit' if o.nolimit else ''}"
            got.setdefault(key, []).append(r)
            rc.append((impl, limit_mb, every(ok.values(), bool, 3)))
            sums.setdefault((impl, limit_mb), []).append((rc[-1][2], r["最高 MB"]))
            if o.json:
                json.dump(got, open(o.json, "w"), ensure_ascii=False)

    # 汇总
    for (impl, mb), v in sorted(sums.items(), key=lambda x: (x[0][1] or 0, x[0][0])):
        passed = sum(x[0] for x in v)
        peaks = [x[1] for x in v]
        print(f"{impl} 上限 {mb or '无'} MB:过 {passed}/{len(v)},最高 {peaks} MB")

    # 反证提示
    if o.nolimit:
        for impl in impls:
            nl_peaks = [x[1] for _, v in sums.items() if _[0] == impl for x in v]
            if nl_peaks:
                print(f"== 反证 {impl}(无窗口上限):最高 {nl_peaks} MB,应该比正常时冲高")

    sys.stdout.flush()
    # 每一遍都要过;官方不过说明这个限额不合适,也不能算过
    bad = [x[:2] for x in rc if not x[2]]
    print(f"== 共 {len(rc)} 遍,不过 {len(bad)} 遍{bad or ''}", flush=True)
    sys.exit(1 if bad or len(rc) < o.times * len(limits) * len(impls) else 0)


if __name__ == "__main__":
    main()
