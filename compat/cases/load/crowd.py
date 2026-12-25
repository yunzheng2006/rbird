#!/usr/bin/env python3
"""很多会话同时猛灌,限内存:每个会话各有各的限速,合起来还停不停得在上限以内(OVL-008)。

  python3 -B compat/cases/load/crowd.py [--sessions 24] [--each 10000] [--secs 60] [--fill 0.88,0.75,0.6]

--sessions 个会话,其中 --ups 个是 eBGP 上游,各发同一批 --each 条路由,全速整份换属性,一轮换一种,--secs 秒不停;
其余是 iBGP 反射客户端,自己不发,全收最优路由。--slow:一半客户端每秒只收 100 KB。
--ups 0 是另一种:全部会话都是 eBGP、各灌各的路由,谁也不收。必定不要的变化在路由表里另有捷径,这种量不出往外发的
负担,只作对照。
先不限内存跑一遍,量灌完停稳时控制组的用量;再把上限定成它除以 --fill,从启动起就关在里面重来;给几个就各来一遍。
0.88 是停稳时就在"高",余量最紧;往下是余量大一些、猛灌时才升上去。每一档都判。退出码:0 全过,1 有不过的,3 没测到(限了内存的几场一次都没升到"高")。
每 50 毫秒记一次控制组的账,分成进程自己的、套接字缓冲里还没读走的、内核别的。
客户端收到的字节原样落盘,停手后再逐路解出来核对(灌的时候解会占 CPU、拖慢收的速度):每条都在、都是最后一版、
属性没有配错前缀。落盘和解析都不在被测的核上。
判据:没被杀、碰到上限 0 次、会话一个没断、被测自己和每个客户端手里都是最后一版。用量看内核记的 memory.peak。
不写内核。独占虚拟机。反证:拿限速恒为不限的程序跑,必须不过。
"""
import argparse
import json
import multiprocessing
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "../../harness"), os.path.join(HERE, "..")]
import lab  # noqa: E402
from common import every, head, link  # noqa: E402
from memory import Boxed, Group  # noqa: E402

FEED = r'''
import json, os, select, socket, struct, sys, time
S, EACH, SECS, OUT, UPS, SLOW = int(sys.argv[1]), int(sys.argv[2]), float(sys.argv[3]), sys.argv[4], int(sys.argv[5]), sys.argv[6] == "1"
ALL, UPS = UPS == 0, UPS or S
msg = lambda t, b=b"": b"\xff" * 16 + struct.pack("!HB", 19 + len(b), t) + b
VERS = 6
def table(k, ver):
    o = []
    for i in range(0, EACH, 5):
        a = b"\x40\x01\x01\0\x40\x02\x0a\x02\x02" + struct.pack("!II", 64501 + k, 100000 + i // 30) + b"\x40\x03\x04\xc0\0\2" + bytes([10 + k]) + b"\xc0\x08\x08" + struct.pack("!HHHH", 65010, ver, 65011 + (i // 5 >> 16), i // 5 & 65535)
        n = b"".join(b"\x18" + struct.pack("!I", (20 << 24) + ((k * EACH if ALL else 0) + j << 8))[:3] for j in range(i, min(i + 5, EACH)))
        o.append(msg(2, struct.pack("!HH", 0, len(a)) + a + n))
    return b"".join(o)
tabs = [[table(k, v) for v in range(VERS + 1)] for k in range(UPS)]   # 第 VERS 版是最后一版
class C:
    def __init__(s, k):
        s.k, s.pos, s.ver, s.sent, s.end, s.got, s.gap, s.last = k, 0 if k < UPS else -1, 0, 0, None, 0, 0, time.monotonic()
        s.slow, s.next, a = SLOW and k >= UPS and k % 2, 0, 64501 + k if k < UPS else 64500
        s.s = socket.create_connection(("192.0.2.1", 179), 20, (f"192.0.2.{10 + k}", 0))
        if s.slow: s.s.setsockopt(1, 8, 65536)
        s.s.sendall(msg(1, struct.pack("!BHH", 4, 23456, 90) + socket.inet_aton(f"192.0.2.{10 + k}") + b"\x0e\x02\x0c\x01\x04\0\x01\0\x01\x41\x04" + struct.pack("!I", a)) + msg(4))
        b = b""
        while b"\x00\x13\x04" not in b: b += s.s.recv(4096)
        s.s.setblocking(False)
        s.log = open(f"{OUT}.{k}", "wb", 0) if k >= UPS else None
        if s.log: s.log.write(b)
cs = [C(k) for k in range(S)]
t0, stop, done, beat = time.monotonic(), None, 0, time.monotonic()
def save(phase):
    json.dump({"阶段": phase, "合计每秒 MB": round(sum(c.sent for c in cs) / max(0.1, (stop or time.monotonic()) - t0) / 1e6, 2), "换了几轮": [min(c.ver for c in cs[:UPS]), max(c.ver for c in cs[:UPS])], "客户端合计收 MB": round(sum(c.got for c in cs[UPS:]) / 1e6), "断开": {c.k: c.end for c in cs if c.end}, "最久没收到报文秒": round(max(max(c.gap, time.monotonic() - c.last) for c in cs), 1)}, open(OUT + ".new", "w"), ensure_ascii=False)
    os.rename(OUT + ".new", OUT)
say = 0
while True:
    now = time.monotonic()
    if stop is None and now - t0 > SECS: stop = now
    if now > say: say = now + 1; save("灌" if stop is None else "收尾" if any(c.pos >= 0 for c in cs[:UPS] if not c.end) else "停")
    up = [c for c in cs if not c.end]
    if not up: save("全断"); time.sleep(600)
    busy = [c for c in up if c.pos >= 0]
    r, w, _ = select.select([c.s for c in up if now >= c.next], [c.s for c in busy], [], 0.05)
    for c in up:
        if c.s in r:
            try: b = c.s.recv(20000 if c.slow else 1 << 18); c.end = None if b else "对方关了"; c.next = now + 0.2 if c.slow else 0; c.got += len(b)
            except BlockingIOError: b = b""
            except OSError as e: b = b""; c.end = str(e)
            if b:
                if c.log: c.log.write(b)
                c.gap = max(c.gap, now - c.last); c.last = now
                if len(b) == 21 and b[18] == 3: c.end = "NOTIFICATION " + b[19:21].hex()
        if c.pos >= 0 and c.s in w and not c.end:
            t = tabs[c.k][VERS if c.ver == -1 else c.ver % VERS]
            try: n = c.s.send(memoryview(t)[c.pos:c.pos + (1 << 17)])
            except BlockingIOError: n = 0
            except OSError as e: c.end = str(e); n = 0
            c.pos += n; c.sent += n if stop is None else 0
            if c.pos >= len(t):
                if c.ver == -1: c.pos = -1        # 最后一版发完
                elif stop is not None: c.pos, c.done, c.ver = 0, c.ver, -1
                else: c.pos, c.ver = 0, c.ver + 1
    if now > beat + 25:                           # 停手之后靠它保活
        beat = now
        for c in up:
            if c.pos < 0:
                try: c.s.send(msg(4))
                except OSError as e: c.end = str(e)
'''


def held(path, each):
    """照收到的次序解出一个客户端最后手里有什么,返回哪里不对(空的就是全对)。"""
    with open(path, "rb") as fh:
        b = fh.read()
    have, at, i, odd = bytearray(each), 20 << 16, 0, 0
    u16 = lambda i: b[i] << 8 | b[i + 1]
    while i + 19 <= len(b):
        n = u16(i + 16)
        end = i + n
        if n < 19 or end > len(b):
            break
        if b[i + 18] == 2:
            p = i + 19
            w = p + 2 + u16(p)
            for x in range(p + 2, w, 4):  # 全是 /24
                have[(b[x + 1] << 16 | b[x + 2] << 8 | b[x + 3]) - at] = 0
            a, stop, ver, group = w + 2, w + 2 + u16(w), None, None
            while a < stop:
                long = b[a] & 16
                m, v = (u16(a + 2), a + 4) if long else (b[a + 2], a + 3)
                if b[a + 1] == 8:
                    for x in range(v, v + m, 4):
                        k, val = u16(x), u16(x + 2)
                        if k == 65010:
                            ver = val
                        elif k >= 65011:
                            group = k - 65011 << 16 | val
                a = v + m
            for x in range(stop, end, 4):
                j = (b[x + 1] << 16 | b[x + 2] << 8 | b[x + 3]) - at
                odd += b[x] != 24 or ver is None or group != j // 5
                have[j] = 1 + (ver or 0)
        i = end
    old = each - have.count(0) - have.count(7)
    bad = {"缺": have.count(0), "旧版": old, "属性配错": odd, "剩半截": len(b) - i}
    return {k: v for k, v in bad.items() if v}


def clients(o, base):
    """等每个客户端都不再收到东西,再逐路核对。"""
    paths = [f"{base}.{k}" for k in range(o.ups, o.sessions)]
    was, since = None, time.monotonic()
    end = since + 120
    while time.monotonic() - since < 5 and time.monotonic() < end:
        now = [os.path.getsize(p) for p in paths]
        if now != was:
            was, since = now, time.monotonic()
        time.sleep(0.5)
    if o.cut:  # 反证:砍掉第一路收到的最后一成,必须被核对出来
        os.truncate(paths[0], was[0] * 9 // 10)
    cores = sorted(os.sched_getaffinity(0))[o.cpus:]
    with multiprocessing.Pool(max(1, min(4, len(cores))), lambda c: os.sched_setaffinity(0, c), (cores,)) as p:
        return dict(zip(range(o.ups, o.sessions), p.starmap(held, [(x, o.each) for x in paths])))


def once(o, limit, impl="rbird"):
    with lab.Lab() as l:
        a, f = l.node("a"), l.node("f")
        link(a, f, "e0", "e0", ["192.0.2.1/24"], [f"192.0.2.{10 + k}/24" for k in range(o.sessions)], 1)
        peer = lambda k, asn, more, out: f"protocol bgp p{k} {{ local 192.0.2.1 as 64500; neighbor 192.0.2.{10 + k} as {asn}; passive; hold time 90; {more} ipv4 {{ import all; next hop self; export {out}; }}; }}\n"
        client = lambda k: 0 < o.ups <= k
        conf = head() + "".join(peer(k, 64500, "rr client;", "all") if client(k) else peer(k, 64501 + k, "", "none") for k in range(o.sessions))
        total = (o.ups or o.sessions) * o.each
        d = a.daemon(impl, conf, start=False)
        d.__class__ = Boxed
        g = Group("crowd" + ("L" if limit else "F"))
        g.set("memory.swap.max", 0)
        if limit:
            g.set("memory.max", limit)
        d.inside(g)
        if o.cpus:  # 线程数在启动时按可用的核定,所以一开始就要绑好
            with open(d.wrap) as fh:
                sh = fh.read()
            with open(d.wrap, "w") as fh:
                fh.write(sh.replace("exec ", f"exec taskset -c {','.join(map(str, range(o.cpus)))} "))
        d.start()
        out = f"{f.dir}/res"
        f.ask(op="spawn", argv=[sys.executable, "-c", FEED, str(o.sessions), str(o.each), str(o.secs), out, str(o.ups), str(int(o.slow))], cwd="/", output=f"{f.dir}/err")
        levels, r, alive, end = [], {}, True, time.monotonic() + o.secs * 4 + 240
        # 账上是什么:进程自己的、套接字缓冲里没读走的(也算在组里)、内核别的。被杀前的样子也要留下
        t0, top, trail, ask, socks, look = time.monotonic(), {}, [], 0, [], 0
        while time.monotonic() < end and alive and r.get("阶段") not in ("停", "全断"):
            time.sleep(0.05)
            alive = d.pid() is not None
            m = dict(x.split() for x in g.get("memory.stat").splitlines())
            now = {"总": int(g.get("memory.current")), "自己": int(m["anon"]), "套接字": int(m["sock"]), "内核": int(m["kernel"])}
            for k, v in now.items():
                top[k] = max(top.get(k, 0), v)
            trail.append((round(time.monotonic() - t0, 2), *(round(v / 1e6, 1) for v in now.values())))
            if os.path.exists(out):
                with open(out) as fh:
                    r = json.load(fh)
            if alive and time.monotonic() > look:  # 内核给每条连接的接收缓冲上限、里面没读走的,KB
                look = time.monotonic() + 0.5
                t = a.run(["ss", "-tmnH", "state", "established"], timeout=10)["out"]
                z = sorted((int(m[2]), int(m[1])) for m in re.finditer(r"skmem:\(r(\d+),rb(\d+)", t))
                if z:
                    socks.append((round(time.monotonic() - t0, 1), z[len(z) // 2][0] >> 10, z[-1][0] >> 10, sum(q for _, q in z) >> 10))
            if alive and impl == "rbird" and time.monotonic() > ask:
                ask = time.monotonic() + 0.2
                try:
                    x = re.search(r"Memory level:\s+(\S+)", d("show status load").text)
                except (lab.Fail, OSError):  # 正好这时死了
                    x = None
                if x and (not levels or levels[-1][1] != x[1]):
                    levels.append((round(time.monotonic() - t0, 1), x[1]))
        if not r:
            raise lab.Fail("灌的那头没写出结果:" + open(f"{f.dir}/err").read()[-1500:])
        n = -1
        if alive and r["阶段"] == "停":
            try:
                lab.wait_until("最后一版收齐", lambda: int(d("show route where bgp_community ~ [(65010, 6)] count").text.split()[0]) == total, 120, 1)
                n = total
            except lab.Fail:
                n = int(d("show route where bgp_community ~ [(65010, 6)] count").text.split()[0])
            time.sleep(10)
            if o.ups:  # 客户端该收的一条不少
                info_out = [int(d(f"show route export p{k} count").text.split()[0]) for k in range(o.ups, o.sessions)]
                if set(info_out) != {o.each}:
                    n = -2
        far = clients(o, out) if alive and o.ups and r["阶段"] == "停" else {}
        for k in range(o.ups, o.sessions):  # 每路一两百 MB,用完就删
            if os.path.exists(f"{out}.{k}"):
                os.unlink(f"{out}.{k}")
        alive = alive and d.pid() is not None
        ev = g.events()
        first = next((x[0] for x in trail if x[1] > trail[0][1] + 1 and x[3] > 0.1), None)  # 开始涨
        full = next((x[0] for x in trail if limit and x[1] > limit / 1e6 * 0.98), None)  # 顶到上限
        gone = trail[-1][0] if not alive else None
        info = {**r, "开始涨、顶到上限、没了(秒)": [first, full, gone], "进程还在": alive, "级别": levels[:12], "各项最高 MB": {k: round(v / 1e6, 1) for k, v in top.items()}, "缓冲上限中位、最大、积压合计 KB": socks[:4] + socks[4::max(1, len(socks) // 8)], "过程": [x for i, x in enumerate(trail) if x[1] and (i < 24 and i % 3 == 0 or i % max(1, len(trail) // 12) == 0)][:22], "上限 MB": limit and round(limit / 1e6, 1), "最高 MB": round(int(g.get("memory.peak")) / 1e6, 1), "停稳 MB": round(int(g.get("memory.current")) / 1e6, 1), "限额事件": ev, "最后一版条数": n, "客户端核对过几路": len(far), "客户端不对的": {k: v for k, v in far.items() if v}}
        print(impl, "限内存" if limit else "不限", json.dumps(info, ensure_ascii=False), flush=True)
        if alive:
            d.stop(timeout=120)
    os.rmdir(g.path)
    return info


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sessions", type=int, default=24)
    ap.add_argument("--each", type=int, default=100000)
    ap.add_argument("--secs", type=float, default=60)
    ap.add_argument("--fill", default="0.88")
    ap.add_argument("--ups", type=int, default=3)
    ap.add_argument("--slow", action="store_true")
    ap.add_argument("--cpus", type=int, default=0, help="被测只用前几个核")
    ap.add_argument("--cut", action="store_true", help="反证:砍掉一个客户端收到的一截,必须判不过")
    ap.add_argument("--times", type=int, default=1)
    ap.add_argument("--limits", default="", help="直接给上限 MB,逗号分开,不先量;0 是不限。几种程序对比、反证都要用同一组")
    ap.add_argument("--impl", default="rbird", help="bird、rbird,逗号分开就都跑。官方没有级别,那一条不判")
    o = ap.parse_args()
    limits = [float(x) for x in o.limits.split(",") if x]
    if not limits:
        steady = once(o, None)["停稳 MB"]
        limits = [steady / float(x) for x in o.fill.split(",")]
    rc, sums, high = {}, {}, []
    for mb, k in ((mb, k) for k in range(o.times) for mb in limits):
        for impl in o.impl.split(",")[:: 1 if k % 2 == 0 else -1]:
            r = once(o, int(mb * 1e6) or None, impl)
            ok = {
                "没被杀": r["进程还在"] and not r["限额事件"]["oom_kill"],
                "碰到上限 0 次": not r["限额事件"]["max"],
                "会话一个没断": not r["断开"],
                "停手后每条都是最后一版": r["最后一版条数"] == (o.ups or o.sessions) * o.each,
                "每个客户端收到的都对": not o.ups or r["客户端核对过几路"] == o.sessions - o.ups and not r["客户端不对的"],
            }
            if impl == "rbird" and mb:
                high.append(any(x[1] in ("high", "critical") for x in r["级别"]))
                if not high[-1]:
                    print("(没升到过高:余量够,限速没用上)")
            good = every(ok.values(), bool, 5)
            print(f"== {impl} 上限 {mb:.0f} MB:", "过" if good else "不过:" + "、".join(k for k, v in ok.items() if not v), flush=True)
            rc.setdefault(impl, []).append(good)
            sums.setdefault((impl, mb), []).append((good, r["最高 MB"], r["各项最高 MB"]["套接字"]))
    for (impl, mb), v in sorted(sums.items(), key=lambda x: (x[0][1], x[0][0])):
        print(f"{impl} 上限 {mb:.0f} MB:过 {sum(x[0] for x in v)}/{len(v)},最高 {[x[1] for x in v]} MB,其中套接字 {[x[2] for x in v]}")
    sys.stdout.flush()
    # 有 rbird 就判 rbird 的每一场,官方只作对照;单跑官方才判官方
    mine = rc.get("rbird") or rc.get("bird", [])
    if not every(mine, bool, o.times * len(limits)):
        os._exit(1)
    if high and not any(high):
        # 都过了,可是一次也没逼到限速那一级:没测到,不能算过
        print("没测到:限了内存的几场都没升到过高,把上限再收紧", flush=True)
        os._exit(3)
    os._exit(0)


if __name__ == "__main__":
    main()
