#!/usr/bin/env python3
"""BFD 与官方 bird 互通:会话建立、认证、多跳、改间隔、断线检测时间、OSPF 随之拆邻居。

用法:bfd.py [detect|auth|multihop|passive|reconf|ospf|source …];缺省全跑。
"""
import difflib, re, sys, time
from lab import *

HEAD = 'router id 10.255.0.%d;\nlog stderr all;\ntimeformat log "%%T.%%3f";\nprotocol device { }\n'


def ts(s):
    h, m, x = s.split(":")
    return int(h) * 3600 + int(m) * 60 + float(x)


def now():
    t = time.time()
    l = time.localtime(t)
    return l.tm_hour * 3600 + l.tm_min * 60 + l.tm_sec + t % 1


def changes(n, pos=0):
    """日志里的会话状态变化:[(时刻, 对端, 从, 到)]。"""
    l = open(f"{n.d}/log").read()[pos:]
    r = re.findall(r"(\d\d:\d\d:\d\d\.\d{3}).*Session to (\S+) changed state from (\w+) to (\w+)", l)
    return [(ts(a), b, c, d) for a, b, c, d in r]


def size(n):
    return os.path.getsize(f"{n.d}/log")


def up(n):
    return sum(" Up " in l for l in n.cmd("show bfd sessions").splitlines())


def conf(i, opts, neigh="", ospf=False):
    s = HEAD % i + f'protocol bfd b1 {{ debug {{ events }}; interface "l1" {{ {opts} }}; {neigh} }}\n'
    if ospf:
        for v, f in ((2, "ipv4"), (3, "ipv6")):
            s += (f"protocol ospf v{v} o{v} {{ {f} {{ import all; export none; }};\n"
                  f' area 0 {{ interface "l1" {{ type ptp; hello 10; dead 40; bfd yes; }}; }}; }}\n')
    return s


def neigh(i, multihop=False):
    j = 3 - i
    if multihop:
        return f"neighbor 192.0.2.{j} local 192.0.2.{i} multihop yes; multihop {{ interval 100 ms; multiplier 3; }};"
    return f'neighbor 10.0.1.{j} dev "l1"; neighbor fe80::1:{j} dev "l1";'


def run(kinds, f):
    lab = Lab(kinds, [])
    lab.link([1, 2])
    try:
        return f(lab, lab.n[1], lab.n[2])
    finally:
        lab.close()


def layout(n):
    """去掉数值以后的排版。"""
    t = n.cmd("show bfd sessions") + n.cmd("show bfd sessions all")
    t = re.sub(r"\d\d:\d\d:\d\d\.\d{3}", "TIME", t)
    t = re.sub(r"(discriminator:|CSN:) +\d+", r"\1 N", t)
    t = re.sub(r"(timer:) +\d+\.\d{3} / ", r"\1 T / ", t)
    return sorted(t.splitlines())


def detect(kinds, ms=100, mult=3, rounds=12):
    def f(lab, a, b):
        o = f"interval {ms} ms; multiplier {mult};"
        for i, n in lab.n.items():
            n.start(conf(i, o, neigh(i)))
        t = wait(lambda: up(a) == 2 and up(b) == 2, 15)
        assert t is not None, a.cmd("show bfd sessions") + b.cmd("show bfd sessions")
        time.sleep(1)
        lay = layout(a), layout(b)
        lat = {1: [], 2: []}
        for _ in range(rounds):
            time.sleep(0.7)
            pos = {i: size(n) for i, n in lab.n.items()}
            t0 = now()
            lab.silent(1, False)
            t1 = now()
            time.sleep(ms * mult / 1000 + 0.5)
            for i, n in lab.n.items():
                d = [x for x in changes(n, pos[i]) if x[2] == "Up"]
                assert len(d) == 2 and all(x[3] == "Down" for x in d), (i, d)
                lat[i] += [((x[0] - t1) * 1000, (x[0] - t0) * 1000) for x in d]
            lab.silent(1, True)
            assert wait(lambda: up(a) == 2 and up(b) == 2, 15) is not None
        ok = True
        for i, n in lab.n.items():
            lo, hi = min(x[0] for x in lat[i]), max(x[1] for x in lat[i])
            # 切断时距上一个报文最多一个间隔
            good = ms * (mult - 1) - 3 <= lo and hi <= ms * mult + 30
            ok &= good
            print(f"  n{i}({n.kind}) 间隔 {ms} ms × {mult}:从切断到判定 {lo:.0f}–{hi:.0f} ms,{len(lat[i])} 次"
                  + ("" if good else "  超出范围"))
        if a.kind == "rbird":
            print("  " + a.cmd("stats").replace("\n", "\n  ").rstrip())
        return ok, lay
    return run(kinds, f)


def auth(kinds):
    ok = True
    for t in ("simple", "keyed md5", "meticulous keyed md5", "keyed sha1", "meticulous keyed sha1"):
        def f(lab, a, b):
            o = f'interval 50 ms; multiplier 5; authentication {t}; password "abc" {{ id 7; }};'
            for i, n in lab.n.items():
                n.start(conf(i, o, neigh(i)))
            if wait(lambda: up(a) == 2 and up(b) == 2, 15) is None:
                return False
            pos = size(a), size(b)
            time.sleep(3)
            return not changes(a, pos[0]) and not changes(b, pos[1])
        r = run(kinds, f)
        print(f"  认证 {t}:{'通过' if r else '失败'}")
        ok &= r
    return ok


def multihop(kinds):
    def f(lab, a, b):
        for i, n in lab.n.items():
            n.ip(f"route add 192.0.2.{3 - i} via 10.0.1.{3 - i} src 192.0.2.{i}")
            n.start(conf(i, "", neigh(i, True)))
        t = wait(lambda: up(a) == 1 and up(b) == 1, 15)
        if t is None:
            print(a.cmd("show bfd sessions"), b.cmd("show bfd sessions"))
            return False
        pos = size(a), size(b)
        time.sleep(2)
        lab.silent(1, False)
        time.sleep(0.6)
        d = [[x[2:] for x in changes(n, p)] for n, p in zip((a, b), pos)]
        print("  多跳:建立", f"{t:.1f} 秒,切断后", d)
        return all(x == [("Up", "Down")] for x in d)
    return run(kinds, f)


def passive(kinds):
    """一边 passive,两边轮流;passive 的一边要等对方先发。"""
    ok = True
    for who in (1, 2):
        def f(lab, a, b):
            for i, n in lab.n.items():
                n.start(conf(i, "interval 100 ms; multiplier 3;" + (" passive yes;" if i == who else ""), neigh(i)))
            t = wait(lambda: up(a) == 2 and up(b) == 2, 10)
            print(f"  {kinds[who - 1]} 为 passive:", "建立" if t is not None else "没建立")
            return t is not None
        ok &= run(kinds, f)

    def g(lab, a, b):
        for i, n in lab.n.items():
            n.start(conf(i, "interval 100 ms; multiplier 3; passive yes;", neigh(i)))
        t = wait(lambda: up(a) or up(b), 4)
        print("  两边都 passive:", "不建立" if t is None else "竟然建立了")
        return t is None
    return ok & run(kinds, g)


def reconf(kinds):
    def f(lab, a, b):
        for i, n in lab.n.items():
            n.start(conf(i, "interval 100 ms; multiplier 5;", neigh(i)))
        assert wait(lambda: up(a) == 2 and up(b) == 2, 15) is not None
        pos = size(a), size(b)
        for x in (300, 50, 1000, 200):
            a.configure(conf(1, f"interval {x} ms; multiplier 5;", neigh(1)))
            time.sleep(3.5)
            want = f"{max(x, 100) / 1000:.3f}"
            got = [l.split()[-2] for n in (a, b) for l in n.cmd("show bfd sessions").splitlines() if " Up " in l]
            if set(got) != {want}:
                print(f"  改成 {x} ms 后间隔应为 {want},实际 {got}")
                return False
        c = changes(a, pos[0]) + changes(b, pos[1])
        print("  连改四次间隔,会话掉线", len(c), "次")
        return not c
    return run(kinds, f)


def ospf(kinds):
    def f(lab, a, b):
        for i, n in lab.n.items():
            n.start(conf(i, "interval 100 ms; multiplier 3;", ospf=True))
        full = lambda: all(n.cmd("show ospf neighbors").count("Full/") == 2 and up(n) == 2 for n in (a, b))
        t = wait(full, 60)
        if t is None:
            print(a.cmd("show ospf neighbors"), b.cmd("show bfd sessions"))
            return False
        t0 = time.monotonic()
        lab.silent(1, False)
        gone = lambda: all(n.cmd("show ospf neighbors").count("Full/") == 0 for n in (a, b))
        t = wait(gone, 10, 0.02)
        print(f"  切断后两边 OSPF 邻居都拆掉:{t and round(t * 1000)} ms(dead 是 40 秒)")
        s = [up(n) for n in (a, b)] + [len(n.cmd("show bfd sessions").splitlines()) for n in (a, b)]
        lab.silent(1, True)
        r = wait(full, 60)
        print(f"  拆掉后会话 {s};恢复后重新建立:{r and round(r, 1)} 秒")
        return t is not None and t < 0.5 and r is not None and s == [0, 0, 2, 2]
    return run(kinds, f)


def source(kinds, mh=False):
    """本机有两个地址:对方配的是第一个,本机会话绑的是第二个,应答的源地址与对方配置的不同。

    单跳必须能建立;多跳时 rbird 要拒收并写出两个地址(比 bird 严)。"""
    def f(lab, a, b):
        o = "interval 100 ms; multiplier 3;"
        if mh:
            for i, n in lab.n.items():
                n.ip(f"route add 192.0.2.{3 - i} via 10.0.1.{3 - i}")
            a.ip("addr add 192.0.2.11/32 dev lo")
            b.ip("route add 192.0.2.11 via 10.0.1.1")
            na = "neighbor 192.0.2.2 local 192.0.2.11 multihop yes;"
            nb = "neighbor 192.0.2.1 local 192.0.2.2 multihop yes;"
        else:
            a.ip("addr add 10.0.1.11/24 dev l1")
            na, nb = 'neighbor 10.0.1.2 dev "l1" local 10.0.1.11;', 'neighbor 10.0.1.1 dev "l1";'
        a.start(conf(1, o, na))
        b.start(conf(2, o, nb).replace("debug { events }", "debug { events, packets }"))
        t = wait(lambda: up(a) == 1 and up(b) == 1, 8)
        # b 是收到"换了源地址"的报文的一方
        want = not (mh and b.kind == "rbird")
        ok = (t is not None) == want
        if want:
            # 建立了还不够:源地址必须是会话绑定的那个,不能是接口的主地址
            got = set(re.findall(r"CTL received from (\S+)", open(f"{b.d}/log").read()))
            ok &= got == {"192.0.2.11" if mh else "10.0.1.11"}
            print("  对端看到的源地址", got)
        if not want:
            ok &= "192.0.2.11 - wrong source address, session expects 192.0.2.1" in open(f"{b.d}/log").read()
        print(f"  {'多跳' if mh else '单跳'} {a.kind} → {b.kind}:{'建立' if t is not None else '不建立'}"
              + ("" if ok else ",与预期不符"))
        if not ok:
            print(a.cmd("show bfd sessions"), b.cmd("show bfd sessions"), open(f"{b.d}/log").read()[-800:])
        return ok
    return run(kinds, f)


def main():
    want = sys.argv[1:] or ["detect", "auth", "multihop", "passive", "reconf", "ospf", "source"]
    ok = True
    ref = None
    mix = ["rbird", "bird"]
    for w in want:
        print(f"[{w}]")
        if w == "detect":
            r, ref = detect(["bird", "bird"], rounds=3)
            for ms, mult in ((100, 3), (50, 5), (300, 3)):
                r, lay = detect(mix, ms, mult)
                ok &= r
                if (ms, mult) == (100, 3) and lay[0] != ref[0]:
                    ok = False
                    print("  show bfd sessions 排版不同:")
                    print("\n".join(difflib.unified_diff(ref[0], lay[0], "bird", "rbird", lineterm="", n=0)))
        elif w == "source":
            for k in (["bird", "bird"], ["rbird", "bird"], ["bird", "rbird"]):
                ok &= source(k)
                ok &= source(k, True)
        else:
            r = globals()[w](mix)
            print("  通过" if r else "  失败")
            ok &= r
    print("全部通过" if ok else "有失败")
    sys.exit(not ok)


main()
