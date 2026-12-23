#!/usr/bin/env python3
"""与官方 bird 互通并对拍:同一拓扑、同样的事件先全部用 bird 跑,再混着跑,逐步比较
每台的路由(类型、开销、宣告者、下一跳)和 `show ospf …` 的输出。

用法:run.py <场景> [bird|rbird …每台一个]
"""
import os, re, sys, time
from lab import *

# SELF=1:bird 之间也互相比,看它自己两次运行差在哪
SELF = os.environ.get("SELF")

H = "hello 1; dead 4; wait 3; retransmit 2;"


def proto(v, body, export="none", extra=""):
    fam = "ipv4" if v == 2 else "ipv6"
    e = f"filter {{ if source = RTS_STATIC then {{ {export} accept; }} reject; }}" if export != "none" else "none"
    return f"protocol ospf v{v} o{v} {{ {fam} {{ import all; export {e}; }}; {extra}\n{body} }}\n"


def base(i):
    return f"router id 10.255.0.{i};\nprotocol device {{ }}\nipv4 table master4;\nipv6 table master6;\n"


class Mesh:
    """混合拓扑:7 台,环、弦、一个广播网,v2 与 v3 同时跑。"""
    n = 7
    insts = ["o2", "o3"]
    # 链路 → {节点: 开销}
    links = [{1: 10, 2: 10}, {2: 10, 3: 5}, {3: 5, 4: 10}, {4: 10, 1: 30},
             {4: 7, 5: 7, 6: 9}, {6: 10, 7: 10}, {7: 20, 3: 20}, {5: 11, 2: 40}]
    lan = 5
    ext = {7: ("198.51.100.0/24", "2001:db8:a::/48", 20), 5: ("203.0.113.0/24", "2001:db8:b::/48", None)}

    def __init__(self):
        self.cost = {(l + 1, i): c for l, e in enumerate(self.links) for i, c in e.items()}

    def build(self, lab):
        for e in self.links:
            lab.link(list(e))
        for i, (a, b, m) in self.ext.items():
            lab.n[i].exports = {("o2", a): m, ("o3", b): m}

    def conf(self, i):
        s = base(i)
        x = self.ext.get(i)
        if x:
            s += f"protocol static s4 {{ ipv4; route {x[0]} blackhole; }}\n"
            s += f"protocol static s6 {{ ipv6; route {x[1]} blackhole; }}\n"
        for v in (2, 3):
            b = "area 0 {\n"
            lo = f"192.0.2.{i}/32" if v == 2 else f"2001:db8:ffff::{i:x}/128"
            b += f"  stubnet {lo} {{ cost 1; }};\n"
            for (l, k), c in sorted(self.cost.items()):
                if k == i:
                    t = "broadcast" if l == self.lan else "ptp"
                    b += f'  interface "l{l}" {{ type {t}; cost {c}; {H} }};\n'
            e = "none" if not x else (f"ospf_metric1 = {x[2]};" if x[2] else " ")
            s += proto(v, b + "};", e)
        return s

    def steps(self, lab):
        yield "初次收敛", lambda: None
        yield "静默断链 3–4", lambda: lab.silent(3, False)
        yield "恢复", lambda: lab.silent(3, True)

        def cost():
            self.cost[(1, 1)] = self.cost[(1, 2)] = 50
            for i in (1, 2):
                lab.n[i].configure(self.conf(i))
        yield "改开销 1–2", cost

        def restart():
            lab.n[5].stop(hard=True)
            time.sleep(1)
            lab.n[5].start(self.conf(5))
        yield "5 号突然重启", restart

        def down():
            lab.n[4].ip("link set l4 down")
        yield "4 号拔掉一个口", down


class Areas:
    """多区域:骨干 1–2,区 1 为 stub(2–3),区 2 为 NSSA(1–4),区 3 普通并汇总(2–5)。"""
    n = 5
    insts = ["o2", "o3"]

    def build(self, lab):
        for e in ([1, 2], [2, 3], [1, 4], [2, 5]):
            lab.link(e)
        lab.n[4].exports = {("o2", "198.51.100.0/24"): 20, ("o3", "2001:db8:a::/48"): 20}
        lab.n[5].exports = {("o2", "203.0.113.0/24"): None, ("o3", "2001:db8:b::/48"): None}

    where = {1: {0: 1, 2: 3}, 2: {0: 1, 1: 2, 3: 4}, 3: {1: 2}, 4: {2: 3}, 5: {3: 4}}

    def conf(self, i):
        s = base(i)
        x = {4: ("198.51.100.0/24", "2001:db8:a::/48", "ospf_metric1 = 20;"),
             5: ("203.0.113.0/24", "2001:db8:b::/48", " ")}.get(i)
        if x:
            s += f"protocol static s4 {{ ipv4; route {x[0]} blackhole; }}\n"
            s += f"protocol static s6 {{ ipv6; route {x[1]} blackhole; }}\n"
        for v in (2, 3):
            b = ""
            for a, l in self.where[i].items():
                b += f"area {a} {{ {['', 'stub;', 'nssa; summary;', ''][a]}\n"
                if a == 3 and i == 2:
                    p = "10.0.4.0/23" if v == 2 else "2001:db8:4::/47"
                    b += f"  networks {{ {p}; }};\n"
                if a in (0, 3) and (i != 2 or a == 0) or i in (3, 4):
                    lo = f"192.0.2.{i}/32" if v == 2 else f"2001:db8:ffff::{i:x}/128"
                    b += f"  stubnet {lo} {{ cost 1; }};\n"
                b += f'  interface "l{l}" {{ type ptp; cost 10; {H} }};\n}};\n'
            s += proto(v, b, x[2] if x else "none")
        return s

    def steps(self, lab):
        yield "初次收敛", lambda: None
        yield "静默断链 2–5", lambda: lab.silent(4, False)
        yield "恢复", lambda: lab.silent(4, True)

        def restart():
            lab.n[1].stop(hard=True)
            time.sleep(1)
            lab.n[1].start(self.conf(1))
        yield "区边界 1 号(兼 NSSA 转换)突然重启", restart


class Merge:
    """2、3 号引入同一个外部网段,1 号合并成等价多路;带 ospf_tag 与 rfc1583 选路。"""
    n = 3
    insts = ["o2", "o3"]
    ext = {"o2": "198.51.100.0/24", "o3": "2001:db8:a::/48"}

    def build(self, lab):
        lab.link([1, 2])
        lab.link([1, 3])
        for i in (2, 3):
            lab.n[i].exports = {(k, a): "20 77" for k, a in self.ext.items()}

    def conf(self, i):
        s = base(i)
        if i > 1:
            s += f"protocol static s4 {{ ipv4; route {self.ext['o2']} blackhole; }}\n"
            s += f"protocol static s6 {{ ipv6; route {self.ext['o3']} blackhole; }}\n"
        for v in (2, 3):
            b = f'area 0 {{ interface "l*" {{ type ptp; cost 10; {H} }}; }};'
            x = " rfc1583compat yes;" if v == 2 else ""
            s += proto(v, b, "ospf_metric1 = 20; ospf_tag = 77;" if i > 1 else "none",
                       "ecmp yes; merge external yes;" + x)
        return s

    def check(self, k, routes):
        # 光"一致"不够:确认真的合并出两个下一跳、带上了标记
        for x in self.ext.items():
            info, nh = routes[1][x]
            assert len(nh) == (1 if k == 1 else 2) and "[4d]" in info, (k, info, nh)

    def steps(self, lab):
        yield "初次收敛", lambda: None
        yield "断掉 1–3", lambda: lab.silent(2, False)
        yield "恢复", lambda: lab.silent(2, True)


def ptp(name, v, kind="ptp", opts="", extra="", n=2, inst=""):
    """一条链路上几台直接相连的小场景,每次只看一种选项。"""
    class P:
        insts = [f"o{v}"]

        def build(self, lab):
            lab.link(list(range(1, n + 1)))

        def conf(self, i):
            lo = f"192.0.2.{i}/32" if v == 2 else f"2001:db8:ffff::{i:x}/128"
            nb = ""
            if kind in ("nbma", "ptmp"):
                a = "10.0.1." if v == 2 else "fe80::1:"
                nb = "neighbors {" + "".join(f" {a}{j} eligible;" for j in range(1, n + 1) if j != i) + " };"
            b = f'area 0 {{ stubnet {lo} {{ cost 1; }}; interface "l1" {inst} {{ type {kind}; {H} {nb} {opts} }}; }};'
            return base(i) + proto(v, b, extra=extra)

        def steps(self, lab):
            yield "初次收敛", lambda: None
    P.n = n
    P.__name__ = name
    return P


SMALL = {
    "ptp": ("ptp", ""), "bcast": ("broadcast", ""), "nbma": ("nbma", "poll 2;"), "ptmp": ("ptmp", "poll 2;"),
    "ttl": ("ptp", "ttl security yes;"), "ecmpw": ("ptp", "ecmp weight 7;"),
    "hmac": ("ptp", 'authentication cryptographic; password "k1" { id 5; algorithm hmac sha256; };'),
    "hmac512": ("ptp", 'authentication cryptographic; password "k1" { id 5; algorithm hmac sha512; };'),
}
SMALL2 = {
    "md5": ("ptp", 'authentication cryptographic; password "k1" { id 5; };'),
    "simple": ("ptp", 'authentication simple; password "k1";'),
    "netmask0": ("ptp", "ptp netmask no; ptp address no;"),
    "netmask1": ("ptp", "ptp netmask yes; ptp address yes;"),
}
SMALL3 = {"linkoff": ("ptp", "link lsa suppression yes;")}
CASES = {"mesh": Mesh, "areas": Areas, "merge": Merge,
         "inst2": ptp("inst", 2, inst="instance 5"), "inst3": ptp("inst", 3, inst="instance 5")}
for v, t in ((2, {**SMALL, **SMALL2}), (3, {**SMALL, **SMALL3})):
    for k, (kind, o) in t.items():
        CASES[f"{k}{v}"] = ptp(k, v, kind, o, n=3 if kind != "ptp" else 2)


def settle(lines, pat):
    """把相邻的、匹配 pat 的行排个序。"""
    r, run = [], []
    for l in lines + [None]:
        if l is not None and re.match(pat, l):
            run.append(l)
        else:
            r += sorted(run) + ([l] if l is not None else [])
            run = []
    return r


def shows(lab, n):
    """各种 show 的输出;时间一类必然不同的内容抹掉。"""
    r = {}
    for inst in lab.insts:
        t = n.cmd(f"show ospf neighbors {inst}")
        t = re.sub(r"\t *\d+\.\d{3}\t", "\tT\t", t).splitlines()
        # 邻居按出现先后排,先后本来就不固定
        r["neighbors", inst] = t[:2] + sorted(t[2:])
        r["interface", inst] = n.cmd(f"show ospf interface {inst}").splitlines()
        r["ospf", inst] = [l for l in n.cmd(f"show ospf {inst}").splitlines() if "LSAs in DB" not in l]
        for k in ("topology", "topology all", "state", "state all"):
            r[k, inst] = n.cmd(f"show ospf {k} {inst}").splitlines()
        t = n.cmd(f"show ospf lsadb {inst}")
        t = re.sub(r"  [0-9a-f]{8} +\d+    [0-9a-f]{4}", "  SEQ", t)
        if inst == "o3":
            # v3 的区间网段、外部 LSA 按生成先后编号,bird 自己两次运行也不同(SELF=1 可见),
            # 编号和由它决定的排列不比
            t = re.sub(r"(?m)^( (?:2003|4005)  )\S+ +", r"\1ID  ", t)
            for k in ("state", "state all"):
                r[k, inst] = settle(r[k, inst], r"\t\txnetwork ")
        t = t.splitlines()
        r["lsadb", inst] = settle(t, r" [0-9a-f]{4}  ") if inst == "o3" else t
    return r


def play(case, kinds, want=None):
    c = CASES[case]()
    lab = Lab(kinds, c.insts)
    out, bad = [], 0
    try:
        c.build(lab)
        for i, n in lab.n.items():
            n.start(c.conf(i))
        for k, (name, f) in enumerate(c.steps(lab)):
            f()
            t0 = time.monotonic()
            snap = lambda: {i: n.routes() for i, n in lab.n.items()}
            if want:
                t = wait(lambda: snap() == want[k][0], 25, 0.3)
                # 与路由无关的内容(比如对端已拔线、等 dead 才消失的邻居)可能更晚才到位
                look = lambda: {i: shows(lab, n) for i, n in lab.n.items() if n.kind == "rbird" or SELF}
                wait(lambda: all(want[k][1][i] == x for i, x in look().items()), 12, 0.5)
            else:
                # 基准:连续 12 秒不变才算稳定(初次收敛要 6–8 秒,期间路由可能一直是空的)
                last, since = None, time.monotonic()
                while time.monotonic() - since < 12:
                    s = snap()
                    if s != last:
                        last, since = s, time.monotonic()
                    time.sleep(0.3)
                t = since - t0
            # 汇总与外部 LSA 的收尾要多等一轮调度
            time.sleep(2.5)
            got = snap(), {i: shows(lab, n) for i, n in lab.n.items()}
            out.append(got)
            if hasattr(c, "check"):
                c.check(k, got[0])
            if not want:
                print(f"[{case} 基准] {name}:{sum(len(r) for r in got[0].values())} 条路由,邻居 Full {[fulls(n) for n in lab.n.values()]},{t:.1f} 秒")
                continue
            if t is None:
                bad += 1
                print(f"[{case}] {name}:路由不一致")
                for i in lab.n:
                    a, b = want[k][0][i], got[0][i]
                    for x in sorted(set(a) | set(b)):
                        if a.get(x) != b.get(x):
                            print(f"  n{i}({lab.n[i].kind}) {x}\n    bird  {a.get(x)}\n    混合  {b.get(x)}")
            else:
                print(f"[{case}] {name}:路由一致,{t:.1f} 秒")
            for i in lab.n:
                for x, a in want[k][1][i].items():
                    b = got[1][i][x]
                    if a != b and (lab.n[i].kind == "rbird" or SELF):
                        bad += 1
                        import difflib
                        print(f"  n{i} show {x} 不同:")
                        print("\n".join("    " + l for l in list(difflib.unified_diff(a, b, "bird", "rbird", lineterm="", n=1))[:24]))
        for i, n in lab.n.items():
            if n.p.poll() is not None:
                bad += 1
                print(f"n{i} 退出了")
            l = open(f"{n.d}/log").read()
            m = [x for x in l.splitlines() if re.search(r"<(RMT|AUTH|ERR|WARN|BUG)>|panicked", x)
                 and "scheduling policy" not in x]
            if m and want:
                print(f"  n{i}({n.kind}) 日志:", *m[:6], sep="\n    ")
    finally:
        lab.close()
    return out, bad


def main():
    bad = 0
    for case in sys.argv[1].split(","):
        n = CASES[case].n
        want, _ = play(case, ["bird"] * n)
        mixes = [sys.argv[2:]] if sys.argv[2:] else [
            ["rbird" if i % 2 == 0 else "bird" for i in range(n)],
            ["bird" if i % 2 == 0 else "rbird" for i in range(n)]]
        for k in mixes:
            print(f"-- {' '.join(k)}")
            bad += play(case, k, want)[1]
    print("全部一致" if not bad else f"有 {bad} 处不同")
    sys.exit(bool(bad))


if __name__ == "__main__":
    main()
