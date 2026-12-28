"""别的程序占着全机共用的内核锁,这时正好有路由要写:放锁以后多久内核改完,与同场官方比(KRN-025)。

两边同时开着,同一次占锁一起量。占 1、3、10 秒三档,每档 5 轮;占锁的人分两种:
  在跑  一条命令删掉一大组接口,占锁时基本一直在用 CPU,等锁的线程会空转
  睡着  同一条命令,CPU 配额压得很小,大半时间拿着锁没在跑,等锁的线程只能睡
每轮两步:
  一 占锁 0.2 秒后让被测写一条(写线程就此卡住),再撤一批、换一批下一跳、加一批。放锁且命令都答了以后,
     内核和该有的样子逐条相同要几秒:被测不得比官方多 1 秒以上
  二 再占 1 秒,占着时和放锁后 1 秒里,同样的前缀反复撤了又加、换来换去;停手 3 秒后内核必须和
     `show route` 逐条相同,再过 2 秒还相同
v4、v6 各两张内核表,各 3 批、每批 40 条。写线程没有真的被锁挡住的那轮不算,算没测到。

LOCKWAIT="在跑:1,3" 只跑哪些;LOCKWAIT_ROUNDS 几轮。占的是整机的锁,同一台机器上不能同时跑别的。
"""
import json
import os
import random
import re
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

COVERS = ["KRN-025"]
ALONE = True
ROUNDS, MORE, EACH = int(os.environ.get("LOCKWAIT_ROUNDS", 5)), 1.0, 40
TABS = (3100, 3200)
WANT = {k: [float(x) for x in v.split(",")] for k, v in (p.split(":") for p in os.environ.get("LOCKWAIT", "在跑:1,3,10;睡着:1,3,10").split(";"))}
NET = {4: lambda g, i: f"10.{g}.{i}.0/24", 6: lambda g, i: f"2001:db8:{g:x}{i:02x}::/48"}
GW = {4: ("192.0.2.2", "192.0.2.3"), 6: ("2001:db8:ffff::2", "2001:db8:ffff::3")}
# 批:撤的、换下一跳的(alt 优先级高,开了就换过去)、加的
FLAP = ("gone", "alt", "come")


def conf():
    o = head(1) + "ipv4 table side4;\nipv6 table side6;\n"
    for v in (4, 6):
        r = lambda g, w: " ".join(f"route {NET[v](g, i)} via {GW[v][w]};" for i in range(EACH))
        o += f"protocol static gone{v} {{ ipv{v}; {r(1, 0)} }}\nprotocol static base{v} {{ ipv{v}; {r(2, 0)} }}\n"
        o += f"protocol static alt{v} {{ disabled; ipv{v} {{ preference 300; }}; {r(2, 1)} }}\nprotocol static come{v} {{ disabled; ipv{v}; {r(3, 0)} }}\n"
        o += f"protocol pipe p{v} {{ table master{v}; peer table side{v}; import none; export all; }}\n"
        for t, k in ((f"master{v}", TABS[0]), (f"side{v}", TABS[1])):
            o += f"protocol kernel k{k}v{v} {{ kernel table {k}; scan time 600; ipv{v} {{ table {t}; import none; export all; }}; }}\n"
    return o + "protocol static poke { disabled; ipv4; route 203.0.113.9/32 blackhole; }\n"


class One:
    def __init__(self, t, impl):
        self.impl = impl
        self.a, b = t.lab.node(impl[0] + "a"), t.lab.node(impl[0] + "b")
        link(self.a, b, "e0", "e0", ["192.0.2.1/24", "2001:db8:ffff::1/64"], ["192.0.2.2/24", "192.0.2.3/24", "2001:db8:ffff::2/64", "2001:db8:ffff::3/64"])
        self.d, self.on = self.a.daemon(impl, conf()), {"gone": True, "alt": False, "come": False, "poke": False}

    def turn(self, g, on):
        for p in ([g] if g == "poke" else [g + "4", g + "6"]):
            self.d(f"{'enable' if on else 'disable'} {p}")
        self.on[g] = on

    def kernel(self):
        out = {}
        for k in TABS:
            for v in (4, 6):
                # 表里一条都没有时 ip 会报错
                r = self.a.run(["ip", "-j", f"-{v}", "route", "show", "table", str(k)])
                for x in json.loads(r["out"] or "[]"):
                    n = x["dst"] if "/" in x["dst"] else x["dst"] + ("/32" if v == 4 else "/128")
                    out[k, n] = x.get("gateway", x.get("type"))
        return out

    def should(self):
        """照开着哪些协议算出来的"""
        out = {}
        for v in (4, 6):
            for i in range(EACH):
                out.update({NET[v](1, i): GW[v][0]} if self.on["gone"] else {})
                out[NET[v](2, i)] = GW[v][int(self.on["alt"])]
                out.update({NET[v](3, i): GW[v][0]} if self.on["come"] else {})
        if self.on["poke"]:
            out["203.0.113.9/32"] = "blackhole"
        return {(k, n): g for k in TABS for n, g in out.items()}

    def shown(self):
        """`show route` 里的"""
        out = {}
        for v in (4, 6):
            for t, k in ((f"master{v}", TABS[0]), (f"side{v}", TABS[1])):
                n = None
                for x in self.d(f"show route primary table {t}").text.split("\n"):
                    if m := re.match(r"(\S+/\d+)\s+(unicast|blackhole)", x):
                        n = m[1]
                        if m[2] == "blackhole":
                            out[k, n] = "blackhole"
                    elif n and (m := re.match(r"\s+via (\S+)", x)):
                        out[k, n] = m[1]
        return out


class Hold:
    """占住内核锁约 `secs` 秒:先建好一组接口,到时一条命令删掉。`asleep`:配额压小,拿着锁也大半时间没在跑。"""

    def __init__(self, node, kind, secs):
        self.ns, self.group = ["nsenter", "-t", str(node.p.pid), "-n"], None
        self.make(1200)
        t = self.drop()[1]
        if kind == "睡着":
            self.group = f"/sys/fs/cgroup/lockwait-{os.getpid()}"
            os.makedirs(self.group, exist_ok=True)
            # 最后一个配额周期总会提前用完,照正好的算会短一两成:留余量
            with open(self.group + "/cpu.max", "w") as f:
                f.write(f"{max(1000, int(100_000 * t / (secs * 1.15)))} 100000")
            self.make(1200)
        else:
            self.make(max(50, min(30000, round(1200 * (secs * 1.25 / t) ** 0.55))))

    def make(self, n):
        cmds = "".join(f"link add x{i} group 7 type dummy\naddr add 10.9.{i >> 8}.{i & 255}/32 dev x{i}\nlink set x{i} up\n" for i in range(n))
        subprocess.run([*self.ns, "ip", "-batch", "-"], input=cmds, text=True, check=True)
        time.sleep(2)

    def drop(self):
        """(什么时候放的, 占了多久, 其中在跑几成)"""
        enter = (lambda: open(self.group + "/cgroup.procs", "w").write("0")) if self.group else None
        t0 = time.monotonic()
        p = subprocess.Popen([*self.ns, "ip", "link", "del", "group", "7"], preexec_fn=enter)
        _, st, ru = os.wait4(p.pid, 0)
        p.returncode = 0
        if st:
            raise RuntimeError("删不掉那组接口")
        t = time.monotonic()
        return t, t - t0, (ru.ru_utime + ru.ru_stime) / (t - t0)


def both(f, xs):
    """两边同时做,返回各自的结果"""
    out, ts = {}, []
    for x in xs:
        ts.append(threading.Thread(target=lambda x=x: out.__setitem__(x.impl, f(x))))
        ts[-1].start()
    for t in ts:
        t.join()
    if len(out) != len(xs):
        raise RuntimeError("有一边中途出错,见上面")
    return out


def run(t):
    import lab

    rng = random.Random(7)
    xs = [One(t, "bird"), One(t, "rbird")]
    h = t.lab.node("hold")
    for x in xs:
        lab.wait_until(f"{x.impl} 起来写齐", lambda: x.kernel() == x.should(), 30)
    bad, got = [], {}
    for kind, lens in WANT.items():
        for secs in lens:
            for k in range(ROUNDS):
                held = []
                lk, w = Hold(h, kind, secs), threading.Thread(target=lambda: held.append(lk.drop()))
                w.start()
                time.sleep(0.2)
                w.is_alive() or bad.append(f"没测到:{kind} {secs} 秒,占得太短")

                def change(x):
                    x.turn("poke", not x.on["poke"])
                    time.sleep(0.2)
                    for g in FLAP:
                        x.turn(g, not x.on[g])
                    ack = time.monotonic()
                    w.join()
                    t0, want = max(ack, held[0][0]), x.should()
                    while x.kernel() != want and time.monotonic() - t0 < 90:
                        time.sleep(0.02)
                    return ack, time.monotonic() - t0

                r = both(change, xs)
                free, us, ran = held[0]
                late = {i: v[1] for i, v in r.items()}
                # 被测的命令是当场答的;放锁前就答了、写线程才可能是被锁挡着的
                blocked = r["rbird"][0] < free
                print(f"{kind} {secs:g} 秒 第 {k + 1} 轮:实占 {us:.2f} 秒、其中在跑 {ran:.0%};改完:官方 {late['bird']:.2f},rbird {late['rbird']:.2f} 秒", flush=True)
                got.setdefault((kind, secs), []).append((late["bird"], late["rbird"]))
                if us < secs * 0.8 or not blocked:
                    bad.append(f"没测到:{kind} {secs:g} 秒,实占 {us:.2f} 秒,写线程{'' if blocked else '没'}被挡住")
                if late["rbird"] > late["bird"] + MORE:
                    bad.append(f"{kind} {secs:g} 秒 第 {k + 1} 轮:放锁后 rbird {late['rbird']:.2f} 秒才改完,官方 {late['bird']:.2f} 秒")
                # 第二步:反复变
                lk, held = Hold(h, kind, 1.0), []
                w = threading.Thread(target=lambda: held.append(lk.drop()))
                w.start()
                time.sleep(0.2)
                seeds = {x.impl: random.Random(rng.random()) for x in xs}

                def mix(x):
                    x.turn("poke", not x.on["poke"])
                    n, end = 0, None
                    while end is None or time.monotonic() < end:
                        g = seeds[x.impl].choice(FLAP)
                        x.turn(g, not x.on[g])
                        n += 1
                        if end is None and held:
                            end = time.monotonic() + 1
                    time.sleep(3)
                    one = x.kernel(), x.shown(), x.should()
                    time.sleep(2)
                    return n, *one, x.kernel()

                for i, (n, kern, shown, want, again) in both(mix, xs).items():
                    w.join()
                    if shown != want:
                        raise lab.Fail(f"{i}:用例算的和 show route 不同,差 {len(set(shown.items()) ^ set(want.items()))} 条:{sorted(set(shown.items()) ^ set(want.items()))[:4]}")
                    if kern != shown or again != shown:
                        bad.append(f"{i} {kind} {secs:g} 秒 第 {k + 1} 轮:反复变 {n} 次停手后,内核和 show route 差 {len(set(kern.items()) ^ set(shown.items()))} 条,再过 2 秒差 {len(set(again.items()) ^ set(shown.items()))} 条")
                    if n < 20:
                        bad.append(f"没测到:{i} 只变了 {n} 次")
    for (kind, secs), v in got.items():
        print(f"{kind} {secs:g} 秒:官方最长 {max(x[0] for x in v):.2f},rbird 最长 {max(x[1] for x in v):.2f} 秒", flush=True)
    if bad:
        raise AssertionError("\n".join(bad))
    t.rec("各档放锁后都在官方加 1 秒以内改完;反复变之后逐条相同", sorted(map(str, got)))
