"""OSPF 待发报文有上限(OSPF-020)。被测是 rbird;要与官方比用时的那段,同场给官方跑同样的过程。

造报文的是 bench/ospf_flood.py。待发字节看 `show status load` 的 `OSPF pending` 一行:程序在待发列表上当场记的峰值,起来以后不清零,
所以每一段都用新起的被测。上限取自 crates/ospf/src/config.rs:单个邻居 1–8 MiB(整库的 4 倍夹在中间),每个实例合计 32 MiB。

一 攻击:重复请求、旧版本、先灌大库再要,各一段。待发和常驻的峰值不超;同时另一个邻居(官方)的 OSPF、BFD 一次没断
二 合计:六个邻居都灌好库,把被测停住一秒,各发一个报文,再放开,让它们落进同一批。必须真压到 32 MiB 附近,又不超过
三 正常同步:约 130 条、10 KB,和十倍的一档;七个邻居同时起。一条不丢(dropped 为 0),各家的库与被测逐条相同;v2、v3 同时
四 碰上限之后:库有 300 条 64 KB 的,七个官方邻居同时来同步,被测走走停停,让请求挤在一起。碰到了上限才算测到;
  全部收齐的用时不超过官方加一个重传周期

反证程序去掉了去重和上限,一个报文就攒三百多兆:用 FLOOD_COUNT=1 跑,第一段就该判不过。被测都关在 600 MB 的组里。
"""
import json
import os
import re
import signal
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from common import every, head  # noqa: E402

COVERS = ["OSPF-020"]
ALONE = True
MIB = 1 << 20
ONE_MIN, ONE_MAX, TOTAL = MIB, 8 * MIB, 32 * MIB
COUNT = int(os.environ.get("FLOOD_COUNT", 32))
FLOOD = os.path.join(HERE, "../../bench/ospf_flood.py")
RXMT = 5
IF = f"type ptp; hello 2; dead 8; retransmit {RXMT}; cost 10;"
BFD = 'protocol bfd { interface "*" { min rx interval 100 ms; min tx interval 100 ms; multiplier 3; }; }\n'
PENDING = re.compile(r"OSPF pending:\s+peak (\d+) bytes, (\d+) for one neighbor; (\d+) LSAs dropped, (\d+) repeated")
ROW = re.compile(r"^\s*([0-9a-f]{4})\s+(\S+)\s+(\S+)\s+([0-9a-f]{8})\s+\d+\s+([0-9a-f]{4})\s*$", re.M)


class Group:
    """被测关在里面:反证程序会把内存撑爆,不能连累整台机器。"""

    def __init__(self, tag):
        self.dir = f"/sys/fs/cgroup/flood-{tag}-{os.getpid()}"
        os.mkdir(self.dir)
        self.put("memory.max", str(600 * MIB))
        self.put("memory.swap.max", "0")

    def put(self, k, v, d=None):
        with open(f"{d or self.dir}/{k}", "w") as f:
            f.write(v)

    def start(self, node, d):
        with open(f"/proc/{node.p.pid}/cgroup") as g:
            home = "/sys/fs/cgroup" + g.read().strip().split("::", 1)[1]
        self.put("cgroup.procs", str(node.p.pid))
        try:
            d.start()
        finally:
            self.put("cgroup.procs", str(node.p.pid), home)

    def close(self):
        try:
            os.rmdir(self.dir)
        except OSError:
            pass


class Flood:
    """在节点里跑 ospf_flood.py,按行读它说的话。"""

    def __init__(self, node, k, mode, **kw):
        self.node, self.out = node, f"{node.dir}/flood"
        opt = [f"--{a}={v}" for a, v in {"iface": "e0", "src": f"10.9.{k}.2", "dst": f"10.9.{k}.1", "rid": f"203.0.113.{200 + k}", "hello": 2, "dead": 8, **kw}.items()]
        self.pid = node.ask(op="spawn", argv=["python3", "-B", FLOOD, mode, *opt], cwd="/", output=self.out)["pid"]

    def said(self):
        with open(self.out) as f:
            text = f.read()
        if self.node.ask(op="poll", pid=self.pid)["rc"] not in (None, 0):
            import lab

            raise lab.Fail(f"造报文的没走到能攻击的状态,这遍作废:{text[-800:]}")
        return {x["at"]: x for x in map(json.loads, re.findall(r"^\{.*\}$", text, re.M))}

    def wait(self, at, timeout):
        import lab

        return lab.wait_until(f"造报文的到 {at}", lambda: self.said().get(at), timeout, 0.1)

    def stop(self):
        if self.node.ask(op="poll", pid=self.pid)["rc"] is None:
            os.kill(self.pid, signal.SIGKILL)


def wire(a, b, k):
    """a 的 e<k> 接 b 的 e0。b 那头先不开:要大家同时起。"""
    a.ip(f"link add e{k} address 02:00:00:00:{k:02x}:01 type veth peer name e0 address 02:00:00:00:{k:02x}:02 netns {b.p.pid}")
    a.up(f"e{k}", f"10.9.{k}.1/30", f"2001:db8:9:{k}::1/64")
    b.up("e0", f"10.9.{k}.2/30", f"2001:db8:9:{k}::2/64")
    b.ip("link set e0 down")


def rows(d, inst):
    """库里的 LSA,去掉年龄。只在一条链路上传的(v3 的 0008)各家本来就不同。"""
    return {x for x in ROW.findall(d(f"show ospf lsadb {inst}").text) if x[0] != "0008"}


def pending(d):
    s = d("show status load").text
    m = PENDING.search(s)
    if not m:
        raise AssertionError(f"show status load 里没有 OSPF pending:\n{s}")
    return tuple(map(int, m.groups()))


def memory(d, k):
    with open(f"/proc/{d.pid()}/status") as f:
        return int(re.search(rf"^{k}:\s+(\d+)", f.read(), re.M)[1]) << 10


def run(t):
    import lab

    if not os.path.exists(FLOOD):
        raise lab.Fail("没有 bench/ospf_flood.py")

    def boxed(tag, impl, conf):
        """起一个关在组里的被测。"""
        n = t.lab.node(tag)
        return n, n.daemon(impl, conf, start=False), Group(tag)

    def attack(mode):
        """一:一个邻居攻击,另一个邻居看着。"""
        tag = f"a{mode[0]}"
        n, d, g = boxed(tag, "rbird", head(1) + BFD + f'protocol ospf v2 o4 {{ ipv4 {{ import all; export none; }}; area 0 {{ interface "e1" {{ {IF} }}; interface "e2" {{ {IF.replace("hello 2; dead 8", "hello 1; dead 4")} bfd yes; }}; }}; }}\n')
        bad, good = t.lab.node(tag + "x"), t.lab.node(tag + "y")
        wire(n, bad, 1)
        wire(n, good, 2)
        for x in (bad, good):
            x.ip("link set e0 up")
        f = None
        try:
            g.start(n, d)
            w = t.peer(good, head(2) + "debug protocols { states, events };\n" + BFD + f'protocol ospf v2 o {{ ipv4 {{ import all; export none; }}; area 0 {{ interface "e0" {{ {IF.replace("hello 2; dead 8", "hello 1; dead 4")} bfd yes; }}; }}; }}\n')
            seen = lambda: ("Full/" in w("show ospf neighbors o").text, re.findall(r"^10\.9\.2\.1\s+\S+\s+(\S+)\s+(\S+ \S+)", w("show bfd sessions").text, re.M))
            lab.wait_until("旁边那个邻居起来", lambda: seen()[0] and seen()[1] and seen()[1][0][0] == "Up", 40)
            f = Flood(bad, 1, mode, count=COUNT, hold=15)
            f.wait("loaded", 300)
            # 灌库时另一个邻居也在收,从这里开始才算攻击期间
            before, mark = seen(), len(w.log())
            rss = memory(d, "VmRSS")
            f.wait("attack", 60)
            done = f.wait("done", 90)
            if not d.pid():
                raise AssertionError(f"{mode}:被测没了")
            peak, one, dropped, repeated = pending(d)
            grew = memory(d, "VmHWM") - rss
            print(f"{mode}:待发峰值 {peak},单个邻居 {one},不答 {dropped},重复 {repeated};常驻多了 {grew >> 20} MB;{done}", flush=True)
            most = ONE_MAX if mode == "distinct" else ONE_MIN
            if one > most or peak > TOTAL:
                raise AssertionError(f"{mode}:待发 {peak}、单个邻居 {one} 字节,上限 {TOTAL}、{most}")
            if grew > 2 * TOTAL:
                raise AssertionError(f"{mode}:待发字节没超,常驻却多了 {grew >> 20} MB")
            if mode == "distinct" and not dropped or mode != "distinct" and (dropped or not repeated):
                raise AssertionError(f"{mode}:该挡的没挡在该挡的地方:不答 {dropped},重复 {repeated}")
            log = [x for x in w.log()[mark:].split("\n") if re.search(r"from Full|session down|state changed.*Down|Neighbor .* down", x, re.I)]
            if log or seen() != before:
                raise AssertionError(f"{mode}:旁边那个邻居断过:{log[:3]},{before} -> {seen()}")
            if not done["still_sees_us"]:
                raise AssertionError(f"{mode}:攻击之后被测不再发 hello:{done}")
            t.rec(f"{mode}:待发没超,旁边的邻居没断", True)
        finally:
            if f:
                f.stop()
            if d.pid():
                d.kill()
            time.sleep(0.5)
            g.close()

    def total():
        """二:六个邻居挤进同一批。"""
        ifs = " ".join(f'interface "e{k}" {{ {IF} }};' for k in range(1, 7))
        n, d, g = boxed("tot", "rbird", head(1) + f"protocol ospf v2 o4 {{ ipv4 {{ import all; export none; }}; area 0 {{ {ifs} }}; }}\n")
        go, fs = f"{n.dir}/go", []
        try:
            g.start(n, d)
            for k in range(1, 7):
                b = t.lab.node(f"tot{k}")
                wire(n, b, k)
                b.ip("link set e0 up")
                fs.append(Flood(b, k, "distinct", count=1, hold=10, go=go))
                fs[-1].wait("loaded", 300)
            d.signal(signal.SIGSTOP)
            open(go, "w").close()
            for f in fs:
                f.wait("attack", 20)
            time.sleep(1)
            d.signal(signal.SIGCONT)
            for f in fs:
                f.wait("done", 60)
            if not d.pid():
                raise AssertionError("合计:被测没了")
            peak, one, dropped, _ = pending(d)
            print(f"合计:待发峰值 {peak},单个邻居 {one},不答 {dropped};常驻最多 {memory(d, 'VmHWM') >> 20} MB", flush=True)
            if peak > TOTAL or one > ONE_MAX:
                raise AssertionError(f"合计超了:{peak}、{one},上限 {TOTAL}、{ONE_MAX}")
            if peak < TOTAL - 2 * MIB or not dropped:
                raise lab.Short(f"没压到合计的封顶,只到 {peak},这段没有测到")
            t.rec("合计停在封顶", True)
        finally:
            for f in fs:
                f.stop()
            if d.pid():
                d.signal(signal.SIGCONT)
                d.kill()
            time.sleep(0.5)
            g.close()

    def sync(scale):
        """三:七个邻居同时初次同步。"""
        tag = f"s{scale}"
        ext = lambda v: "".join(f"route {f'10.{100 + (i >> 8)}.{i & 255}.0/24' if v == 4 else f'2001:db8:{0x1000 + i:x}::/48'} unreachable;" for i in range(120 * scale))
        stub = lambda v: "".join(f"stubnet {f'10.{200 + (i >> 8)}.{i & 255}.0/24' if v == 4 else f'2001:db8:{0x8000 + i:x}::/48'};" for i in range(450 * scale if v == 4 else 0))
        ospf = lambda v, own, ifs: f"protocol ospf v{v // 2} o{v} {{ ipv{v} {{ import all; export {'where proto = \"x' + str(v) + '\"' if own else 'none'}; }}; area 0 {{ {stub(v) if own else ''} {ifs} }}; }}\n"
        ifs = " ".join(f'interface "e{k}" {{ {IF} }};' for k in range(1, 8))
        conf = head(1) + "".join(f"protocol static x{v} {{ ipv{v}; {ext(v)} }}\n" + ospf(v, True, ifs) for v in (4, 6))
        n = t.lab.node(tag)
        d = n.daemon("rbird", conf, start=False)
        ps = []
        for k in range(1, 8):
            b = t.lab.node(f"{tag}n{k}")
            wire(n, b, k)
            ps.append(t.peer(b, head(k + 1) + "".join(ospf(v, False, f'interface "e0" {{ {IF} }};') for v in (4, 6))))
        d.start()
        time.sleep(2)
        for p in ps:
            p.node.ip("link set e0 up")
        t0 = time.monotonic()
        for v in (4, 6):
            lab.wait_until(f"v{v // 2} 七个都 Full", lambda: every(ps, lambda p: "Full/" in p(f"show ospf neighbors o{v}").text, 7), 90, 0.1)
        took = time.monotonic() - t0
        for v in (4, 6):
            lab.wait_until(f"v{v // 2} 各家的库与被测相同", lambda: every(ps, lambda p: rows(p, f"o{v}") == rows(d, f"o{v}"), 7), 30, 0.5)
            have = len(rows(d, f"o{v}"))
            if have < 120 * scale:
                raise lab.Short(f"v{v // 2} 库里只有 {have} 条,规模不对")
        peak, one, dropped, _ = pending(d)
        print(f"{scale} 倍:v2 {len(rows(d, 'o4'))} 条、v3 {len(rows(d, 'o6'))} 条,{took:.1f} 秒都 Full;待发峰值 {peak},单个邻居 {one}", flush=True)
        if dropped:
            raise AssertionError(f"正常同步碰了上限:丢了 {dropped} 条")
        t.rec(f"{scale} 倍的库:一条不丢,七家逐条相同", True)
        for x in (d, *ps):
            x.stop()

    def late(impl, r):
        """四:一个灌库,七个官方邻居同时来同步,被测走走停停。返回全部收齐用了多少秒。"""
        tag = f"{impl[0]}{r}"
        ifs = " ".join(f'interface "e{k}" {{ {IF} }};' for k in range(1, 9))
        n, d, g = boxed(tag, impl, head(1) + f"protocol ospf v2 o4 {{ ipv4 {{ import all; export none; }}; area 0 {{ {ifs} }}; }}\n")
        f, ps = None, []
        try:
            g.start(n, d)
            src = t.lab.node(tag + "f")
            wire(n, src, 8)
            src.ip("link set e0 up")
            # 只灌库,不攻击
            f = Flood(src, 8, "distinct", count=0, hold=600)
            f.wait("loaded", 300)
            whole = rows(d, "o4")
            if len(whole) < 300:
                raise lab.Short(f"库里只有 {len(whole)} 条")
            for k in range(1, 8):
                b = t.lab.node(f"{tag}n{k}")
                wire(n, b, k)
                ps.append(t.peer(b, head(k + 1) + f'protocol ospf v2 o {{ ipv4 {{ import none; export none; }}; area 0 {{ interface "e0" {{ {IF} }}; }}; }}\n'))
            time.sleep(1)
            for p in ps:
                p.node.ip("link set e0 up")
            t0, left = time.monotonic(), list(ps)
            far = lambda p: len([x for x in rows(p, "o") if x[2].startswith("203.0.")]) >= 300 and "Full/" in p("show ospf neighbors o").text
            while left:
                if time.monotonic() - t0 > 180:
                    raise AssertionError(f"{impl}:180 秒还有 {len(left)} 个邻居没收齐")
                d.signal(signal.SIGSTOP)
                time.sleep(0.4)
                d.signal(signal.SIGCONT)
                time.sleep(0.4)
                left = [p for p in left if not far(p)]
            took = time.monotonic() - t0
            if impl == "rbird":
                peak, one, dropped, _ = pending(d)
                print(f"第 {r} 遍 rbird:{took:.1f} 秒收齐;待发峰值 {peak},单个邻居 {one},不答 {dropped}", flush=True)
                if peak > TOTAL or one > ONE_MAX:
                    raise AssertionError(f"超了上限:{peak}、{one}")
                if not dropped:
                    raise lab.Short("没碰到上限,这段没有测到")
            else:
                print(f"第 {r} 遍官方:{took:.1f} 秒收齐", flush=True)
            return took
        finally:
            if f:
                f.stop()
            for p in ps:
                if p.pid():
                    p.kill()
            if d.pid():
                d.signal(signal.SIGCONT)
                d.kill()
            time.sleep(0.5)
            g.close()

    for mode in ("repeat", "old", "distinct"):
        attack(mode)
    total()
    for scale in (1, 10):
        sync(scale)
    for r in (1, 2):
        # 先后倒过来跑一遍
        got = {i: late(i, r) for i in (("bird", "rbird") if r == 1 else ("rbird", "bird"))}
        if got["rbird"] > got["bird"] + RXMT:
            raise AssertionError(f"第 {r} 遍:碰上限后收齐用了 {got['rbird']:.1f} 秒,官方 {got['bird']:.1f} 秒,多了不止一个重传周期")
        t.rec(f"第 {r} 遍:碰上限后收齐不比官方多过一个重传周期", True)
