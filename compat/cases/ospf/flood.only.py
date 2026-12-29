"""OSPF 待发报文有上限(OSPF-020)。被测是 rbird;要与官方比用时的那段,同场给官方跑同样的过程。

造报文的是 bench/ospf_flood.py。待发字节看 `show status load` 的 `OSPF pending` 一行:程序在待发列表上当场记的峰值,起来以后不清零,
所以每一段都用新起的被测。应答只记谁要哪几条,轮到时才做成报文,所以不管怎么要,待发的都只有一两个报文。

一 攻击:重复请求、旧版本、先灌大库再要,各一段。待发和常驻的峰值不超;同时另一个邻居(官方)的 OSPF、BFD 一次没断
二 合计:六个邻居都灌好库,把被测停住一秒,各发一个报文要全部,再放开,让它们落进同一批。先做好再排的话要攒 30 MiB 以上
三 实际规模:约 130 条、10 KB,和十倍的一档;七个邻居同时起。一条不丢(dropped 为 0),各家的库与被测逐条相同;v2、v3 同时;
  用时不超过同场官方加一个重传周期
四 大库(OSPF-021):130 条和 300 条 64 KB 的,七个官方邻居同时来同步,被测走走停停,让请求挤在一起
  - 用时不超过同场官方加 N 个重传周期,N = 库字节 ÷ 8 MiB,向上取整(130 条是 2,300 条是 3),按实际收下的条数算
  - 还没收齐的邻居,任何一个重传周期都要有新收到的
  - 一条不丢,没有邻居掉;最后都到 Full,库逐条相同
  时间按重传周期一档档跳,两遍只看得出大毛病。FLOOD_LAPS=8 时两种库各跑 8 遍,改判三条:用时的中位数不超过官方的 1.1 倍;
  最慢一遍不比官方最慢的多过 5.5 秒(一档);不答的条数每遍都是 0。每遍另记重传了几轮,再要的那些是发过而对端没收下,还是还没发
三、四两段都给官方跑同样的过程,停法也一样;各两遍,先后倒过来

FLOOD_PART=1 到 4 只跑那一段;不写就全跑。第四段不要另外压满机器:官方自己都要一分多钟,会撞上 180 秒的期限。

反证程序去掉了去重和上限,一个报文就攒三百多兆:用 FLOOD_COUNT=1 跑,第一段就该判不过。被测都关在 600 MB 的组里。
"""
import json
import math
import os
import re
import signal
import statistics
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from common import every, head  # noqa: E402

COVERS = ["OSPF-020"]
ALONE = True
MIB = 1 << 20
MOST = MIB  # 待发的和记着的都不该超过
STEP = 8 * MIB  # 第四段多少字节的库许多花一个重传周期
COUNT = int(os.environ.get("FLOOD_COUNT", 32))
PART = int(os.environ.get("FLOOD_PART", 0))
FLOOD = os.path.join(HERE, "../../bench/ospf_flood.py")
RXMT = 5
LAPS = int(os.environ.get("FLOOD_LAPS", 2))
SIZES = [int(x) for x in os.environ.get("FLOOD_SIZES", "130,300").split(",")]
WATCH = os.environ.get("FLOOD_WATCH", "1") == "1"  # 抓包本身也花 CPU:只比时间时关掉,重传就不数了
STOP, GO = 0.4, 0.4  # 第四段停多久、走多久
BIG = 20 + 4 + (65400 - 4) // 12 * 12  # ospf_flood.py 灌的每条多大,与它的 lsa() 一致
IF = f"type ptp; hello 2; dead 8; retransmit {RXMT}; cost 10;"
BIGIF = IF + " tx length 9000;"  # 第四段用,见开头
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


class Watch:
    """抓邻居发来的请求,和被测发出的 LSUPD 的头一片(认得出是哪条,64 KB 的一包一条)。算重传:同一条又要了一遍。"""

    def __init__(self, node):
        import lab

        self.path, self.log = f"{node.dir}/ls.pcap", f"{node.dir}/ls.log"
        self.node = node
        rule = "ip proto 89 and ((ip[15] & 3) = 2 or ((ip[6:2] & 0x1fff) = 0 and ip[21] = 4))"
        self.pid = node.ask(op="spawn", argv=["tcpdump", "--immediate-mode", "-Z", "root", "-B", "16384", "-s", "1600", "-U", "-n", "-i", "any", "-y", "LINUX_SLL2", "-w", self.path, rule], cwd="/", output=self.log)["pid"]
        lab.wait_until("开始抓包", lambda: os.path.exists(self.path) and os.path.getsize(self.path) >= 24)

    def stop(self):
        if self.node.ask(op="poll", pid=self.pid)["rc"] is None:
            os.kill(self.pid, signal.SIGINT)

    def rounds(self):
        """{邻居: 重传了几轮}, 再要的条数里发过而对端没收下的, 还没发的。"""
        import lab

        self.stop()
        lab.wait_until("抓包停下", lambda: "dropped by kernel" in open(self.log).read(), 10)
        if not re.search(r"^0 packets dropped by kernel", open(self.log).read(), re.M):
            raise lab.Short("抓包有丢的,重传算不准")
        with open(self.path, "rb") as f:
            b = f.read()
        p, parts = 24, {}
        asked, sent = {}, {}  # (邻居, 哪条) → 上次要的时刻、上次发的时刻
        last, n, lost, unsent = {}, {}, 0, 0
        while p + 16 <= len(b):
            sec, usec, size = struct.unpack("<III", b[p : p + 12])
            x, p, at = b[p + 36 : p + 16 + size], p + 16 + size, sec + usec / 1e6
            hl, ident, frag = (x[0] & 15) * 4, x[4:6], struct.unpack("!H", x[6:8])[0]
            k, body = x[14], x[hl : struct.unpack("!H", x[2:4])[0]]
            if x[15] & 3 == 1:  # 被测发的
                q = 28
                while q + 20 <= len(body):
                    sent[k, body[q + 3], body[q + 4 : q + 12]] = at
                    q += max(20, struct.unpack("!H", body[q + 18 : q + 20])[0])
                continue
            got = parts.setdefault((k, ident), {})
            got[(frag & 0x1FFF) * 8] = body
            if not frag & 0x2000:
                got["end"] = (frag & 0x1FFF) * 8 + len(body)
            if sum(len(v) for o, v in got.items() if o != "end") != got.get("end"):
                continue
            o = b"".join(got[i] for i in sorted(i for i in got if i != "end"))
            del parts[k, ident]
            if o[1] != 3:
                continue
            again = False
            for q in range(24, len(o) - 11, 12):
                key = (k, o[q + 3], o[q + 4 : q + 12])
                if key in asked:
                    again = True
                    if sent.get(key, 0) >= asked[key]:
                        lost += 1
                    else:
                        unsent += 1
                asked[key] = at
            if again:
                if at - last.get(k, 0) > 1:
                    n[k] = n.get(k, 0) + 1
                last[k] = at
        if len({k for k, _, _ in asked}) < 7:
            raise lab.Short("没抓全七个邻居的请求")
        return {k: n.get(k, 0) for k in range(1, 8)}, lost, unsent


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
            if max(one, peak) > MOST:
                raise AssertionError(f"{mode}:待发 {peak}、单个邻居 {one} 字节,最多该 {MOST}")
            if grew > 16 * MIB:
                raise AssertionError(f"{mode}:待发字节没超,常驻却多了 {grew >> 20} MB")
            if dropped or not repeated:
                raise AssertionError(f"{mode}:不答 {dropped},重复 {repeated}:不该有不答的,重复要的该挡下")
            if not re.search(r"changed state from \S+ to Full", w.log()[:mark]):
                raise lab.Fail("旁边那个邻居的日志里看不到状态变化,断没断过判不了")
            log = [x for x in w.log()[mark:].split("\n") if "changed state from" in x or re.search(r"Session to \S+ changed state|BFD session down", x)]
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
            if max(peak, one) > MOST or dropped:
                raise AssertionError(f"合计超了:{peak}、{one},不答 {dropped}")
            t.rec("六个一起要,待发没攒", True)
        finally:
            for f in fs:
                f.stop()
            if d.pid():
                d.signal(signal.SIGCONT)
                d.kill()
            time.sleep(0.5)
            g.close()

    def sync(impl, scale, r):
        """三:七个邻居同时初次同步,返回都到 Full 用了多少秒。"""
        tag = f"s{impl[0]}{scale}{r}"
        ext = lambda v: "".join(f"route {f'10.{100 + (i >> 8)}.{i & 255}.0/24' if v == 4 else f'2001:db8:{0x1000 + i:x}::/48'} unreachable;" for i in range(120 * scale))
        stub = lambda v: "".join(f"stubnet {f'10.{200 + (i >> 8)}.{i & 255}.0/24' if v == 4 else f'2001:db8:{0x8000 + i:x}::/48'};" for i in range(450 * scale if v == 4 else 0))
        ospf = lambda v, own, ifs: f"protocol ospf v{v // 2} o{v} {{ ipv{v} {{ import all; export {'where proto = \"x' + str(v) + '\"' if own else 'none'}; }}; area 0 {{ {stub(v) if own else ''} {ifs} }}; }}\n"
        ifs = " ".join(f'interface "e{k}" {{ {IF} }};' for k in range(1, 8))
        conf = head(1) + "".join(f"protocol static x{v} {{ ipv{v}; {ext(v)} }}\n" + ospf(v, True, ifs) for v in (4, 6))
        n = t.lab.node(tag)
        d = n.daemon(impl, conf, start=False)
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
        print(f"{scale} 倍第 {r} 遍 {impl}:v2 {len(rows(d, 'o4'))} 条、v3 {len(rows(d, 'o6'))} 条,{took:.1f} 秒都 Full", flush=True)
        if impl == "rbird":
            peak, one, dropped, _ = pending(d)
            print(f"  待发峰值 {peak},单个邻居 {one}", flush=True)
            if dropped:
                raise AssertionError(f"正常同步碰了上限:丢了 {dropped} 条")
        for x in (d, *ps):
            x.stop()
        return took

    def late(impl, lsas, r):
        """四:一个灌库,七个官方邻居同时来同步,被测走走停停。返回 (全部收齐的秒数, 库字节, 重传轮数最多的邻居几轮, 不答的条数)。"""
        tag = f"{impl[0]}{lsas}{r}"
        ifs = " ".join(f'interface "e{k}" {{ {BIGIF} }};' for k in range(1, 9))
        n, d, g = boxed(tag, impl, head(1) + f"protocol ospf v2 o4 {{ ipv4 {{ import all; export none; }}; area 0 {{ {ifs} }}; }}\n")
        f, ps, watch, dropped = None, [], None, 0
        big = lambda x: [y for y in rows(x, "o4") if y[2].startswith("203.0.") and not y[2].startswith("203.0.113.")]
        try:
            g.start(n, d)
            src = t.lab.node(tag + "f")
            wire(n, src, 8)
            src.ip("link set e0 up")
            # 只灌库,不攻击
            f = Flood(src, 8, "distinct", count=0, lsas=lsas, hold=900)
            f.wait("loaded", 300)
            if len(big(d)) != lsas:
                raise lab.Short(f"灌了 {lsas} 条,库里只有 {len(big(d))} 条")
            for k in range(1, 8):
                b = t.lab.node(f"{tag}n{k}")
                wire(n, b, k)
                ps.append(t.peer(b, head(k + 1) + f'debug protocols {{ states, events }};\nprotocol ospf v2 o4 {{ ipv4 {{ import none; export none; }}; area 0 {{ interface "e0" {{ {BIGIF} }}; }}; }}\n'))
            time.sleep(1)
            watch = Watch(n) if WATCH else None
            for p in ps:
                p.node.ip("link set e0 up")
            t0, left = time.monotonic(), dict(enumerate(ps, 1))
            have = {k: 0 for k in left}
            moved, slow = {}, {}  # 上次多收到的时刻;两次之间最长隔了多久
            table, period = [], 0
            while left:
                if time.monotonic() - t0 > 180:
                    raise AssertionError(f"{impl} {lsas} 条:180 秒还没收齐,各收到 {have}")
                d.signal(signal.SIGSTOP)
                time.sleep(STOP)
                d.signal(signal.SIGCONT)
                time.sleep(GO)
                for k, p in list(left.items()):
                    state = p("show ospf neighbors o4").text
                    now, c = time.monotonic(), len(big(p))
                    # 开始交换数据库了才算:在那之前没有什么可收
                    if k not in moved and re.search(r"(Exchange|Loading|Full)/", state):
                        moved[k] = now
                    if k in moved:
                        slow[k] = max(slow.get(k, 0), now - moved[k])
                    if c > have[k]:
                        have[k], moved[k] = c, now
                    if c == lsas and "Full/" in state:
                        del left[k]
                if time.monotonic() - t0 >= (period + 1) * RXMT:
                    period += 1
                    table.append(list(have.values()))
            took = time.monotonic() - t0
            print(f"{lsas} 条第 {r} 遍 {impl}:{took:.1f} 秒收齐;每 {RXMT} 秒各邻居收到 {table};最长隔 {max(slow.values()):.1f} 秒没有新的", flush=True)
            lab.wait_until("各家的库与被测相同", lambda: every(ps, lambda p: rows(p, "o4") == rows(d, "o4"), 7), 30, 0.5)
            again, lost, unsent = watch.rounds() if watch else ({0: 0}, 0, 0)
            if watch:
                print(f"  各邻居重传几轮 {again};又要了 {lost + unsent} 条次:发过、对端没收下的 {lost},还没发的 {unsent}", flush=True)
            if impl == "rbird":
                peak, one, dropped, _ = pending(d)
                print(f"  待发峰值 {peak},单个邻居 {one},不答 {dropped}", flush=True)
                if max(peak, one) > MOST or dropped and LAPS == 2:
                    raise AssertionError(f"超了:{peak}、{one},不答 {dropped}")
                # 放宽的是测量本身:一次停走,加查询和补发在路上的时间
                if stuck := {k: round(v, 1) for k, v in slow.items() if v > RXMT + STOP + GO + 1}:
                    said = f"{lsas} 条:有邻居整整一个重传周期没收到新的:{stuck},各周期 {table}"
                    if LAPS == 2:
                        raise AssertionError(said)
                    print("  " + said, flush=True)
                logs = [p.log() for p in ps]
                if not every(logs, lambda x: re.search(r"changed state from \S+ to Full", x), 7):
                    raise lab.Fail("对端日志里看不到邻居状态变化,掉没掉过判不了")
                if down := [x for g_ in logs for x in g_.split("\n") if "changed state from Full to" in x]:
                    raise AssertionError(f"{lsas} 条:有邻居掉过:{down[:3]}")
            return took, len(big(d)) * BIG, max(again.values()), dropped
        finally:
            if watch:
                watch.stop()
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

    ORDER = {1: ("bird", "rbird"), 2: ("rbird", "bird")}
    want = lambda k: PART in (0, k)
    if want(1):
        for mode in ("repeat", "old", "distinct"):
            attack(mode)
    if want(2):
        total()
    for scale in (1, 10) if want(3) else ():
        for r in ORDER:
            got = {i: sync(i, scale, r) for i in ORDER[r]}
            if got["rbird"] > got["bird"] + RXMT:
                raise AssertionError(f"{scale} 倍第 {r} 遍:rbird {got['rbird']:.1f} 秒,官方 {got['bird']:.1f} 秒,多了不止一个重传周期")
            t.rec(f"{scale} 倍的库第 {r} 遍:一条不丢,七家逐条相同,不比官方多过一个重传周期", True)
    bad = []
    for lsas in SIZES if want(4) else ():
        all_ = {"bird": [], "rbird": []}
        for r in range(1, LAPS + 1):
            got = {i: late(i, lsas, r) for i in ORDER[2 - r % 2]}
            for i, x in got.items():
                all_[i].append(x)
            most = math.ceil(got["rbird"][1] / STEP)
            print(f"{lsas} 条第 {r} 遍:库 {got['rbird'][1]} 字节,许多 {most} 个重传周期,是官方的 {got['rbird'][0] / got['bird'][0]:.2f} 倍", flush=True)
            if LAPS > 2:
                continue
            if got["rbird"][0] > got["bird"][0] + most * RXMT:
                raise AssertionError(f"{lsas} 条第 {r} 遍:rbird {got['rbird'][0]:.1f} 秒,官方 {got['bird'][0]:.1f} 秒,多了不止 {most} 个重传周期")
            t.rec(f"{lsas} 条大库第 {r} 遍:每个周期都有进展,不比官方多过 {most} 个重传周期", True)
        if LAPS > 2:
            col = lambda i, k: [x[k] for x in all_[i]]
            mid = {i: statistics.median(col(i, 0)) for i in all_}
            worst = {i: max(col(i, 0)) for i in all_}
            print(f"{lsas} 条 {LAPS} 遍:" + ";".join(f"{i} 中位数 {mid[i]:.1f} 秒,最慢 {worst[i]:.1f} 秒,重传轮数中位数 {statistics.median(col(i, 2))},各遍 {[round(x, 1) for x in col(i, 0)]} 秒、{col(i, 2)} 轮" for i in all_) + f";rbird 不答 {col('rbird', 3)}", flush=True)
            for name, ok in (
                ("中位数不超过官方 1.1 倍", mid["rbird"] <= 1.1 * mid["bird"]),
                ("最慢一遍不比官方多过 5.5 秒", worst["rbird"] <= worst["bird"] + 5.5),
                ("没有不答的", not any(col("rbird", 3))),
                ("重传轮数的中位数不比官方多", statistics.median(col("rbird", 2)) <= statistics.median(col("bird", 2))),
            ):
                t.rec(f"{lsas} 条:{name}", ok)
                if not ok:
                    bad.append(f"{lsas} 条不满足:{name}")
    if bad:
        raise AssertionError(";".join(bad))
