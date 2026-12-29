"""选路的随机对拍:属性只取很小的范围,让大量路由在前几步打平,一路比到最后;每一步增、改、撤之后整表逐条比,含同一前缀内的先后。

五种选项组合各一张表,灌同样的东西:默认;deterministic med;med metric 加 igp metric 关;prefer older;path metric 关。
每张表六条会话:三条 eBGP(两个邻居 AS),三条 iBGP(一条是反射客户)。覆盖优先级、下一跳可达、LLGR 旧路由、本地优先级、AIGP、路径长度、来源、
MED、内外、IGP 开销、originator 与 router id、cluster list 长度、对端地址。最后换 IGP 开销、断一条会话。
"""
import json
import os
import random
import re
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from common import head, link  # noqa: E402
from wirelib import attr, upd  # noqa: E402

EMPTY_OK = {"断过的会话": "只记对端(被测)主动断开的;一条都不该断,最后那步是造报文的自己关的,不算"}
COVERS = ["BGP-024", "RIB-003", "RIB-018"]
MUTATE = ("deterministic med on;", "deterministic med off;")
MODES = ["", "deterministic med on;", "med metric on; igp metric off;", "prefer older on;", "path metric off;"]
# (AS, 选项);对端地址末位与 router id 的大小次序故意相反
PEERS = [(64501, ""), (64501, ""), (64502, ""), (64500, ""), (64500, "rr client;"), (64500, "")]
N = 250
IGP = "protocol static igp { ipv4 { table %s; }; route 198.18.200.1/32 via 192.0.2.2 { igp_metric = %d; }; route 198.18.200.2/32 via 192.0.2.2 { igp_metric = %d; }; }\n"
u32 = lambda x: struct.pack("!I", x).hex()


def addr(v, k):
    return f"192.0.2.{10 + v * 10 + k}"


def conf(m1=20, m2=30):
    c = head(1) + "protocol direct { ipv4; }\nfilter imp { if (64500, 1) ~ bgp_community then preference = 120; accept; }\n"
    for v, opt in enumerate(MODES):
        c += f"ipv4 table t{v};\n" + (IGP % (f"t{v}", m1, m2)).replace("static igp", f"static igp{v}")
        for k, (asn, own) in enumerate(PEERS):
            c += f"protocol bgp p{v}{k} {{ local 192.0.2.1 as 64500; neighbor {addr(v, k)} as {asn}; passive; {own} {opt} ipv4 {{ table t{v}; import filter imp; export none; aigp on; }}; }}\n"
    return c


def draw(r, v, k):
    """一条路由的属性。大多数取默认值,好让比较走得深。"""
    asn = PEERS[k][0]
    inner = asn == 64500
    first = r.choice([64501, 64502, 64501]) if inner else asn
    path = [first] + ([65001] if r.random() < 0.25 else [])
    a = [attr(0x40, 1, r.choice(["00", "00", "00", "02"])), attr(0x40, 2, f"02{len(path):02x}" + "".join(map(u32, path)))]
    nh = r.choice(["c612c801", "c612c801", "c612c802", "c612c803"]) if inner else "c00002%02x" % (10 + v * 10 + k)
    a.append(attr(0x40, 3, nh))
    med = r.choice([None, 0, 10, 10])
    if med is not None:
        a.append(attr(0x80, 4, u32(med)))
    if inner:
        a.append(attr(0x40, 5, u32(r.choice([100, 100, 100, 200]))))
    com = ([0xFFFF0006] if r.random() < 0.12 else []) + ([64500 << 16 | 1] if r.random() < 0.06 else [])
    if com:
        a.append(attr(0xC0, 8, "".join(map(u32, com))))
    if inner:
        if (o := r.choice([None, 1, 2])) is not None:
            a.append(attr(0x80, 9, u32(0x0A000000 + o)))
        if (n := r.choice([0, 1, 1, 2])):
            a.append(attr(0x80, 10, "".join(u32(0x0A0A0A00 + x) for x in range(n))))
    if r.random() < 0.25:
        a.append(attr(0x80, 26, "01000b" + "%016x" % r.choice([5, 5, 9])))
    return a


def script():
    """返回步骤:每步一个会话(五张表同一个序号)动手,先后因此固定。"""
    steps, r = [], random.Random(20)
    nlri = lambda i: bytes([24, 100, 64 + (i >> 8), i & 255])
    for s in range(26):
        k = s if s < 6 else r.randrange(6)
        step = {}
        picks = [(i, r.random() < 0.3 and s >= 6, r.randrange(1 << 30)) for i in range(N) if r.random() < (0.75 if s < 6 else 0.4)]
        for v in range(len(MODES)):
            step[str(v * 6 + k)] = [upd(nlri=b"", wd=nlri(i)) if gone else upd(*draw(random.Random(seed), v, k), nlri=nlri(i)) for i, gone, seed in picks]
        steps.append(step)
    steps.append({str(v * 6 + 3): "close" for v in range(len(MODES))})
    return steps


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/24"], ["192.0.2.2/24"] + [f"{addr(v, k)}/24" for v in range(len(MODES)) for k in range(6)])
    d = t.dut(a, conf())
    steps = script()
    peers = [{"addr": addr(v, k), "as": asn, "id": f"10.1.{v}.{99 - k}", "caps": "010400010001" + "0200" + "4104" + u32(asn)} for v in range(len(MODES)) for k, (asn, _) in enumerate(PEERS)]
    f = f"{b.dir}/many"
    with open(f + ".play", "w") as fh:
        json.dump({"peers": peers, "steps": steps}, fh)
    lab.wait_until("等对端", lambda: d("show protocols").text.count("Passive") == len(peers), 20)
    b.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "../manybgp.py"), "192.0.2.1", f + ".play", f + ".st"], cwd="/", output=f + ".err")

    def st():
        try:
            with open(f + ".st") as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return {}

    lab.wait_until("都建立", lambda: d("show protocols").text.count("Established") == len(peers), 30)
    count = lambda: re.findall(r"Import (?:updates|withdraws):.*", d("show protocols all").text)

    def snap(w):
        seen = [None, 0.0]

        def still():
            now = count()
            if now != seen[0]:
                seen[:] = [now, time.monotonic()]
            return time.monotonic() - seen[1] > 0.5

        lab.wait_until(w, still, 30, 0.1)
        for v in range(len(MODES)):
            t.routes(f"{w}:{MODES[v] or '默认'}", d(f"show route table t{v} where source = RTS_BGP").raw)

    for i in range(len(steps)):
        with open(f + ".go.new", "w") as fh:
            fh.write(str(i + 1))
        os.rename(f + ".go.new", f + ".st.go")
        lab.wait_until(f"第 {i + 1} 步发完", lambda: st().get("done", 0) > i, 30, 0.05)
        snap(f"第 {i + 1} 步")
        if i == 19:
            d.write(conf(30, 20))
            d("configure")
            time.sleep(1)
            snap("IGP 开销对调")
    t.rec("断过的会话", st().get("down"))
    t.rec("计数", "\n".join(count()))
    # 表里每一条,含落选的,连同全部属性
    for v in range(len(MODES)):
        x = d(f"show route table t{v} all").raw
        t.routes(f"全部路由与属性:{MODES[v] or '默认'}", x)
        t.rec(f"条数:{MODES[v] or '默认'}", d(f"show route table t{v} count").text)
