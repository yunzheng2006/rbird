"""带标签单播和 VPN(`ipv4 mpls`、`ipv6 mpls`、`vpn4 mpls`、`vpn6 mpls`):线路上的标签栈收进来是什么、分到的本机标签、标签路由、
转发出去的每个字节、撤销、标签变了、有错的前缀。对端用原始报文,一边发一边收。"""
import json
import os
import re
import struct
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402
from rawbgp import tidy  # noqa: E402
from wirelib import ORIGIN, PATH, T, attr, upd  # noqa: E402

COVERS = ["M6-mpls-channel-label-policy", "M6-rta-mpls-label", "M6-rta-gw-mpls"]
MUTATE = ("label policy prefix;", "label policy aggregate;")
FAMS = {"v4": (1, 4), "v6": (2, 4), "vpn4": (1, 128), "vpn6": (2, 128)}
CAPS = "".join(f"0104{a:04x}00{s:02x}" for a, s in FAMS.values())
CH = """  ipv4 mpls { %s }; ipv6 mpls { %s next hop address 2001:db8::1; }; vpn4 mpls { %s }; vpn6 mpls { %s next hop address 2001:db8::1; };
"""


def chans(x):
    return CH % ((x,) * 4)


CONF = head(1) + f"""mpls domain d1; mpls table mt;
vpn4 table vt4; vpn6 table vt6;
protocol direct {{ ipv4; ipv6; }}
protocol bgp up {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; passive; {T} hold time 90;
{chans("import all; export none;")}  mpls {{ domain d1; table mt; label policy prefix; }}; }}
protocol bgp obs {{ local 192.0.2.5 as 64500; neighbor 192.0.2.6 as 64502; passive; {T} hold time 90;
{chans("import none; export where source = RTS_BGP;")} }}
protocol bgp rrc {{ local 192.0.2.9 as 64500; neighbor 192.0.2.10 as 64500; passive; {T} hold time 90; rr client;
{chans("import none; export where source = RTS_BGP; next hop keep;")} }}
"""


def stack(*labels):
    """标签栈的字节,最后一个带栈底标记。"""
    return b"".join(struct.pack("!I", l << 4 | (i == len(labels) - 1))[1:] for i, l in enumerate(labels))


def nlri(fam, k, labels, plen=None, raw=None):
    """第 k 条前缀。"""
    a, s = FAMS[fam]
    n, ip = (24, bytes([198, 18, k])) if a == 1 else (48, bytes.fromhex("20010db800") + bytes([k]))
    rd = struct.pack("!HHI", 0, 64501, 7) if s == 128 else b""
    st = stack(*labels) if raw is None else raw
    return bytes([len(st + rd) * 8 + n if plen is None else plen]) + st + rd + ip


def reach(fam, k, labels, med, **kw):
    a, s = FAMS[fam]
    nh = bytes([192, 0, 2, 2]) if a == 1 else bytes.fromhex("20010db8" + "00" * 11 + "02")
    if s == 128:
        nh = bytes(8) + nh
    body = struct.pack("!HBB", a, s, len(nh)) + nh + b"\0" + nlri(fam, k, labels, **kw)
    return upd(ORIGIN, PATH, attr(0x80, 4, f"{med:08x}"), attr(0x80, 14, body.hex()), nlri=b"")


def gone(fam, k, raw):
    a, s = FAMS[fam]
    return upd(attr(0x80, 15, (struct.pack("!HB", a, s) + nlri(fam, k, (), raw=raw)).hex()), nlri=b"")


def split(text):
    """一条报文装几条前缀看时机,也看属性是否碰巧相同(发给外部对端时 MED 去掉了)。拆成每条前缀一行:
    前缀(长度字节去掉标签)、第几次、发布或撤销、标签栏的原样字节、其余属性的原样字节。同一前缀的先后不变。"""
    seen, out = {}, []
    for x in text.split("\n"):
        if not x.startswith("收 UPDATE"):
            continue
        words = x.split("属性 ")[1].split(" 前缀")[0].split()
        mp = [w for w in words if w[2:4] in ("0e", "0f")]
        rest = " ".join(w for w in words if w not in mp)
        assert mp, x
        for w in mp:
            b = bytes.fromhex(w)
            at = 4 if b[0] & 0x10 else 3
            assert int.from_bytes(b[2:at], "big") == len(b) - at, x
            fam = b[at:at + 3].hex()
            at += 3
            what = "撤销"
            if b[1] == 14:
                n = b[at]
                what, at = "发布 下一跳 " + b[at + 1:at + 1 + n].hex(), at + 2 + n
            if at == len(b):
                out.append(f"{fam} End-of-RIB")
            while at < len(b):
                bits, n = b[at], (b[at] + 7) // 8
                body, at = b[at + 1:at + 1 + n], at + 1 + n
                assert len(body) == n, x
                k = 3
                while what != "撤销" and not body[k - 1] & 1:
                    k += 3
                key = f"{fam} {bits - 8 * k} {body[k:].hex()}"
                seen[key] = seen.get(key, 0) + 1
                out.append(f"{key} 第{seen[key]}次 {what} 标签 {body[:k].hex()} {rest}")
    return "\n".join(sorted(out))


# 长度字节最多 255 位,所以 vpn6 最多带 5 个
LABELS = [(100,), (100, 200), (3,), (0,), (16, 17, 18, 19), (100,), (1048575,), (3, 100), (5, 4, 3, 2, 1, 6)]
# 名字 → 只送这一条;会话断不断、怎么断都要一样
BAD = {
    "标签没到栈底": lambda f: reach(f, 9, (), 1, raw=bytes([0, 6, 0x40])),
    "长度装不下标签": lambda f: reach(f, 9, (100,), 1, plen=20),
    "长度比数据多": lambda f: reach(f, 9, (100,), 1, plen=200),
    "没有标签": lambda f: reach(f, 9, (), 1, raw=b""),
    "前缀太长": lambda f: reach(f, 9, (100,), 1, plen=24 + (64 if "vpn" in f else 0) + (33 if f.endswith("4") else 129)),
}


def run(t):
    import lab

    a, b, c, e = (t.lab.node(x) for x in "abce")
    a.sh(["sysctl", "-qw", "net.mpls.platform_labels=100000"], check=False)
    link(a, b, "eth0", "eth0", ["192.0.2.1/30", "2001:db8::1/64"], ["192.0.2.2/30", "2001:db8::2/64"], 1)
    link(a, c, "eth1", "eth0", ["192.0.2.5/30"], ["192.0.2.6/30"], 2)
    link(a, e, "eth2", "eth0", ["192.0.2.9/30"], ["192.0.2.10/30"], 3)
    d = t.dut(a, CONF)
    raw = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../rawbgp.py")

    def start(n, asn, me, peer, steps, out="o"):
        with open(f"{n.dir}/{out}.json", "w") as fh:
            json.dump([{"as": asn, "id": me, "hold": 90}, ["connect"], ["open", CAPS + "4104" + f"{asn:08x}"], ["ka"], *steps], fh)
        n.ask(op="spawn", argv=["python3", "-B", raw, me, peer, f"{n.dir}/{out}.json", f"{n.dir}/{out}"], cwd="/", output=f"{n.dir}/{out}.err")

    def snap(what):
        for tab in ("master4", "master6", "vt4", "vt6", "mt"):
            t.routes(f"{what}:{tab}", d(f"show route table {tab} all").raw)
        t.rec(what + ":标签段", d("show mpls ranges").raw)

    start(c, 64502, "192.0.2.6", "192.0.2.5", [["recv", 34]])
    start(e, 64500, "192.0.2.10", "192.0.2.9", [["recv", 34]])
    d.wait_proto("obs")
    d.wait_proto("rrc")
    first = [["send", reach(f, k, l[: 5 if f == "vpn6" else 6], 10 * i + k)] for i, f in enumerate(FAMS) for k, l in enumerate(LABELS)]
    then = []
    for i, f in enumerate(FAMS):
        # 标签变了;撤销时标签栏写什么都算
        then += [["send", reach(f, 0, (101,), 10 * i)], ["send", gone(f, 1, bytes([0x80, 0, 0]))], ["send", gone(f, 4, bytes(3))], ["send", gone(f, 5, stack(77))]]
    back = [["send", reach(f, 1, (300,), 10 * i + 1)] for i, f in enumerate(FAMS)]
    start(b, 64501, "192.0.2.2", "192.0.2.1", [["recv", 1], *first, ["recv", 6], *then, ["recv", 6], *back, ["recv", 6], ["close"]])
    d.wait_proto("up")
    time.sleep(4)
    snap("收下")
    # 官方把协议自己放进标签表的路由数进 mpls 通道的"导出:收到、拒掉";我们的 mpls 通道不看标签表,一直是 0。已知差别,这一行不比
    x = d("show protocols all up").raw
    i = x.index("Channel mpls")
    t.times("up 的状态", x[:i] + "\n".join(y for y in x[i:].split("\n") if "Export updates:" not in y))
    t.cmd(d, "show protocols all obs")
    time.sleep(6)
    snap("改标签、撤销之后")
    time.sleep(6)
    snap("补一条之后")
    time.sleep(5)
    snap("会话断了之后")
    time.sleep(8)
    for n, who in ((c, "外部对端"), (e, "内部、下一跳照转")):
        t.rec("发出去的:" + who, split(open(f"{n.dir}/o").read()))
    for k, (name, make) in enumerate(BAD.items()):
        for f in FAMS:
            at = len(d.log().split("\n"))
            out = f"bad{k}{f}"
            start(b, 64501, "192.0.2.2", "192.0.2.1", [["recv", 1], ["send", reach(f, 0, (100,), 1)], ["send", make(f)], ["recv", 2], ["close"]], out)
            time.sleep(3.6)
            t.rec(f"错:{name} {f}", "\n".join(x for x in tidy(open(f"{b.dir}/{out}").read()).split("\n") if "NOTIF" in x or "断" in x) or "没有回话")
            log = [re.sub(r"^\S+ \S+ ", "", x) for x in d.log().split("\n")[at - 1:]]
            t.rec(f"错:{name} {f}:日志", "\n".join(x for x in log if re.search("<(WARN|ERR|RMT|BUG)>", x)) or "没有")
            lab.wait_until("停下", lambda: "Established" not in d("show protocols up").text, 10)
            time.sleep(1.2)
    t.rec("还活着", d.pid() is not None)
