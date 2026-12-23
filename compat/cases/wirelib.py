"""bgp/open、bgp/wire*的公用部分。报文层:OPEN 里的能力、UPDATE 的编码、未知属性转发、各种出错 UPDATE 的三档处理、各种断会话的代码、乱码。"""
import json
import os
import re
import struct
import time

from common import head, link
from rawbgp import tidy

HERE = os.path.dirname(os.path.abspath(__file__))
T = "connect delay time 1; connect retry time 1; error wait time 1, 1; error forget time 1;"
CONF = head(1) + f"""protocol static own {{ ipv4;
  route 198.18.1.0/24 unreachable {{ bgp_med = 5; bgp_community.add((9, 9)); bgp_large_community.add((3, 2, 1)); bgp_ext_community.add((rt, 64500, 7)); }};
  route 198.18.2.0/24 unreachable; route 198.18.3.0/25 unreachable; route 198.18.4.0/24 unreachable {{ bgp_path.prepend(4200000001); }}; }}
protocol static own6 {{ ipv6; route 2001:db8:1::/48 unreachable; route 2001:db8:2::/48 unreachable; }}
protocol bgp up {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; passive; {T} hold time 90;
  ipv4 {{ import all; export where source = RTS_STATIC; }}; ipv6 {{ import all; export where source = RTS_STATIC; next hop address 2001:db8::1; }}; }}
protocol bgp obs {{ local 192.0.2.5 as 64500; neighbor 192.0.2.6 as 64502; {T} ipv4 {{ import none; export where source = RTS_BGP; }}; }}
"""
# 多协议 v4、v6,路由刷新,4 字节 AS
CAPS = "010400010001" + "010400020001" + "0200" + "4104" + struct.pack("!I", 64501).hex()


def attr(flags, code, body):
    b = bytes.fromhex(body)
    return bytes([flags | (0x10 if len(b) > 255 else 0), code]) + (struct.pack("!H", len(b)) if len(b) > 255 else bytes([len(b)])) + b


ORIGIN, PATH, NH = attr(0x40, 1, "00"), attr(0x40, 2, "0201" + "0000fbf5"), attr(0x40, 3, "c0000202")
NLRI = bytes.fromhex("18" + "cb0071")  # 203.0.113.0/24


def upd(*attrs, nlri=NLRI, wd=b"", alen=None):
    a = b"".join(attrs)
    b = struct.pack("!H", len(wd)) + wd + struct.pack("!H", len(a) if alen is None else alen) + a + nlri
    return (b"\xff" * 16 + struct.pack("!HB", 19 + len(b), 2) + b).hex()


def raw(t, body, n=None, mark=b"\xff" * 16):
    b = bytes.fromhex(body)
    return (mark + struct.pack("!HB", 19 + len(b) if n is None else n, t) + b).hex()


OK = upd(ORIGIN, PATH, NH)
# 名字 → 会话建立、先送一条好的之后再送的报文
BAD = {
    "好的": OK,
    "只撤销": upd(nlri=b"", wd=NLRI),
    "未知可选传递": upd(ORIGIN, PATH, NH, attr(0xC0, 200, "0102030405")),
    "未知可选传递,已置 partial": upd(ORIGIN, PATH, NH, attr(0xE0, 201, "aa")),
    "未知可选非传递": upd(ORIGIN, PATH, NH, attr(0x80, 202, "bb")),
    "未知公认": upd(ORIGIN, PATH, NH, attr(0x40, 203, "cc")),
    "没有 ORIGIN": upd(PATH, NH),
    "没有 AS_PATH": upd(ORIGIN, NH),
    "没有 NEXT_HOP": upd(ORIGIN, PATH),
    "ORIGIN 值错": upd(attr(0x40, 1, "07"), PATH, NH),
    "ORIGIN 长度错": upd(attr(0x40, 1, "0000"), PATH, NH),
    "ORIGIN 标志错": upd(attr(0xC0, 1, "00"), PATH, NH),
    "AS_PATH 段类型错": upd(ORIGIN, attr(0x40, 2, "0901" + "0000fbf5"), NH),
    "AS_PATH 段长度错": upd(ORIGIN, attr(0x40, 2, "0205" + "0000fbf5"), NH),
    "AS_PATH 首个不是对端": upd(ORIGIN, attr(0x40, 2, "0201" + "0000fbff"), NH),
    "AS_PATH 有我方 AS": upd(ORIGIN, attr(0x40, 2, "0202" + "0000fbf5" + "0000fbf4"), NH),
    "NEXT_HOP 长度错": upd(ORIGIN, PATH, attr(0x40, 3, "c00002")),
    "NEXT_HOP 是我方地址": upd(ORIGIN, PATH, attr(0x40, 3, "c0000201")),
    "NEXT_HOP 是 0": upd(ORIGIN, PATH, attr(0x40, 3, "00000000")),
    "MED 长度错": upd(ORIGIN, PATH, NH, attr(0x80, 4, "0000")),
    "LOCAL_PREF 来自 eBGP": upd(ORIGIN, PATH, NH, attr(0x40, 5, "000000c8")),
    "团体长度错": upd(ORIGIN, PATH, NH, attr(0xC0, 8, "00090009ff")),
    "扩展团体长度错": upd(ORIGIN, PATH, NH, attr(0xC0, 16, "0002fbf400")),
    "大团体长度错": upd(ORIGIN, PATH, NH, attr(0xC0, 32, "0000000100000002")),
    "空团体": upd(ORIGIN, PATH, NH, attr(0xC0, 8, "")),
    "重复的 ORIGIN": upd(ORIGIN, ORIGIN, PATH, NH),
    "ORIGINATOR_ID 来自 eBGP": upd(ORIGIN, PATH, NH, attr(0x80, 9, "01020304")),
    "ATOMIC_AGGREGATE 长度错": upd(ORIGIN, PATH, NH, attr(0x40, 6, "00")),
    "AGGREGATOR 长度错": upd(ORIGIN, PATH, NH, attr(0xC0, 7, "0000fbf5")),
    "属性总长超出": upd(ORIGIN, PATH, NH, alen=200),
    "撤销长度超出": raw(2, "00ff" + "18cb0071"),
    "单个属性超出": upd(ORIGIN, PATH, NH, bytes([0xC0, 8, 200, 1, 2])),
    "NLRI 掩码 33": upd(ORIGIN, PATH, NH, nlri=bytes.fromhex("21cb007100ff")),
    "NLRI 截断": upd(ORIGIN, PATH, NH, nlri=bytes.fromhex("18cb00")),
    "NLRI 主机位不为 0": upd(ORIGIN, PATH, NH, nlri=bytes.fromhex("14cb007f")),
    "NLRI 是组播": upd(ORIGIN, PATH, NH, nlri=bytes.fromhex("18e00001")),
    "MP_REACH 下一跳长度错": upd(ORIGIN, PATH, attr(0x80, 14, "00020105" + "2001000000" + "00" + "3020010db80100"), nlri=b""),
    "MP_REACH 正常": upd(ORIGIN, PATH, attr(0x80, 14, "00020110" + "20010db8000000000000000000000002" + "00" + "3020010db80100"), nlri=b""),
    "没协商的地址族": upd(ORIGIN, PATH, attr(0x80, 14, "00190104" + "c0000202" + "00" + "18cb0071"), nlri=b""),
    "标记不是全 1": raw(4, "", mark=b"\xfe" * 16),
    "长度小于 19": raw(4, "", n=18),
    "长度大于 4096": raw(2, "00000000", n=5000),
    "KEEPALIVE 带内容": raw(4, "00"),
    "未知类型": raw(9, "00"),
    "再来一个 OPEN": raw(1, "04fbf5005ac000020200"),
    "刷新:正常": raw(5, "00010001"),
    "刷新:没协商的族": raw(5, "00190001"),
    "刷新:长度错": raw(5, "0001"),
    "NOTIFICATION": raw(3, "0602"),
    "NOTIFICATION 带说明": raw(3, "0602" + "05" + b"hello".hex()),
    "乱码": "00112233445566778899aabbccddeeff" * 8,
    "半个报文": OK[:60],
}
OPENS = {
    "没有能力": ("", {}), "只有 v4": ("010400010001", {}), "版本 5": (CAPS, {"ver": 5}), "AS 不符": (CAPS, {"as": 64999}), "保持时间 2": (CAPS, {"hold": 2}), "保持时间 0": (CAPS, {"hold": 0}),
    "router id 是 0": (CAPS, {"id": "0.0.0.0"}), "router id 与我方相同": (CAPS, {"id": "192.0.2.1"}), "4 字节 AS 能力不符": (CAPS[:-8] + "0000ffff", {}), "能力截断": ("0104000100", {}), "未知能力": (CAPS + "c803010203", {}),
}


V4, V6 = "ipv4 { import none; export none; %s };", "ipv6 { import none; export none; %s };"
# 会话选项 → 我方 OPEN 里的能力(哪些、什么内容、什么次序)
SAYS = {
    "默认,v6 写在前": V6 % "" + V4 % "", "不带能力": "capabilities off;" + V4 % "", "扩展报文": "enable extended messages on;" + V4 % "",
    "不要路由刷新": "enable route refresh off;" + V4 % "", "不要增强刷新": "enable enhanced route refresh off;" + V4 % "", "不要 4 字节 AS": "enable as4 off;" + V4 % "",
    "重启完整": "graceful restart yes; graceful restart time 55;" + V4 % "" + V6 % "", "不参与重启": "graceful restart no; long lived graceful restart no;" + V4 % "",
    "只有 v6 重启": "graceful restart no;" + V4 % "" + V6 % "graceful restart yes;", "长期保留": "graceful restart yes; long lived graceful restart yes; long lived stale time 77;" + V4 % "" + V6 % "long lived stale time 99999;",
    "只有 v4 长期保留": "graceful restart yes; long lived graceful restart aware;" + V4 % "long lived graceful restart yes;" + V6 % "",
    "角色": "local role customer;" + V4 % "", "主机名": "advertise hostname on;" + V4 % "", "多路径收发": V4 % "add paths on;" + V6 % "add paths tx;", "多路径只收": V4 % "add paths rx;" + V6 % "",
    "扩展下一跳": V4 % "extended next hop on;" + V6 % "", "多种地址族": "ipv6 multicast { table m6; import none; export none; }; ipv4 multicast { table m4; import none; export none; };" + V6 % "" + V4 % "",
    "保持时间 0": "hold time 0;" + V4 % "",
    "全都要": "enable extended messages on; local role peer; advertise hostname on; graceful restart yes; long lived graceful restart yes;" + V6 % "add paths on;" + V4 % "add paths on; extended next hop on;",
}
MANY = "ipv4 table m4; ipv6 table m6;\n" + "".join(
    f"protocol bgp say{i} {{ local 198.51.100.1 as {4200000007 if i % 2 else 64500}; neighbor 198.51.100.{10 + i} as 64501; passive; {T} {x} }}\n" for i, x in enumerate(SAYS.values()))


def check(t, part):
    """part:open = 能力与首轮下发;0、1、2 = 出错报文的三分之一。"""
    import lab

    a, b, c = t.lab.node("a"), t.lab.node("b"), t.lab.node("c")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30", "2001:db8::1/64"], ["192.0.2.2/30", "2001:db8::2/64"], 1)
    link(a, c, "eth1", "eth0", ["192.0.2.5/30"], ["192.0.2.6/30"], 2)
    if part == "open":
        link(a, b, "eth2", "eth1", ["198.51.100.1/24"], [f"198.51.100.{10 + i}/24" for i in range(len(SAYS))], 3)
    d = t.dut(a, CONF + (MANY if part == "open" else ""))
    o = t.peer(c, head(3) + f"protocol bgp x {{ local 192.0.2.6 as 64502; neighbor 192.0.2.5 as 64500; {T} ipv4 {{ import all; export none; }}; }}\n")
    d.wait_proto("obs")

    def play(steps, ends=("192.0.2.2", "192.0.2.1"), **h):
        f = f"{b.dir}/play"
        with open(f, "w") as fh:
            json.dump([{"as": 64501, "id": "192.0.2.2", "hold": 90, **h}, *steps], fh)
        if os.path.exists(f + ".out"):
            os.unlink(f + ".out")
        r = b.run(["python3", "-B", os.path.join(HERE, "rawbgp.py"), *ends, f, f + ".out"], timeout=40)
        with open(f + ".out") as fh:
            return tidy(fh.read()) + r["err"]

    def ready():
        lab.wait_until("等对端", lambda: (d("show protocols up").text.split("\n")[1].split() + ["", ""])[6] in ("Passive", "Active"), 20)

    if part == "open":
        ready()
        x = play([["connect"], ["recv", 1], ["open", CAPS], ["recv", 1], ["ka"], ["recv", 2]])
        t.rec("我方的 OPEN 与首轮下发", x)
        for i, name in enumerate(SAYS):
            t.rec("我方的 OPEN:" + name, play([["connect"], ["recv", 0.5], ["close"]], (f"198.51.100.{10 + i}", "198.51.100.1")))
        ready()
        for name, (caps, h) in OPENS.items():
            x = play([["connect"], ["open", caps], ["recv", 1.2], ["ka"], ["recv", 1]], **h)
            t.rec("OPEN:" + name, "\n".join(y for y in x.split("\n") if "UPDATE" not in y and "收 OPEN" not in y))
            ready()
        return
    ready()
    for name, m in list(BAD.items())[part::3]:
        n = len(d.log())
        play_steps = [["connect"], ["open", CAPS], ["ka"], ["recv", 0.6], ["send", OK], ["wait", 0.3], ["mark", "送出"], ["send", m], ["recv", 1.0]]
        # 趁会话还在时看两边的路由
        f = f"{b.dir}/play"
        with open(f, "w") as fh:
            json.dump([{"as": 64501, "id": "192.0.2.2", "hold": 90}, *play_steps, ["wait", 1.5], ["close"]], fh)
        out = f + ".out"
        if os.path.exists(out):
            os.unlink(out)
        pid = b.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "rawbgp.py"), "192.0.2.2", "192.0.2.1", f, out], cwd="/", output="/dev/null")["pid"]
        read = lambda: open(out).read() if os.path.exists(out) else ""
        lab.wait_until("送出", lambda: "== 送出" in read() or "完" in read(), 20)
        time.sleep(0.7)
        up = "Established" in d("show protocols up").text
        rt = d("show route protocol up all").raw
        ob = o("show route all").raw
        lab.wait_until("剧本演完", lambda: b.ask(op="poll", pid=pid)["rc"] is not None, 20)
        t.rec(name + ":对端收到", tidy(read().split("== 送出\n")[-1]))
        t.rec(name + ":会话还在", up)
        t.routes(name + ":路由", rt)
        t.routes(name + ":转给别人", ob)
        t.rec(name + ":日志", "\n".join(re.sub(r"^\S+ \S+ ", "", y) for y in d.log()[n:].split("\n") if re.search(r"<(RMT|ERR|WARN|BUG)>", y)))
        ready()
    t.rec("进程还在", d.pid() is not None)
