"""MRT:`mrtdump` 记下的会话报文与状态变化、`protocol mrt` 定时写的表、`mrt dump` 命令写的表,逐条逐字节比(只抹掉时刻)。"""
import collections
import glob
import os
import re
import struct
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import exits, head, link, wait_from  # noqa: E402

COVERS = [
    "M6-opt-mrtdump", "M6-opt-mrtdump-protocols", "M6-proto-mrtdump", "M6-cli-mrt-dump", "M6-cmd-mrtdump", "M6-cmd-mrt-dump",
    "M6-mrt-table", "M6-mrt-filter", "M6-mrt-where", "M6-mrt-filename", "M6-mrt-period", "M6-mrt-always-add-path"]
MUTATE = ("always add path yes;", "always add path no;")
GONE = struct.pack("!I", 64578)
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"


def dut(dir):
    return head(1) + f"""
mrtdump "{dir}/live.mrt";
mrtdump protocols {{ states }};
ipv4 table side;
filter odd {{ if net ~ [ 198.18.1.0/24, 198.51.100.0/22+ ] then accept; reject; }}
protocol static s4 {{ ipv4; route 198.18.1.0/24 via 192.0.2.9; route 198.18.2.0/24 unreachable {{ bgp_med = 7; bgp_path.prepend(64500); }}; }}
protocol static s6 {{ ipv6; route 2001:db8:5::/48 unreachable {{ bgp_large_community.add((64500, 1, 2)); }}; }}
protocol static ss {{ ipv4 {{ table side; }}; route 203.0.113.0/24 unreachable; }}
protocol bgp up {{ mrtdump all; local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 4200000001; {T}
  ipv4 {{ import all; export where source = RTS_STATIC; add paths rx; }}; }}
protocol bgp up6 {{ local 2001:db8::1 as 64500; neighbor 2001:db8::2 as 64502; {T} ipv6 {{ import all; export all; }}; }}
protocol bgp dead {{ mrtdump off; passive; local 192.0.2.1 as 64500; neighbor 192.0.2.77 as 64577; ipv4 {{ import all; export none; }}; }}
protocol bgp gone {{ mrtdump {{ states }}; local 192.0.2.1 as 64500; neighbor 192.0.2.78 as 64578; connect delay time 1; connect retry time 2; ipv4 {{ import all; export none; }}; }}
protocol mrt all4 {{ debug {{ events, states }}; table master4; filename "{dir}/t-%N-%Y.mrt"; period 6; }}
protocol mrt pat {{ table "*"; where net.len < 25; filename "{dir}/p-%N.mrt"; period 6; always add path yes; }}
protocol mrt flt {{ table "si*"; filter odd; filename "{dir}/f-%N.mrt"; period 6; }}
"""


PEER = head(2) + f"""
protocol static a {{ ipv4; route 198.51.100.0/24 unreachable {{ bgp_community.add((64501, 5)); bgp_med = 9; }}; route 198.51.101.0/25 unreachable; }}
protocol static b {{ ipv4 {{ preference 150; }}; route 198.51.100.0/24 unreachable {{ bgp_path.prepend(65010); }}; }}
protocol static c {{ ipv6; route 2001:db8:100::/40 unreachable; }}
protocol bgp d {{ local 192.0.2.2 as 4200000001; neighbor 192.0.2.1 as 64500; {T} ipv4 {{ import all; export where source = RTS_STATIC; add paths tx; }}; }}
protocol bgp d6 {{ local 2001:db8::2 as 64502; neighbor 2001:db8::1 as 64500; {T} ipv6 {{ import all; export where source = RTS_STATIC; next hop self; }}; }}
"""


def records(path):
    """[(类型, 子类型, 内容)];时刻不留。"""
    with open(path, "rb") as f:
        x = f.read()
    out = []
    while x:
        _, t, s, n = struct.unpack("!IHHI", x[:12])
        assert len(x) >= 12 + n, "记录不完整"
        out.append((t, s, x[12:12 + n]))
        x = x[12 + n:]
    return out


def table(path):
    """表的记录:路由的时刻抹成 0;各条按内容排序,序号另查。"""
    recs = records(path)
    assert recs, f"MRT 文件为空:{path}"
    out, seq = [], []
    for t, s, b in recs:
        assert t == 13, t
        if s == 1:
            out.append("对端表 " + b.hex())
            continue
        seq.append(struct.unpack("!I", b[:4])[0])
        n = 5 + (b[4] + 7) // 8
        k, = struct.unpack("!H", b[n:n + 2])
        y, items = b[n + 2:], []
        for _ in range(k):
            h = 12 if s in (8, 10) else 8
            a, = struct.unpack("!H", y[h - 2:h])
            items.append(y[:2].hex() + " " + y[6:h].hex() + " " + y[h:h + a].hex())
            y = y[h + a:]
        assert not y, "多出来的字节"
        out.append(f"{s} {b[4:n].hex()} " + " | ".join(items))
    head, rest = [x for x in out if x.startswith("对端表")], sorted(x for x in out if not x.startswith("对端表"))
    return "\n".join(head + rest) + f"\n序号连续:{seq == list(range(len(seq)))}"


def live(path):
    """会话的记录:按会话(两头地址)分开,各自保持先后;端口、保活条数看时机。"""
    recs = records(path)
    assert recs, f"MRT 文件为空:{path}"
    by = collections.defaultdict(list)
    for t, s, b in recs:
        assert t == 16, t
        if s == 5 and b[:4] == GONE:
            continue
        as4 = s in (4, 5, 9)
        h = 12 if as4 else 8
        v4 = b[h - 1] == 1
        k = h + (8 if v4 else 32)
        body = b[k:]
        if s == 5:
            line = f"{s} {b[:k].hex()} 状态 {body.hex()}"
        else:
            if body[18] == 4 and by[v4] and " 04" == by[v4][-1][-3:]:
                continue
            # 建立之前的那条 KEEPALIVE:官方按上一次建立时协商的结果标 AS 号宽度(头一次总是两字节),我们按这一次的
            early = body[18] == 4 and by[v4] and by[v4][-1].endswith("状态 00040005")
            line = ("(建立前)" if early else f"{s} {b[:k].hex()}") + " 报文 " + (body[16:19].hex(" ") if body[18] == 4 else body.hex())
        by[v4].append(line)
    return "\n".join(f"{'v4' if k else 'v6'} {x}" for k in sorted(by) for x in by[k])


def gone(path):
    """一直连不上的对端:延时到点去连,超时后重连。次数看时机,只看有哪几种变化。"""
    return "\n".join(sorted({b[-4:].hex() for t, s, b in records(path) if s == 5 and b[:4] == GONE}))


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/24", "2001:db8::1/64"], ["192.0.2.2/24", "2001:db8::2/64"])
    d = t.dut(a, dut("."), start=False)
    d.write(dut(d.dir) if not t.mutate else dut(d.dir).replace(*t.mutate))
    # 只由被测方连出去,状态变化的次序才固定
    p = t.peer(b, PEER.replace("local 192.0.2.2 as", "passive; local 192.0.2.2 as").replace("local 2001:db8::2 as", "passive; local 2001:db8::2 as"))
    d.start()
    d.wait_proto("up")
    d.wait_proto("up6")
    wait_from(d, "up", "198.51.101.0/25")
    wait_from(d, "up6", "2001:db8:100::/40")
    # 定时的:等到路由齐了之后完整写过一次,留最后那次
    for f in glob.glob(f"{d.dir}/[tpf]-*.mrt"):
        os.unlink(f)
    time.sleep(8)
    for x in ("all4", "pat", "flt"):
        d(f"disable {x}")
    time.sleep(1)
    names = sorted(os.path.basename(f) for f in glob.glob(f"{d.dir}/*.mrt"))
    assert names, "没有 .mrt 文件,定时写文件没有生效"
    t.rec("写了哪些文件", "\n".join(re.sub(r"\d{4}\.mrt", "<年>.mrt", n) for n in names))
    for n in names:
        if n != "live.mrt":
            t.rec("表 " + re.sub(r"\d{4}\.mrt", "<年>.mrt", n), table(f"{d.dir}/{n}"))
    t.cmd(d, "show protocols all4")

    # 命令
    def dump(what, args, f="cmd.mrt"):
        r = d(f"mrt dump {args}").raw.replace(d.dir, "<目录>")
        t.rec(f"命令 {what}", r)
        x = f"{d.dir}/{f}"
        if os.path.exists(x):
            t.rec(f"命令 {what}:内容", table(x))
            os.unlink(x)

    to = f'to "{d.dir}/cmd.mrt"'
    dump("指名的表", f"table master4 {to}")
    dump("v6", f"table master6 {to}")
    dump("通配", f'table "ma*" to "{d.dir}/cmd-%N.mrt"', "cmd-master6.mrt")
    dump("where", f"table master4 {to} where source = RTS_BGP")
    dump("filter", f"table master4 filter odd {to}")
    dump("没写表", to)
    dump("没写文件", "table master4")
    dump("没有这张表", f"table nope {to}")
    dump("打不开", 'table master4 to "/nope/x.mrt"')

    # 会话:断开、对端更新、改掩码
    p("disable d")
    lab.wait_until("断开", lambda: "Established" not in d("show protocols up").text)
    p("enable d")
    d.wait_proto("up")
    wait_from(d, "up", "198.51.101.0/25")
    exits(t, d, ("mrtdump", "up", "off"))
    p("disable a")
    lab.wait_until("撤了", lambda: d("show route 198.51.101.0/25").code == 8001)
    exits(t, d, ("mrtdump", "up", "{ messages }"))
    p("enable a")
    wait_from(d, "up", "198.51.101.0/25")
    time.sleep(1)
    t.rec("会话的记录", live(f"{d.dir}/live.mrt"))
    t.rec("连不上的对端", gone(f"{d.dir}/live.mrt"))
    # 换掉文件:以后写进新的,旧的不再长
    size = os.path.getsize(f"{d.dir}/live.mrt")
    d.write(dut(d.dir).replace("live.mrt", "new.mrt"))
    d("configure")
    lab.wait_until("换完", lambda: "Daemon is up" in d("show status").text)
    p("disable d")
    lab.wait_until("断开", lambda: "Established" not in d("show protocols up").text)
    time.sleep(0.5)
    t.rec("旧文件不再长", str(os.path.getsize(f"{d.dir}/live.mrt") == size))
    t.rec("新文件里的状态变化", "\n".join(x for x in live(f"{d.dir}/new.mrt").split("\n") if "状态" in x and x.startswith("v4"))[:400])
    d.write(dut(d.dir).replace("live.mrt", "no/such/live.mrt"))
    t.rec("文件打不开", d("configure check").raw.replace(d.dir, "<目录>"))
    keep = ("dump started", "dump done", "Changing period", "all4: S", "all4: I")
    t.rec("日志", "\n".join(sorted({l.split(" ", 2)[2] for l in d.log().splitlines() if any(k in l for k in keep)})))
