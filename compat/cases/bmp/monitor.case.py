"""BMP:连上监控站后的开头、会话的起落(连同两边的 OPEN 和断开原因)、过滤后的路由、End-of-RIB、站断开后重连重报、停用时的结尾,逐条逐字节比。
官方程序要编进 BMP(`--with-protocols=…,bmp`)。时刻、我方连出去的端口抹掉。"""
import collections
import os
import struct
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import exits, head, link, wait_from  # noqa: E402

COVERS = ["M6-bmp-tx-buffer-limit"]
MUTATE = ("post_policy yes;", "post_policy no;")
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
HERE = os.path.dirname(os.path.abspath(__file__))

DUT = head(1) + f"""
ipv4 table other;
filter imp {{ if net ~ [ 198.51.102.0/24 ] then reject; bgp_local_pref = 77; bgp_community.add((64500, 9)); accept; }}
protocol static s4 {{ ipv4; route 198.51.100.0/24 unreachable; route 203.0.113.0/24 unreachable; }}
protocol pipe pp {{ table master4; peer table other; import none; export all; }}
protocol bgp up {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 4200000001; passive; {T}
  ipv4 {{ import filter imp; export where source = RTS_STATIC; add paths rx; }}; }}
protocol bgp up6 {{ local 2001:db8::1 as 64500; neighbor 2001:db8::2 as 64500; passive; {T} ipv6 {{ import all; export none; }}; }}
protocol bmp mon {{ debug {{ states, events, packets }}; station address ip 192.0.2.2 port 1790; local address 192.0.2.1;
  system description "a router"; system name "r1"; monitoring rib in post_policy yes; tx buffer limit 64; }}
"""
PEER = head(2) + f"""
protocol static a {{ ipv4; route 198.51.100.0/24 unreachable {{ bgp_community.add((64501, 5)); bgp_med = 9; }}; route 198.51.101.0/25 unreachable; route 198.51.102.0/24 unreachable; }}
protocol static b {{ ipv4 {{ preference 150; }}; route 198.51.100.0/24 unreachable {{ bgp_path.prepend(65010); }}; }}
protocol static c {{ ipv6; route 2001:db8:100::/40 unreachable; }}
protocol static late {{ disabled; ipv4; route 198.51.103.0/24 unreachable; }}
protocol bgp d {{ local 192.0.2.2 as 4200000001; neighbor 192.0.2.1 as 64500; {T} ipv4 {{ import all; export where source = RTS_STATIC; add paths tx; }}; }}
protocol bgp d6 {{ local 2001:db8::2 as 64500; neighbor 2001:db8::1 as 64500; {T} ipv6 {{ import all; export where source = RTS_STATIC; next hop self; }}; }}
"""
KIND = {0: "路由", 2: "断开", 3: "建立", 4: "开头", 5: "结尾"}


def messages(path):
    try:
        with open(path, "rb") as f:
            x = f.read()
    except OSError:
        return []
    out = []
    while len(x) >= 6:
        v, n, t = struct.unpack("!BIB", x[:6])
        assert v == 3 and n >= 6, x[:20]
        if len(x) < n:
            break
        out.append((t, x[6:n]))
        x = x[n:]
    return out


def show(path):
    """按对端分开,各自保持先后;同一批里路由的先后不比,连着的路由排序。"""
    by, run = collections.OrderedDict(), collections.defaultdict(list)

    def flush(k):
        by.setdefault(k, []).extend(sorted(run.pop(k, [])))

    for t, b in messages(path):
        if t in (4, 5):
            by.setdefault("", []).append(f"{KIND[t]} {b.hex()}")
            continue
        k, zero = b[10:26].hex(), b[34:42] == bytes(8)
        body = b[42:]
        if t == 3:
            # 本地地址 16、两个端口;对端连进来的端口是随机的
            body = body[:18] + b"\xee\xee" + body[20:]
        line = f"{KIND[t]} {b[:34].hex()} {'没有时刻' if zero else '有时刻'} {body.hex()}"
        if t == 0 and body[19:] not in (bytes(4), bytes.fromhex("00000006800f03000201")):
            run[k].append(line)
            continue
        flush(k)
        by[k].append(line)
    for k in list(run):
        flush(k)
    return "\n".join(f"[{k}] {x}" for k in sorted(by) for x in by[k])


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/24", "2001:db8::1/64"], ["192.0.2.2/24", "2001:db8::2/64"])
    f = f"{b.dir}/bmp"
    d, p = t.dut(a, DUT), t.peer(b, PEER)
    d.wait_proto("up")
    d.wait_proto("up6")
    wait_from(d, "up", "198.51.101.0/25")
    wait_from(d, "up6", "2001:db8:100::/40")
    t.cmd(d, "show protocols mon")
    # 会话早就建立了,站后来才有:先报会话,再从头给,给全了有结束标记
    b.ask(op="spawn", argv=["python3", "-B", f"{HERE}/station.py", "192.0.2.2", "1790", f], cwd="/", output=f"{b.dir}/station")
    ends = lambda k: sum(1 for x, y in messages(f"{f}.{k}") if x == 0 and y[42 + 19:] in (bytes(4), bytes.fromhex("00000006800f03000201")))
    lab.wait_until("第一遍给全", lambda: ends(1) >= 2, 40)
    time.sleep(1)
    t.rec("后来才有站", show(f"{f}.1"))
    t.cmd(d, "show protocols mon")
    t.rec("详情", "\n".join(x for x in d("show protocols all mon").raw.split("\n") if "TX" not in x and "since" not in x and "mon" not in x))

    # 变化:新增、撤销;断开又建立;站断开之后重连重报
    p("enable late")
    wait_from(d, "up", "198.51.103.0/24")
    time.sleep(0.5)
    p("disable late")
    lab.wait_until("撤了", lambda: d("show route 198.51.103.0/24").code == 8001)
    # 变化攒 20 毫秒再报:紧跟着就断开的话,这条撤销由"断开"代替(断开就是全部撤掉),不单独发
    time.sleep(0.5)
    p("disable d")
    lab.wait_until("断开", lambda: "Established" not in d("show protocols up").text)
    time.sleep(0.5)
    p("enable d")
    d.wait_proto("up")
    wait_from(d, "up", "198.51.101.0/25")
    exits(t, d, ("disable", "up6"))
    time.sleep(1)
    t.rec("变化", show(f"{f}.1"))
    open(f + ".drop", "w").close()
    lab.wait_until("第二条连接", lambda: ends(2) >= 1, 40)
    time.sleep(1)
    t.rec("重连后", show(f"{f}.2"))
    exits(t, d, ("disable", "mon"))
    time.sleep(0.5)
    t.rec("停用的结尾", "\n".join(f"{KIND[x]} {y.hex()}" for x, y in messages(f"{f}.2")[-1:]))
    t.cmd(d, "show protocols mon")
    keep = ("mon: ",)
    t.rec("日志", "\n".join(sorted({x.split(" ", 2)[2] for x in d.log().splitlines() if any(k in x for k in keep)})))
