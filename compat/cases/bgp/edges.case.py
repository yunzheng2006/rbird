"""收发规则里官方对端看不出来的那些,用原始报文的对端逐字节看:普通 iBGP 之间不转、反射的环路丢弃、未知属性与 partial 位、
LOCAL_PREF / MED 的去留、撤销的写法;指定源地址;还有做成必然发生的连接冲突、旧连接还在时对端又连上来、会话起着时换密码。

对端是自写的(rawbgp.py 与下面的 TWO),两遍吃同一份剧本;官方 2.17.5 那一遍记下的是:
  BGP-005  普通 iBGP 乙收到客户的 198.51.110.0、112.0 和 eBGP 来的 203.0.113.0,没有普通 iBGP 甲的 198.51.100.0、102.0;反射客户收到 100.0
  BGP-021  v4 撤销写在 UPDATE 自己的撤销栏(18c61201,没有属性);v6 撤销写在 MP_UNREACH(900f000a 000201 …)
  BGP-022  未知可选传递 c0c8020102 收进来,发出去是 e0c8020102(加了 partial);未知非传递 80ca01bb 本机留着,谁也不发
  BGP-025  eBGP 来的本机记 100,发给 iBGP 带 40050400000064;甲给的 250 原样发给客户;发给 eBGP 的没有 local_pref,别人给的 MED 也去掉
  BGP-027  对端 router id 小:对端连来的那条收到 NOTIFICATION 6/7;对端大:被测连去的那条收到 6/7;之后都建立着
"""
import json
import os
import re
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from common import head, link, settle, wait_from  # noqa: E402
from rawbgp import tidy  # noqa: E402
from wirelib import attr, upd  # noqa: E402

COVERS = ["BGP-004", "BGP-005", "BGP-008", "BGP-013", "BGP-021", "BGP-022", "BGP-025", "BGP-027", "BGP-044"]
MUTATE = ("rr client;", "")
# 原因只写官方那一遍实际记下的
EMPTY_OK = {
    "换密码:路由": "官方记录:空,同时会话不是 Established",
    "错误日志": "官方记录:空",
}
T = "connect delay time 1; connect retry time 1; error wait time 1, 1; error forget time 1;"
ALL = "ipv4 { import all; export all; };"


def ses(n, k, asn, opt="", chan=ALL):
    return f"protocol bgp {n} {{ local 192.0.2.1 as 64500; neighbor 192.0.2.{k} as {asn}; {opt} {T} {chan} }}\n"


def conf(pw="one", late=""):
    return head(1) + f"""protocol static own {{ ipv4; route 198.18.1.0/24 unreachable; }}
protocol static own6 {{ ipv6; route 2001:db8:1::/48 unreachable; }}
""" + ses("src", 2, 64501, "passive;", "ipv4 { import all; export none; };") \
        + ses("plain1", 3, 64500, "passive;") + ses("plain2", 4, 64500, "passive;") + ses("cli", 5, 64500, "passive; rr client;") \
        + ses("ext", 6, 64502, "passive;", ALL + " ipv6 { import all; export all; next hop address 2001:db8::1; };") \
        + f'protocol bgp pw {{ local as 64500; neighbor 192.0.2.9 as 64509; source address 192.0.2.10; password "{pw}"; {T} ipv4 {{ import all; export none; }}; }}\n' + late


caps = lambda asn, v6=False: "010400010001" + ("010400020001" if v6 else "") + "0200" + "4104" + struct.pack("!I", asn).hex()
net = lambda x: bytes([24, *map(int, x.split(".")[:3])])
hop = lambda k: attr(0x40, 3, f"c00002{k:02x}")
ORIGIN, EMPTY = attr(0x40, 1, "00"), attr(0x40, 2, "")
E1 = attr(0x40, 2, "0201" + "0000fbf5")
lp, med = lambda v: attr(0x40, 5, f"{v:08x}"), lambda v: attr(0x80, 4, f"{v:08x}")
NEW, OPT = attr(0xC0, 200, "0102"), attr(0x80, 202, "bb")  # 不认识的:可选传递、可选非传递
ME = "c0000201"  # 被测的 router id,也是它默认的 cluster id
SRC = [upd(ORIGIN, E1, hop(2), med(50), NEW, OPT, nlri=net("203.0.113.0"))]
PLAIN1 = [upd(ORIGIN, EMPTY, hop(3), med(60), lp(250), NEW, nlri=net("198.51.100.0")),
          upd(ORIGIN, EMPTY, hop(3), lp(100), attr(0x80, 9, ME), attr(0x80, 10, "01010101"), nlri=net("198.51.101.0")),
          upd(ORIGIN, EMPTY, hop(3), lp(100), attr(0x80, 9, "05050505"), attr(0x80, 10, ME), nlri=net("198.51.102.0"))]
CLIENT = [upd(ORIGIN, EMPTY, hop(5), lp(150), nlri=net("198.51.110.0")),
          upd(ORIGIN, EMPTY, hop(5), lp(100), attr(0x80, 9, "05050505"), attr(0x80, 10, "02020202" + ME), nlri=net("198.51.111.0")),
          upd(ORIGIN, EMPTY, hop(5), lp(100), attr(0x80, 9, "05050505"), attr(0x80, 10, "02020202"), nlri=net("198.51.112.0"))]

# 两条连接一起管的对端。冲突:等被测连过来(甲),再主动连过去(乙),两条都送 OPEN,看它留哪条
TWO = r'''
import socket, struct, sys, time, json
what, me, asn, rid, out = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5]
msg = lambda t, b=b"": b"\xff" * 16 + struct.pack("!HB", 19 + len(b), t) + b
caps = bytes.fromhex("010400010001" + "4104" + struct.pack("!I", asn).hex())
hello = msg(1, struct.pack("!BHH", 4, asn, 90) + socket.inet_aton(rid) + bytes([len(caps) + 2, 2, len(caps)]) + caps)
def take(s, secs):
    """收这么久,返回各报文的类型(NOTIFICATION 带代码)与怎么断的。"""
    got, buf, end = [], b"", time.monotonic() + secs
    while time.monotonic() < end:
        s.settimeout(max(0.01, end - time.monotonic()))
        try: d = s.recv(65536)
        except socket.timeout: break
        except OSError: return got + ["断"]
        if not d: return got + ["断"]
        buf += d
        while len(buf) >= 19 and len(buf) >= (n := struct.unpack("!H", buf[16:18])[0]):
            t = buf[18]
            x = f"NOTIFICATION {buf[19]}/{buf[20]}" if t == 3 else {1: "OPEN", 2: "UPDATE", 4: "KEEPALIVE"}.get(t, str(t))
            if got[-1:] != [x]: got.append(x)  # 分成几个 UPDATE 不作要求
            buf = buf[n:]
            if t == 3: return got
    return got
def dial():
    end = time.monotonic() + 15
    while True:
        try: return socket.create_connection(("192.0.2.1", 179), 5, (me, 0))
        except OSError:
            if time.monotonic() > end: raise
            time.sleep(0.2)
r = {}
if what == "冲突":
    ls = socket.create_server((me, 179)); ls.settimeout(20)
    a = ls.accept()[0]
    r["被测连来的:先收到"] = take(a, 0.6)
    b = dial()
    r["对端连去的:先收到"] = take(b, 0.6)
    a.sendall(hello)
    r["被测连来的:送 OPEN 后"] = take(a, 0.6)
    b.sendall(hello)
    r["对端连去的:送 OPEN 后"] = take(b, 1)
    r["被测连来的:对端那条也送 OPEN 后"] = take(a, 1)
    for s in (a, b):
        try: s.sendall(msg(4))
        except OSError: pass
    time.sleep(3)
else:
    a = dial(); a.sendall(hello + msg(4)); r["第一条"] = take(a, 1.5)
    b = dial()
    try: b.sendall(hello + msg(4))
    except OSError: pass
    r["第一条还在时又连"] = take(b, 1.5)
    r["第一条这时"] = take(a, 0.5)
    b.close(); a.close(); time.sleep(2.5)
    c = dial(); c.sendall(hello + msg(4)); r["第一条关掉后再连"] = take(c, 1.5)
json.dump(r, open(out + ".new", "w"), ensure_ascii=False)
import os; os.rename(out + ".new", out)
time.sleep(20)
'''


def run(t):
    import lab

    a, b, c = t.lab.node("a"), t.lab.node("b"), t.lab.node("c")
    a.ip("link add br0 address 02:00:00:00:00:01 type bridge")
    a.up("br0", "192.0.2.1/24", "192.0.2.10/24", "2001:db8::1/64")
    link(a, b, "p1", "eth0", [], [f"192.0.2.{k}/24" for k in (2, 3, 4, 5, 6, 7, 8)] + ["2001:db8::6/64"], 1)
    link(a, c, "p2", "eth0", [], ["192.0.2.9/24"], 2)
    for p in ("p1", "p2"):
        a.ip(f"link set {p} master br0")
    d = t.dut(a, conf())
    peer = lambda pw: head(9) + f'protocol static s {{ ipv4; route 198.51.120.0/24 unreachable; }}\nprotocol bgp x {{ local 192.0.2.9 as 64509; neighbor 192.0.2.10 as 64500; passive; password "{pw}"; {T} ipv4 {{ import all; export all; }}; }}\n'
    q = t.peer(c, peer("one"))
    state = lambda n: (d(f"show protocols {n}").text.split("\n")[1].split() + [""] * 3)[6]

    def play(k, asn, steps, v6=False):
        f = f"{b.dir}/play{k}"
        with open(f, "w") as fh:
            json.dump([{"as": asn, "id": f"192.0.2.{k}", "hold": 90}, ["connect"], ["open", caps(asn, v6)], ["ka"], *steps], fh)
        b.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "../rawbgp.py"), f"192.0.2.{k}", "192.0.2.1", f, f + ".out"], cwd="/", output=f + ".err")
        return f + ".out"

    def read(f):
        lab.wait_until("剧本演完 " + f, lambda: os.path.exists(f) and "== 完" in open(f).read(), 40)
        return tidy(open(f).read().split("== 完")[0])

    def up(n):
        lab.wait_until(f"{n} 建立", lambda: state(n) == "Established", 20)

    # 旁观的先到齐,送路由的后到;各自收 12 秒
    watch = [["recv", 12], ["mark", "完"], ["wait", 40]]
    outs = {"普通 iBGP 乙": play(4, 64500, watch), "eBGP": play(6, 64502, watch, True)}
    for n in ("plain2", "ext"):
        up(n)
    send = lambda us: [["wait", 0.5], *(["send", u] for u in us), ["recv", 9], ["mark", "完"], ["wait", 40]]
    outs["反射客户"] = play(5, 64500, send(CLIENT))
    outs["普通 iBGP 甲"] = play(3, 64500, send(PLAIN1))
    play(2, 64501, send(SRC))
    for n in ("src", "plain1", "cli"):
        up(n)
    wait_from(d, "src", "203.0.113.0/24")
    time.sleep(2)
    t.routes("本机收下的", d("show route all where source = RTS_BGP && proto != \"pw\"").raw)
    # 撤销:v4 放在 UPDATE 自己的撤销栏,v6 放在 MP_UNREACH
    d("disable own")
    d("disable own6")
    for n, f in outs.items():
        t.rec(f"{n}逐字节收到", read(f))

    # 会话起着时换密码:旧连接不能留着用,对端也换了才再起来
    settle("pw 建立", lambda: state("pw") == "Established")
    t.rec("源地址不是默认的那个,对端只认它:建立着", state("pw") == "Established")
    wait_from(d, "pw", "198.51.120.0/24")
    n = len(d.log())
    d.write(conf("two"))
    t.rec("换密码:应答", d("configure").text.replace(d.dir, "<目录>"))
    time.sleep(6)
    t.rec("换密码:对端没跟着换时建立着", state("pw") == "Established")
    t.rec("换密码:路由", d("show route protocol pw").text)
    q.write(peer("two"))
    q("configure")
    settle("pw 又建立", lambda: state("pw") == "Established")
    t.rec("换密码:对端也换了以后建立着", state("pw") == "Established")

    def two(what, k, asn, rid):
        f = f"{b.dir}/two{k}{rid}"
        b.ask(op="spawn", argv=["python3", "-c", TWO, what, f"192.0.2.{k}", str(asn), rid, f], cwd="/", output=f + ".err")
        return f

    got = lambda f: (lab.wait_until("剧本演完 " + f, lambda: os.path.exists(f), 40), json.load(open(f)))[1]
    # 冲突:双方 router id 谁大,就留谁主动连的那条
    for w, k, rid in (("对端的 router id 小", 7, "10.0.0.1"), ("对端的 router id 大", 8, "203.0.113.1")):
        f = two("冲突", k, 64507, rid)
        time.sleep(0.5)
        d.write(conf("two", ses(f"dup{k}", k, 64507)))
        d("configure")
        t.rec(f"连接冲突,{w}", "\n".join(f"{x}:{y}" for x, y in got(f).items()))
        t.rec(f"连接冲突,{w}:之后建立着", state(f"dup{k}") == "Established")
        d.write(conf("two"))
        d("configure")
    # 旧连接还在时对端又连上来(被测不主动连)。上面那份剧本占着的监听口不碍事:这里只往外连
    d.write(conf("two", ses("again", 7, 64507, "passive;")))
    d("configure")
    t.rec("旧连接还在时又连", "\n".join(f"{x}:{y}" for x, y in got(two("再连", 7, 64507, "10.0.0.7")).items()))
    t.rec("错误日志", "\n".join(sorted({re.sub(r"^\S+ \S+ ", "", x) for x in d.log()[n:].split("\n") if re.search(r"<(RMT|ERR|BUG)> (dup|again)", x)})))
