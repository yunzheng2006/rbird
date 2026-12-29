"""一个对端停住不读,另一个不停地发新规则、马上又撤,共三十万条:内存有平顶;恢复读之后两边的规则一致,停住时撤掉的旧规则也撤了。

官方没有这个限制,内存只打印出来,不比。"""
import os
import signal
import socket
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from common import head, link  # noqa: E402
from rawbgp import msg  # noqa: E402

COVERS = []
MUTATE = ("export all; # 给停住的", "export none; # 给停住的")
T = "connect delay time 1; connect retry time 1; error wait time 1, 1;"
MANY, EACH, LAG = (300_000, 30, 20) if os.environ.get("KIND", "flow") == "flow" else (2_000_000, 200, 20)
OLD, LAST = 200, 50
# 停着的时候最多涨这么多:发送队列 32 MB、收发缓冲,另留些给分配器
FLAT_MB = 40


KIND = os.environ.get("KIND", "flow")


def rule(k):
    if KIND == "v6":
        return b"\x40" + struct.pack("!II", 0x20010db8, k)
    """目的地址各不相同,后面拖三十个端口:一条约百字节。"""
    body = b"\x01\x20" + struct.pack("!I", 0x0a000000 + k) + b"\x05" + b"".join(struct.pack("!BH", 0x91 if i == 29 else 0x11, 1000 + i) for i in range(30))
    return bytes([len(body)]) + body


def upd(ks, on):
    fam = {"flow": (b"\0\1\x85", b"\0\0"), "v6": (b"\0\2\1", b"\x10" + socket.inet_pton(socket.AF_INET6, "2001:db8:ffff::6") + b"\0")}[KIND]
    d = fam[0] + (fam[1] if on else b"") + b"".join(map(rule, ks))
    a = (bytes.fromhex("40010100" + "40020602010000fbf6") if on else b"") + struct.pack("!BBH", 0x90, 14 if on else 15, len(d)) + d
    return msg(2, b"\0\0" + struct.pack("!H", len(a)) + a)


def flood(out, go):
    """先发 OLD 条;看到 go 文件之后开始换。结束时只剩下旧的后一半和最后 LAST 条。"""
    s = socket.create_connection(("192.0.2.5", 179), 20, ("192.0.2.6", 0))
    caps = bytes.fromhex({"flow": "010400010085", "v6": "010400020001"}[KIND] + "41040000fbf6")
    s.sendall(msg(1, struct.pack("!BHH4sBBB", 4, 64502, 240, socket.inet_aton("192.0.2.6"), len(caps) + 2, 2, len(caps)) + caps) + msg(4, b""))
    s.recv(65536)
    say = lambda x: open(out + ".new", "w").write(str(x)) and os.replace(out + ".new", out)
    for k in range(0, OLD, EACH):
        s.sendall(upd(range(k, min(k + EACH, OLD)), True))
    say("0")
    while not os.path.exists(go):
        time.sleep(0.1)
    sets = [range(1000 + k, 1000 + k + EACH) for k in range(0, MANY, EACH)]
    for i, r in enumerate(sets):
        s.sendall(upd(r, True))
        if i >= LAG:
            s.sendall(upd(sets[i - LAG], False))
        if i % 100 == 0:
            say(i * EACH)
    for r in sets[-LAG:]:
        s.sendall(upd(r, False))
    for k in range(0, OLD // 2, EACH):
        s.sendall(upd(range(k, min(k + EACH, OLD // 2)), False))
    s.sendall(upd(range(900, 900 + 25), True) + upd(range(925, 900 + LAST), True))
    say(MANY)
    while True:
        time.sleep(3)
        s.sendall(msg(4, b""))


def fam(x):
    return x if KIND == "flow" else x.replace("flow4 table f4;", "").replace("flow4 { table f4;", "ipv6 {")


DUT = head(1) + f"""flow4 table f4;
protocol bgp slow {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; hold time 240; send hold time 900; {T}
  flow4 {{ table f4; import none; export all; # 给停住的
  }}; }}
protocol bgp busy {{ local 192.0.2.5 as 64500; neighbor 192.0.2.6 as 64502; hold time 240; passive; {T}
  flow4 {{ table f4; import all; export none; }}; }}
"""
PEER = head(2) + f"""flow4 table f4;
protocol bgp d {{ local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; hold time 240; {T}
  flow4 {{ table f4; import all; export none; }}; }}
"""


def run(t):
    import lab

    a, b, c = t.lab.node("a"), t.lab.node("b"), t.lab.node("c")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30", "2001:db8:fffe::1/64"], ["192.0.2.2/30", "2001:db8:fffe::2/64"])
    link(a, c, "eth1", "eth0", ["192.0.2.5/30", "2001:db8:ffff::5/64"], ["192.0.2.6/30", "2001:db8:ffff::6/64"])
    d, p = t.dut(a, fam(DUT)), t.peer(b, fam(PEER))
    out, go = f"{c.dir}/at", f"{c.dir}/go"
    lab.wait_until("等对端", lambda: "Established" in d("show protocols slow").text, 30)
    c.ask(op="spawn", argv=["env", f"KIND={KIND}", "python3", "-B", os.path.abspath(__file__), out, go], cwd="/", output=f"{c.dir}/err")
    at = lambda: int(open(out).read() or 0) if os.path.exists(out) else -1
    rules = lambda x: sorted(y.split("}")[0].split(" unicast")[0].strip() for y in x("show route table " + ("f4" if KIND == "flow" else "master6")).text.split("\n") if y.startswith(("flow4 {", "2001:")))
    lab.wait_until("旧规则都到了", lambda: len(rules(d)) == OLD, 30)
    if not t.mutate:
        lab.wait_until("旧规则都发了", lambda: len(rules(p)) == OLD, 30)
    os.kill(p.pid(), signal.SIGSTOP)
    v = []
    try:
        base = d.rss_kb()
        open(go, "w").close()
        t0 = time.monotonic()
        while at() < MANY and time.monotonic() - t0 < 150:
            v.append((at(), (d.rss_kb() - base) >> 10))
            time.sleep(0.3)
        lab.wait_until("换完了", lambda: len(rules(d)) == OLD // 2 + LAST, 60)
        v.append((at(), (d.rss_kb() - base) >> 10))
        t.rec("停住时会话还在", "Established" in d("show protocols slow").text)
    finally:
        os.kill(p.pid(), signal.SIGCONT)
    print(f"{t.impl}:{time.monotonic() - t0:.0f} 秒换了 {v[-1][0]} 条;停住前 {base >> 10} MB,换到多少条时又多了几 MB:" + " ".join(f"{n // 1000}千:{m}" for n, m in v[:: max(1, len(v) // 12)] + v[-1:]))
    t.rec("停住时内存有平顶,官方除外", t.impl == "bird" or max(m for _, m in v) <= FLAT_MB)
    if not t.mutate:
        lab.wait_until("恢复之后一致", lambda: rules(p) == rules(d), 90, 0.5)
    time.sleep(1)
    t.rec("没断过", "Established" in d("show protocols slow").text)
    t.rec("对端的规则", "\n".join(rules(p)) or "没有")
    t.rec("自己的规则", "\n".join(rules(d)))


if __name__ == "__main__":
    flood(*sys.argv[1:3])
