#!/usr/bin/env python3
"""换程序、平滑重启时断流多久,断在哪一样。只量数,不判。

    u ──eBGP── a ──WireGuard── b        a 是被换的;u、b 是官方

a、b 之间:OSPF v2、v3 加 BFD(1 秒 × 5),iBGP 走环回地址,环回地址靠 OSPF 可达。u 是上游。
四路探测,每毫秒一个包,都穿过 a:b→u、u→b,v4、v6 各一路。a 用 birdc `graceful restart` 停下,隔 DOWN 秒由新程序带 -R 起来。

  python3 -B compat/bench/gracecut.py            (在实验虚拟机里、拿着锁跑)
环境变量:
  OLD、NEW       bird 或 rbird,缺省都是 bird;RBIRD 指向 rbird 程序
  DOWN           停下之后隔几秒再起,缺省 0
  HOW            graceful(缺省)、down(普通停)、kill(强杀)
  OGR、IGR、KGR  1 或 0:a 的 OSPF、iBGP、内核协议写不写 `graceful restart yes`,缺省都写。b 那头都不写(缺省就肯帮忙)
  BFD            1 或 0,OSPF 口上开不开 BFD
  NOSTART        1:停下之后不再起,看邻居各自什么时候放手
  TABLES         1:a 上另加四张内核表(v4、v6 共八个内核协议):端点、出口默认、两张归属默认;默认都是递归下一跳
  STRANGE        1:上游 v6 地址主机位全 0,a 的对接口只有 /128 地址,网段靠一条直连路由。官方读回自己写的路由时认不出这个网关
  MORE           上游另外宣告几条,缺省 20
  SEE            起来之后看多少秒,缺省 45
"""
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "../harness"), os.path.join(HERE, "../cases")]
import guard  # noqa: E402
import lab  # noqa: E402
import routemon  # noqa: E402
from common import head, link  # noqa: E402

env = lambda k, d: os.environ.get(k, d)
OLD, NEW, HOW = env("OLD", "bird"), env("NEW", "bird"), env("HOW", "graceful")
DOWN, SEE = float(env("DOWN", "0")), float(env("SEE", "45"))
OGR, IGR, KGR, BFD, NOSTART = (env(k, d) == "1" for k, d in (("OGR", "1"), ("IGR", "1"), ("KGR", "1"), ("BFD", "1"), ("NOSTART", "0")))
N = int(env("MORE", "20"))
TABLES, STRANGE = env("TABLES", "0") == "1", env("STRANGE", "0") == "1"
MAIN = 1000  # a 的主表写进这张
EXTRA = {1001: "端点", 1002: "出口默认", 200002: "归属 b", 200003: "归属 u"}
LO = {4: "198.18.255.{}", 6: "2001:db8:ffff::{}"}
UP = {4: "192.0.2.{}", 6: "2001:db8:1::{}"}
up = lambda v, n: UP[v].format("" if STRANGE and v == 6 and n == 3 else n)
FAR = {4: "198.51.100.1", 6: "2001:db8:100::1"}
NEAR = {4: "203.0.113.1", 6: "2001:db8:200::1"}
YES = "graceful restart yes; "


def net(v, base, i=0):
    a = {4: {"far": "198.51.100.0/24", "near": "203.0.113.0/24"}, 6: {"far": "2001:db8:100::/48", "near": "2001:db8:200::/48"}}[v]
    return a[base] if not i else f"198.19.{i}.0/24" if v == 4 else f"2001:db8:{0x1000 + i:x}::/48"


def conf(who):
    n = {"a": 1, "b": 2, "u": 3}[who]
    out = head(n).replace("iso long;", "iso long ms;") + "debug protocols { states, events };\n"
    me = who == "a"
    if who != "u":
        out += 'protocol bfd { interface "wg*" { min rx interval 1000 ms; min tx interval 1000 ms; multiplier 5; }; }\n'
    if me and TABLES:
        out += "protocol direct { ipv4; ipv6; }\n"
    for v in (4, 6):
        out += f"protocol kernel k{v} {{ {YES if me and KGR else ''}{f'kernel table {MAIN}; metric 2000; ' if me else ''}scan time 600; ipv{v} {{ import none; export where source != RTS_DEVICE && proto != \"s{v}\"; }}; }}\n"
        if who != "u":
            ptp = " ptp netmask yes; ptp address yes;" if v == 4 else ""
            out += (f"protocol ospf v{v // 2} o{v} {{ {YES if me and OGR else ''}ipv{v} {{ import all; export none; }}; area 0 {{ stubnet {LO[v].format(n)}/{32 if v == 4 else 128} {{ cost 1; }};"
                    f' interface "wg0" {{ type ptp; cost 350;{" bfd yes;" if BFD else ""}{ptp} }}; }}; }}\n')
            out += (f"protocol bgp i{v} {{ local {LO[v].format(n)} as 64500; neighbor {LO[v].format(3 - n)} as 64500; multihop; hold time 180; keepalive time 60; {YES if me and IGR else ''}"
                    f"connect retry time 10; error wait time 5, 60; error forget time 120; ipv{v} {{ import all; export where source ~ [ RTS_BGP, RTS_STATIC ]; next hop self ebgp; }}; }}\n")
        if who != "b":
            here, there, mine, its = (1, 3, 64500, 64510) if me else (3, 1, 64510, 64500)
            far = " multihop 2;" if STRANGE and v == 6 else ""
            if far:
                out += 'protocol static up6 { ipv6; route 2001:db8:1::/64 via "ext"; }\n'
            out += f"protocol bgp e{v} {{ local {up(v, here)} as {mine}; neighbor {up(v, there)} as {its};{far} graceful restart yes; ipv{v} {{ import all; export where source ~ [ RTS_BGP, RTS_STATIC ]; next hop self; }}; }}\n"
        if me and TABLES:
            for t in EXTRA:
                gw = LO[v].format(2) if t == 200002 else up(v, 3)
                what = net(v, "far", 1) if t == 1001 else "0.0.0.0/0" if v == 4 else "::/0"
                out += (f"ipv{v} table x{v}t{t};\nprotocol static x{v}s{t} {{ ipv{v} {{ table x{v}t{t}; }}; igp table master{v}; route {what} recursive {gw}; }}\n"
                        f"protocol kernel x{v}k{t} {{ {YES if KGR else ''}kernel table {t}; metric 50; scan time 60; ipv{v} {{ table x{v}t{t}; import none; export filter {{ if dest != RTD_UNICAST then reject; accept; }}; }}; }}\n")
        if not me:
            out += f"protocol static s{v} {{ ipv{v}; route {net(v, 'far' if who == 'u' else 'near')} unreachable;" + ("".join(f" route {net(v, 'far', i)} unreachable;" for i in range(1, N + 1)) if who == "u" else "") + " }\n"
    return out


SEND = r'''
import socket, struct, sys, time
src, dst, secs = sys.argv[1], sys.argv[2], float(sys.argv[3])
s = socket.socket(socket.AF_INET6 if ":" in dst else socket.AF_INET, socket.SOCK_DGRAM)
s.bind((src, 0)); t0 = time.time(); k = 0
while (now := time.time()) < t0 + secs:
    due = int((now - t0) * 1000)
    while k <= due:
        try: s.sendto(struct.pack("!Id", k, now), (dst, 9999))
        except OSError: pass
        k += 1
    time.sleep(0.0005)
print(t0, k, flush=True)
'''
# 收到的号记下来;没收到的按号数出哪一段,发的那头每毫秒一个,号就是时刻
RECV = r'''
import json, signal, socket, struct, sys, time
v6 = ":" in sys.argv[1]
s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, 33, 1 << 24); s.bind((sys.argv[1], 9999)); s.settimeout(0.5)
got, stop = [], []
signal.signal(signal.SIGTERM, lambda *a: stop.append(1))
print("ready", flush=True)
while not stop:
    try: b = s.recv(64)
    except TimeoutError: continue
    got.append(struct.unpack("!Id", b))
print(json.dumps(got), flush=True)
'''


def wg(a, b):
    keys = {n: n.sh(["wg", "genkey"]).strip() for n in (a, b)}
    pub = {n: n.sh(["sh", "-c", f"echo {k} | wg pubkey"]).strip() for n, k in keys.items()}
    for n, o, i, j in ((a, b, 1, 2), (b, a, 2, 1)):
        n.ip("link add wg0 mtu 1420 type wireguard")
        n.sh(["sh", "-c", f"echo {keys[n]} > /run/wg.key; wg set wg0 listen-port 51820 private-key /run/wg.key peer {pub[o]} allowed-ips 0.0.0.0/0,::/0 endpoint 198.18.1.{j}:51820"])
        n.up("wg0", f"198.18.2.{i}/30", f"fe80::{i}/64", f"2001:db8:2::{i}/64")
        n.ip("link set wg0 multicast on")


def spawn(node, code, *args):
    out = f"{node.dir}/{len(os.listdir(node.dir))}.probe"
    return node.ask(op="spawn", argv=["python3", "-c", code, *map(str, args)], cwd="/", output=out)["pid"], out


def main():
    guard.need_lab()
    with lab.Lab() as L:
        a, b, u = (L.node(x) for x in "abu")
        link(a, b, "ul", "ul", ["198.18.1.1/30"], ["198.18.1.2/30"], 1)
        one = 128 if STRANGE else 64
        link(a, u, "ext", "ext", [UP[4].format(1) + "/24", f"{UP[6].format(1)}/{one}"], [UP[4].format(3) + "/24", f"{up(6, 3)}/{one}"], 2)
        if STRANGE:
            for x in (a, u):
                x.ip("-6 route add 2001:db8:1::/64 dev ext")
        for af in ("-4", "-6"):
            a.ip(f"{af} rule add pref 40000 lookup {MAIN}")
        wg(a, b)
        for n, x in ((1, a), (2, b), (3, u)):
            x.sysctl("net.ipv4.ip_forward", 1)
            x.sysctl("net.ipv6.conf.all.forwarding", 1)
            x.up("lo", LO[4].format(n) + "/32", LO[6].format(n) + "/128")
        u.up("lo", FAR[4] + "/32", FAR[6] + "/128")
        b.up("lo", NEAR[4] + "/32", NEAR[6] + "/128")
        pb, pu = b.daemon("bird", conf("b")), u.daemon("bird", conf("u"))
        d = a.daemon(OLD, conf("a"))
        for p in ("i4", "i6", "e4", "e6"):
            d.wait_proto(p, timeout=90)
        have = lambda n: len([x for x in n.routes(MAIN if n is a else "main").split("\n") if x])
        extra = lambda: {t: len([x for x in a.routes(t).split("\n") if x]) for t in EXTRA} if TABLES else {}
        lab.wait_until("三台的内核都写齐", lambda: have(a) >= 2 * (N + 3) and have(b) >= 2 * (N + 2) and all(net(v, "near") in u.routes("main") for v in (4, 6)) and all(x == 2 for x in extra().values()), 60, 0.5)
        time.sleep(6)
        size = {n.name: have(n) for n in (a, b, u)}
        mons = {n.name: routemon.Mon(n) for n in (a, b, u)}
        ways = {"b→u v4": (b, u, NEAR[4], FAR[4]), "b→u v6": (b, u, NEAR[6], FAR[6]), "u→b v4": (u, b, FAR[4], NEAR[4]), "u→b v6": (u, b, FAR[6], NEAR[6])}
        rx = {w: spawn(y, RECV, dst) for w, (_, y, _, dst) in ways.items()}
        time.sleep(1)
        secs = 3 + DOWN + SEE
        tx = {w: spawn(x, SEND, src, dst, secs) for w, (x, _, src, dst) in ways.items()}
        time.sleep(3)
        marks = {"b": len(pb.log()), "u": len(pu.log())}
        t0 = time.time()
        if HOW == "graceful":
            d("graceful restart")
        elif HOW == "down":
            d("down")
        else:
            d.kill()
        lab.wait_until("旧程序退出", lambda: d.pid() is None, 30, 0.01)
        t_exit = time.time()
        at = {"旧程序退出": round(t_exit - t0, 2)}
        old_log = d.log()
        if not NOSTART:
            time.sleep(DOWN)
            d.impl, d.args = NEW, ["-R"]
            d.start()
            at["新程序起来"] = round(time.time() - t0, 2)
        while time.time() < t0 + DOWN + SEE - 1:
            if not NOSTART and "恢复期结束" not in at and "recovery in progress" not in d("show status").text:
                at["恢复期结束"] = round(time.time() - t0, 2)
            time.sleep(0.05)
        time.sleep(3)
        print(f"== {OLD}→{NEW} {HOW} 隔 {DOWN} 秒;a 上 graceful restart:OSPF {OGR}、iBGP {IGR}、内核 {KGR};BFD {BFD}{';不再起' if NOSTART else ''};{at};内核条数 {size}")
        for w, (pid, out) in rx.items():
            y = ways[w][1]
            y.sh(["kill", str(pid)])
            lab.wait_until("收的那头写完", lambda: "[" in open(out).read()[-3:] or open(out).read().rstrip().endswith("]"), 20)
            got = json.loads(open(out).read().split("ready", 1)[1])
            s0, sent = open(tx[w][1]).read().split()
            seen, holes, last = {k for k, _ in got}, [], None
            for k in range(int(sent)):
                if k in seen:
                    last = None
                elif last is None:
                    last = k
                    holes.append([k, 1])
                else:
                    holes[-1][1] += 1
            holes = [(round(float(s0) + k / 1000 - t0, 3), n) for k, n in holes]
            print(f"  {w}:发 {sent} 收 {len(seen)};最长断 {max([n for _, n in holes], default=0)} 毫秒;各段(停下后第几秒, 毫秒){[h for h in holes if h[1] > 2][:8]}")
        for n in (a, b, u):
            try:
                r = mons[n.name].stop()
            except routemon.Invalid as e:
                print(f"  {n.name} 内核:旁听作废 {e}")
                continue
            ev = [e for e in r.events if e.proto == 12 and e.at >= t0]
            ops = {o: len([e for e in ev if e.op == o]) for o in ("del", "add", "replace", "append")}
            print(f"  {n.name} 内核:{ops};头几条 {[(round(e.at - t0, 2), e.op, e.net) for e in ev][:6]}")
            if n is a and TABLES:
                for t, w in EXTRA.items():
                    mine = [e for e in ev if e.table == t]
                    # 不看网段:每张表 v4、v6 各只有一条,删到 0 条就是空了
                    print(f"  表 {t}({w}):删 {len([e for e in mine if e.op == 'del'])}、增 {len([e for e in mine if e.op == 'add'])}、换 {len([e for e in mine if e.op == 'replace'])};{[(round(e.at - t0, 2), e.op, e.net) for e in mine][:4]};最后 {extra()[t]} 条")
        print(f"  a 最后 {have(a)} 条;新程序日志里 strange next-hop {d.log()[len(old_log):].count('strange next-hop')} 次")
        for n, p in (("b", pb), ("u", pu)):
            for x in p.log()[marks[n]:].split("\n"):
                if re.search(r"changed state|BFD session|raceful|State changed|Neighbor|Got|eceived", x):
                    m = re.match(r"\S+ (\d+):(\d+):([\d.]+) (.*)", x)
                    if m:
                        z = time.gmtime(t0)
                        s = int(m[1]) * 3600 + int(m[2]) * 60 + float(m[3]) - (z.tm_hour * 3600 + z.tm_min * 60 + z.tm_sec + t0 % 1)
                        print(f"    {n} {s:7.2f} {m[4][:130]}")
        print("    旧程序末尾:" + " | ".join(x.split(" ", 2)[-1][:90] for x in old_log.split("\n")[-7:]))
        if not NOSTART:
            for x in d.log()[len(old_log):].split("\n"):
                if re.search(r"raceful|ended|WARN|ERR|BUG", x):
                    print("    新程序:" + x[:170])


main()
