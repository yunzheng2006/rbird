"""别的程序反复占住全机共用的内核锁时,会话停多久:一个会话每 10 毫秒来一条更新(要写内核),
量它转发到另一个会话用了多久、保活报文隔多久来一个(保持时间 9 秒),断没断;另有一个带 BFD 的邻居看断不断。
占锁分三种长短,外加一个反复批量改规则、整表重建的程序。

判默认写法:转发最长停不超过 100 毫秒,会话都不断;占锁没占够就算没测到,不算过。官方锁占多久就停多久。只跑 rbird;要对照别的写法,
把 `rbird.limits` 里的一行放进环境变量 `EXTRA`(比如当场写内核,应当判不过)。"""
import json
import os
import re
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

COVERS = ["KRN-025"]
SECS = int(os.environ.get("SECS", "60"))
CONF = head() + """protocol bgp in1 { local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64502; passive; hold time 9; ipv4 { import all; export none; }; }
protocol bgp out1 { local 192.0.2.1 as 64500; neighbor 192.0.2.3 as 64503; passive; hold time 9; ipv4 { import none; export where source = RTS_BGP; }; }
protocol bfd { interface "*" { min rx interval 300 ms; min tx interval 300 ms; multiplier 5; }; }
protocol bgp near { local 192.0.2.1 as 64500; neighbor 192.0.2.9 as 64509; connect delay time 1; connect retry time 1; hold time 90; bfd on; ipv4 { import none; export none; }; }
protocol kernel k4 { kernel table 3100; metric 640; scan time 600; ipv4 { export where source = RTS_BGP; }; }
"""
FEED = r'''
import json, select, socket, struct, sys, time
SECS = float(sys.argv[1])
msg = lambda t, b=b"": b"\xff" * 16 + struct.pack("!HB", 19 + len(b), t) + b
def ann(k):
    a = b"\x40\x01\x01\0" + b"\x40\x02\x06\x02\x01" + struct.pack("!I", 64502) + b"\x40\x03\x04\xc0\0\2\2" + b"\xc0\x08\x04" + struct.pack("!I", k)
    return msg(2, struct.pack("!HH", 0, len(a)) + a + struct.pack("!BI", 24, (20 << 24) + (k % 1000 << 8))[:4])
def up(p):
    s = socket.create_connection(("192.0.2.1", 179), 20, (f"192.0.2.{p}", 0))
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.sendall(msg(1, struct.pack("!BHH", 4, 64500 + p, 9) + socket.inet_aton(f"192.0.2.{p}") + b"\x0e\x02\x0c\x01\x04\0\x01\0\x01\x41\x04" + struct.pack("!I", 64500 + p)))
    s.sendall(msg(4))
    return s
def take(b):
    while len(b) >= 19 and len(b) >= (n := struct.unpack("!H", b[16:18])[0]):
        yield b[18], bytes(b[19:n])
        del b[:n]
def comm(u):
    n = struct.unpack("!H", u[2:4])[0]; a = u[4:4 + n]
    while a:
        ext = a[0] & 16; l = struct.unpack("!H", a[2:4])[0] if ext else a[2]; h = 4 if ext else 3
        if a[1] == 8: return struct.unpack("!I", a[h:h + 4])[0]
        a = a[h + l:]
i, o = up(2), up(3)
buf = {i: bytearray(), o: bytearray()}
sent, lat, alive, gaps, seen, at = {}, [], {}, [], set(), {}
k, t0, ka = 1, time.monotonic() + 3, time.monotonic()
while (now := time.monotonic()) < t0 + SECS + 5:
    if t0 + k * 0.01 <= now < t0 + SECS:
        sent[k] = now; i.sendall(ann(k)); k += 1; continue
    if now - ka > 2:
        ka = now; i.sendall(msg(4)); o.sendall(msg(4))
    for s in select.select([i, o], [], [], 0.002)[0]:
        d = s.recv(65536)
        # 官方不关 Nagle:这边晚确认,它就晚发,会盖过要量的东西
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_QUICKACK, 1)
        if not d: print(json.dumps({"会话断了": True, "第几秒": round(now - t0, 1)}, ensure_ascii=False)); sys.exit()
        now = time.monotonic(); buf[s] += d
        for t, b in take(buf[s]):
            if t == 3: print(json.dumps({"会话断了": list(b[:2]), "第几秒": round(now - t0, 1)}, ensure_ascii=False)); sys.exit()
            if t == 4:
                if s in alive and now > t0: gaps.append(now - alive[s])
                alive[s] = now
            if t == 2 and s is o and (c := comm(b)) in sent and c not in seen:
                seen.add(c); lat.append(now - sent[c]); at[c] = lat[-1]
lat.sort(); q = lambda p: round(lat[int(len(lat) * p)] * 1000, 1)
print(json.dumps({"发": k - 1, "到": len(lat), "转发毫秒 [中位,95%,99%,最大]": [q(.5), q(.95), q(.99), round(lat[-1] * 1000)], "保活最长间隔(秒)": round(max(gaps), 2),
    "最慢的 [第几秒,毫秒]": [[round(sent[c] - t0, 1), round(v * 1000)] for c, v in sorted(at.items(), key=lambda x: -x[1])[:6]]}, ensure_ascii=False))
'''
# 一个命名空间里:一张大路由表,外加许多接口。一条命令删掉一组接口,整个过程占着锁,
# 每删一个都要把整张表走一遍,所以占多久可以按接口数来定。
ROUTES = 800000
BIG = f"print('link add big type dummy'); print('link set big up'); [print(f'route add {{40 + (i >> 16)}}.{{i >> 8 & 255}}.{{i & 255}}.0/24 dev big table 3990') for i in range({ROUTES})]"
# 锁被别人占着时,转发最多停这么久(毫秒)
MOST = 100
PLAIN = [] if os.environ.get("PLAIN") == "0" else ["平静", "管理程序"]
# 三档各至少要真的占住这么久(秒)。占多久控制不准,没占够就是没测到
HOLDS = [float(x) for x in os.environ.get("HOLDS", "0.7,1.8,10").split(",")]
# 节点上的管理程序那样:一批规则删了重加,一张几千条的表清掉重建,一直重复
ADMIN = ("[print(f'rule add from 10.{i >> 8}.{i & 255}.0/24 lookup {5000 + i % 9} pref 900') for i in range(300)]; "
         "[print(f'route add 100.{64 + (i >> 16)}.{i >> 8 & 255}.{i & 255}/32 dev big table 5000') for i in range(3000)]; "
         "[print(f'rule del from 10.{i >> 8}.{i & 255}.0/24 lookup {5000 + i % 9} pref 900') for i in range(300)]; "
         "print('route flush table 5000'); print('route flush cache')")
# 真实的邻居,BFD 1.5 秒判超时(300 毫秒 × 5)
NEAR = head(9) + """debug protocols { states };
protocol bfd { interface "*" { min rx interval 300 ms; min tx interval 300 ms; multiplier 5; }; }
protocol bgp a { local 192.0.2.9 as 64509; neighbor 192.0.2.1 as 64500; connect delay time 1; connect retry time 1; error wait time 1, 2; hold time 90; bfd on; ipv4 { import all; export none; }; }
"""


class Hold:
    """让内核锁被连续占住 `secs` 秒上下:先建好一组接口(建的时候也要锁,所以放在开始量之前),到时一条命令删掉。"""

    def __init__(self, ns, secs):
        self.ns = ns
        # 占用随接口数涨得比正比快、比平方慢:先拿一组量一下,再照要占的时长多给一些
        n = 1200
        self.make(n)
        t = self.drop()[1]
        self.make(max(50, min(30000, round(n * (secs / t) ** 0.55))))

    def make(self, n):
        cmds = "".join(f"link add x{i} group 7 type dummy\naddr add 10.9.{i >> 8}.{i & 255}/32 dev x{i}\nlink set x{i} up\n" for i in range(n))
        subprocess.run([*self.ns, "ip", "-batch", "-"], input=cmds, text=True, check=True)
        time.sleep(3)

    def drop(self):
        t0 = time.monotonic()
        subprocess.run([*self.ns, "ip", "link", "del", "group", "7"], check=True)
        return t0, time.monotonic() - t0


def run(t):
    import lab

    name, extra, bad, took = "默认", os.environ.get("EXTRA", "") + "\n", [], []
    for j, what in enumerate([*PLAIN[:1], *HOLDS, *PLAIN[1:]]):
        a, b, g, h = (t.lab.node(f"{x}{j}") for x in "abgh")
        link(a, b, "eth0", "eth0", ["192.0.2.1/29"], ["192.0.2.2/29", "192.0.2.3/29"])
        link(a, g, "eth1", "eth0", ["192.0.2.1/32 peer 192.0.2.9"], ["192.0.2.9/32 peer 192.0.2.1"])
        d = t.dut(a, CONF, files={"rbird.limits": "bgp-threads = 1\nshards = 1\n" + extra})
        q = t.peer(g, NEAR)
        q.wait_proto("a")
        ns = ["nsenter", "-t", str(h.p.pid), "-n"]
        if what != "平静":
            cmds = subprocess.run(["python3", "-c", BIG], capture_output=True, text=True, check=True).stdout
            subprocess.run([*ns, "ip", "-batch", "-"], input=cmds, text=True, check=True)
        lk = Hold(ns, what * 1.3) if isinstance(what, float) else None
        time.sleep(2)
        # BFD 真的起来了,后面"没断"才算数
        for x in (d, q):
            lab.wait_until("BFD 起来", lambda: re.search(r"192\.0\.2\.\d+ +eth\d +Up", x("show bfd sessions").text), 30)
        down = lambda: q.log().count("a: State changed to down")
        n0 = down()
        secs = SECS if what in ("平静", "管理程序") else 25 + 3 * what
        begin = time.monotonic() + 3
        f = subprocess.Popen(["nsenter", "-t", str(b.p.pid), "-n", "python3", "-c", FEED, str(secs)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        note, loops = "", 0
        if isinstance(what, float):
            time.sleep(9)
            t0, us = lk.drop()
            note = f"实测占锁 {us:.2f} 秒(第 {t0 - begin:.1f} 秒起)"
        elif what == "管理程序":
            cmds = subprocess.run(["python3", "-c", ADMIN], capture_output=True, text=True, check=True).stdout
            while time.monotonic() < begin + secs:
                subprocess.run([*ns, "ip", "-batch", "-"], input=cmds, text=True, check=True)
                loops += 1
            note = f"重复 {loops} 遍"
        so, se = f.communicate()
        why = [x.split("> ", 1)[-1] for x in q.log().split("\n") if re.search(r"a: (BFD|Received|Error|Neighbor|.*[Ss]ession)", x)][-2:]
        out = json.loads(so or json.dumps({"出错": se[-600:]}))
        if (d_ms := out.get("转发毫秒 [中位,95%,99%,最大]", [0, 0, 0, 1e9])[3]) > MOST:
            bad.append(f"{note or what}:转发最长停 {d_ms} 毫秒")
        took.append(f"{note or what}:转发最长停 {d_ms} 毫秒")
        if isinstance(what, float) and us < what:
            bad.append(f"没测到:只占住 {us:.2f} 秒,这一档要 {what} 秒")
        if down() > n0:
            bad.append(f"{note or what}:带 BFD 的邻居断了")
        print(name, note or what, json.dumps(out, ensure_ascii=False), f"带 BFD 的邻居断了 {why}" if down() > n0 else "带 BFD 的邻居没断", flush=True)
        d.stop()
        # "没断"靠对端日志里没有那一行:真断了必须看得到
        lab.wait_until("真断了对端日志里看得到", lambda: down() > n0, 20)
    assert not bad, bad
    t.rec("各档占锁多久、转发最长停多久", "\n".join(took))
