"""监控站收得慢、干脆不收:不拖累 BGP 会话,内存有上限;站恢复以后手里的路由与本机的表一致。官方不合并变化,行为不同,只跑 rbird。
两遍:站停一会儿又收(不断开);站一直不收,一分钟后断开,重连后从头报。"""
import json
import os
import struct
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

COVERS = []
HERE = os.path.dirname(os.path.abspath(__file__))
N = 60000
FULL = bytes([198, 18, 9, 2])
DUT = head(1) + """
protocol bgp full { local 198.18.9.1 as 64500; neighbor 198.18.9.2 as 64501; hold time 90; ipv4 { import all; export none; }; }
protocol bgp gone { local 198.18.9.1 as 64500; neighbor 198.18.9.3 as 64502; hold time 90; ipv4 { import all; export none; }; }
protocol bmp mon { station address ip 192.0.2.2 port 1790; local address 192.0.2.1; monitoring rib in post_policy yes; tx buffer limit %d; }
"""


def table(path):
    """把一条连接上报过的从头应用一遍:建立着的对端 →(前缀 → AS 路径的末尾),和给全了的对端。"""
    with open(path, "rb") as f:
        x = f.read()
    peers, at, full = {}, 0, set()
    while len(x) - at >= 6:
        _, n, t = struct.unpack_from("!BIB", x, at)
        if len(x) - at < n:
            break
        b, at = x[at + 6:at + n], at + n
        who = b[22:26]
        if t == 3:
            peers[who] = {}
        elif t == 2:
            peers.pop(who)
            full.discard(who)
        if t != 0:
            continue
        out = peers[who]
        u = b[42 + 19:]
        wl = struct.unpack_from("!H", u)[0]
        al = struct.unpack_from("!H", u, 2 + wl)[0]
        w, a, r = u[2:2 + wl], u[4 + wl:4 + wl + al], u[4 + wl + al:]
        if not (w or a or r):
            full.add(who)
        last = None
        while a:
            big = a[0] & 0x10
            ln = struct.unpack_from("!H", a, 2)[0] if big else a[2]
            v = a[4 if big else 3:][:ln]
            if a[1] == 2 and v:
                last = struct.unpack("!I", v[-4:])[0]
            a = a[(4 if big else 3) + ln:]
        for y, new in ((w, None), (r, last)):
            while y:
                k = 1 + (y[0] + 7) // 8
                if y is w or new is None:
                    out.pop(y[:k], None)
                else:
                    out[y[:k]] = new
                y = y[k:]
    return peers, full


def run(t):
    import lab

    for limit, hold in ((64, 12), (1, 75)):
        a, b, f = (t.lab.node(x + str(limit)) for x in "abf")
        link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"], limit)
        link(a, f, "f0", "f0", ["198.18.9.1/24"], ["198.18.9.2/24", "198.18.9.3/24"], limit + 100)
        out, state = f"{b.dir}/bmp", f"{f.dir}/inj"
        d = t.dut(a, DUT % limit)
        b.ask(op="spawn", argv=["python3", "-B", f"{HERE}/station.py", "192.0.2.2", "1790", out], cwd="/", output=f"{b.dir}/station")
        lab.wait_until("站连上", lambda: "Established" in d("show protocols mon").text, 40)
        f.ask(op="spawn", argv=["python3", "-B", f"{HERE}/../load/inject.py", "198.18.9.2", "64501", "198.18.9.1", str(N), state], cwd="/", output=f"{f.dir}/err")
        with open(state + "2.cmd", "w") as fh:
            fh.write("quiet")
        f.ask(op="spawn", argv=["python3", "-B", f"{HERE}/../load/inject.py", "198.18.9.3", "64502", "198.18.9.1", "600", state + "2"], cwd="/", output=f"{f.dir}/err2")
        lab.wait_until("第二个会话", lambda: d("show route protocol gone count").text.startswith("600 "), 60)
        inj = lambda: json.load(open(state)) if os.path.exists(state) else {}
        lab.wait_until("开始改", lambda: inj().get("phase") == "churn", 60)
        open(out + ".hold", "w").close()
        # 站不收的时候断掉一个会话:恢复或重连以后,站上不能还留着它
        d("disable gone")
        t0, peak = time.time(), 0
        while time.time() - t0 < hold:
            peak = max(peak, d.rss_kb())
            time.sleep(0.5)
        os.unlink(out + ".hold")
        with open(state + ".cmd", "w") as fh:
            fh.write("quiet")
        lab.wait_until("停了", lambda: inj().get("phase") == "quiet" and not inj().get("unsent"), 60)
        count = lambda: d("show route protocol full count").text.split(" ")[0]
        lab.wait_until("表齐", lambda: count() == str(N), 60)
        want = {}
        for x in d("show route protocol full").text.split("\n"):
            w = x.split()
            if w and "/24" in w[0]:
                ip = w[0].split("/")[0].split(".")
                want[bytes([24] + [int(v) for v in ip[:3]])] = int(w[-1].strip("[]AS?ie"))
        conns = lambda: max(n for n in range(1, 9) if os.path.exists(f"{out}.{n}"))
        res = {}

        def same():
            res["got"], res["full"] = table(f"{out}.{conns()}")
            return res["got"] == {FULL: want} and res["full"] == {FULL}

        try:
            lab.wait_until("站与本机一致", same, 90, 2)
        finally:
            peers = res.get("got", {})
            got = peers.get(FULL, {})
            print(f"上限 {limit} MB,停收 {hold} 秒:第 {conns()} 条连接;本机 {len(want)} 条,站上会话 {len(peers)} 个、{len(got)} 条,不同 {sum(got.get(k) != v for k, v in want.items())};常驻最高 {peak // 1024} MB;改动 {inj().get('rounds')} 轮")
        log = d.log()
        assert inj()["drops"] == 0 and inj()["notify"] is None, "BGP 会话断了"
        assert (conns() > 1) == (hold > 60), f"连接 {conns()} 条"
        assert ("Connection stalled" in log) == (hold > 60), log[-800:]
        assert peak < 200 << 10, peak
