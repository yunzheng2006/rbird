"""对端收得慢时,通道日志不能提前写 `UP/READY`:整张表都交给发送队列了才算灌完。只跑 rbird。

官方的发送队列没有上限,一取完表就写,和对端收得多慢无关;我们的队列有上限,灌到一半会停下来等,所以要另外验。
两种情形都判 End-of-RIB:对端收到时,前面的路由必须已经到齐,之后不能再来新的。

"就绪"只有这一处能看:`debug channels` 的日志。`show protocols all` 和控制口的 `State:` 从会话建立起就是 UP,
灌没灌完都一样(官方也是),这里顺带核一下它没有别的说法。

写 READY 那一刻,没发到对端的只能是还在发送队列和两边套接字缓冲里的,不会超过 `slack` 条。两种情形:
1. 灌到一半断开,重连后整表重发:新会话只写一次 READY,对端收到的条数正好等于应发的。写 READY 早不早只打印、不判:
   已知的毛病(没有"只报当前这一轮")在这里出不来,没有反证。
2. 队列满着、上一轮的结尾还没交出去时又要求重灌:上一轮的结尾不能当成这一轮的。重灌前另加三十万条,
   否则重发的大多和队列里的并掉,早写晚写对端收到的条数差不多,分不出来。
   要碰上这个时刻,表的大小得刚好比"队列加缓冲"多一点,所以先量出能装多少,再试几个大小;一次都没碰上就算没测到。
反证:没有"只报当前这一轮"那个修正的程序,第 2 种必须判不过。
"""
import json
import os
import re
import sys
import threading
import time
from datetime import datetime

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from common import head, link  # noqa: E402

COVERS = ["BGP-054"]
T = "connect delay time 1; connect retry time 1; error wait time 1, 2; error forget time 1;"
CAP = 200000  # `DEFAULT_TX_CAP`
TX_CHUNK = 64 << 10  # 守护进程里一次取多少字节来写
PATHS = 32  # 一批取 256 个前缀,展开成几千条,更容易碰上结尾被留下的时刻
# 日志默认只写到秒,而对端每秒收十万条:要精确到毫秒才说得清写 READY 那一刻收了多少
DUT = head(1) + f"""timeformat log iso long ms;
debug protocols {{ states }}; debug channels {{ states }};
ipv4 table many;
protocol bgp full {{ local 192.0.2.5 as 64500; neighbor 192.0.2.6 as 64501; passive; {T} ipv4 {{ import all; export none; }}; }}
protocol bgp slow {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64502; passive; hold time 240; {T} ipv4 {{ import none; export all; }}; }}
protocol bgp pfull {{ local 192.0.2.13 as 64500; neighbor 192.0.2.14 as 64501; passive; {T} ipv4 {{ table many; import all; export none; add paths rx; }}; }}
protocol bgp pmore {{ local 192.0.2.17 as 64500; neighbor 192.0.2.18 as 64503; passive; {T} ipv4 {{ table many; import all; export none; add paths rx; }}; }}
protocol bgp pslow {{ local 192.0.2.9 as 64500; neighbor 192.0.2.10 as 64502; passive; hold time 240; {T} ipv4 {{ table many; import none; export all; add paths tx; }}; }}
"""


def read(f):
    try:
        with open(f) as x:
            return json.load(x)
    except (OSError, ValueError):
        return {}


class Wire(threading.Thread):
    """每 0.1 秒看一次这条连接两头的套接字里积着多少字节、缓冲上限是多少。"""

    def __init__(self, a, b, peer):
        super().__init__(daemon=True)
        self.a, self.b, self.peer, self.live = a, b, peer, True
        self.rows = []  # [时刻, 我方没送达的, 对端没读的, 我方发送缓冲, 对端接收缓冲]

    def look(self, n, end, col, lim):
        o = n.sh(["ss", "-tnmH", end, self.peer])
        q = re.findall(rf"^ESTAB\s+(\d+)\s+(\d+).*?{lim}(\d+)", o, re.M | re.S)
        return (int(q[0][col]), int(q[0][2])) if q else (0, 0)

    def run(self):
        while self.live:
            at = time.time()
            (x, tb), (y, rb) = self.look(self.a, "dst", 1, ",tb"), self.look(self.b, "src", 0, ",rb")
            self.rows.append([at, x, y, tb, rb])
            time.sleep(0.1)

    def stop(self):
        self.live = False
        self.join()
        return self.rows


def run(t):
    import lab

    a, b, f = (t.lab.node(x) for x in "abf")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30", "192.0.2.9/30"], ["192.0.2.2/30", "192.0.2.10/30"], 1)
    link(a, f, "eth1", "eth0", ["192.0.2.5/30", "192.0.2.13/30", "192.0.2.17/30"], ["192.0.2.6/30", "192.0.2.14/30", "192.0.2.18/30"], 2)
    # 发送缓冲定死,能装多少条就估得准
    buf = 128 << 10
    a.sysctl("net.ipv4.tcp_wmem", f"4096 65536 {buf}")
    d = t.dut(a, DUT)
    ran = [0]

    def inject(p, nets):
        up = {"": ("192.0.2.6", 64501, "192.0.2.5"), "p": ("192.0.2.14", 64501, "192.0.2.13"), "more": ("192.0.2.18", 64503, "192.0.2.17")}[p]
        proto = {"": "full", "p": "pfull", "more": "pmore"}[p]
        paths = PATHS if p else 1
        ran[0] += 1
        out = f"{f.dir}/inj{ran[0]}"
        with open(out + ".cmd", "w") as x:
            x.write("quiet")
        pid = f.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "../load/inject.py"), *map(str, up), str(nets), out, str(paths)], cwd="/", output=out + ".err")["pid"]
        n = nets * paths
        lab.wait_until(f"表里有 {n} 条", lambda: d(f"show route protocol {proto} count" + (" table many" if p else "")).text.startswith(f"{n} of "), 90, 0.3)
        return pid

    def sink(p, rate):
        ends = ("192.0.2.10", 64502, "192.0.2.9") if p else ("192.0.2.2", 64502, "192.0.2.1")
        ran[0] += 1
        out = f"{b.dir}/sink{ran[0]}"
        with open(out + ".rate", "w") as x:
            x.write(str(rate))
        pid = b.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "../slowsink.py"), *map(str, ends), str(1 << 20), out, *(["paths"] if p else [])], cwd="/", output=out + ".err")["pid"]
        return pid, out

    def gone(n, pid, proto):
        n.run(["kill", "-9", str(pid)])
        lab.wait_until(f"{proto} 断开", lambda: "Established" not in d(f"show protocols {proto}").text, 20)

    def marks(proto, at):
        """日志里第 `at` 个字节之后,这条通道写过的状态:[(时刻, 状态)]。"""
        out = re.findall(rf"^(\S+ \S+) <TRACE> {proto}\.ipv4: State changed to (UP/\w+)$", d.log()[at:], re.M)
        return [(datetime.fromisoformat(x).timestamp(), s) for x, s in out]

    exported = lambda proto: int((re.findall(r"(\d+) exported", d(f"show protocols all {proto}").text) or ["0"])[0])

    def full(proto, out):
        """对端收到 End-of-RIB,而且三秒没再收到东西。"""
        lab.wait_until(f"{proto} 发完", lambda: (s := read(out)).get("eor") and time.time() - s["last"] > 3, 180, 0.3)
        return read(out)

    def ended(what, s, first, total):
        """End-of-RIB 会影响对端(平滑重启时据此清旧路由):收到时,前面的路由必须都到了。"""
        print(f"{what}:收到 End-of-RIB {s['eor']} 次,每次之前收到过的不同路由 {[x[2] for x in s['eors']]},应有 {first};最后共 {total}")
        assert s["eor"] >= 1 and s["eors"][0][2] >= first, f"{what}:End-of-RIB 早了:{s['eors']}"
        assert s["eors"][-1][2] == total, f"{what}:最后一次 End-of-RIB 之后又来了新路由:{s['eors']}"

    def check(what, proto, at, s, rows, judge=True):
        """`s`:发完之后对端的状态。"""
        m = marks(proto, at)
        ready = [x for x, y in m if y == "UP/READY"]
        assert m and m[0][1] == "UP/FEEDING", f"{what}:没有先写 UP/FEEDING:{m}"
        assert len(ready) == 1, f"{what}:READY 写了 {len(ready)} 次:{m}"
        # 写下 READY 之后第一次记状态时,对端已经收到多少(只会多估)
        slack = allow(what, s, rows, ready[0])
        got = next((n for x, n in s["hist"] if x >= ready[0]), s["ann"])
        print(f"{what}:对端共收到 {s['ann']} 条宣告,写 READY 时收到 {got},还差 {s['ann'] - got}(最多容许 {slack})")
        assert not judge or s["ann"] - got <= slack, f"{what}:READY 写早了,对端还有 {s['ann'] - got} 条没收到"
        state = re.findall(r"^\s+State:\s+(.*)$", d(f"show protocols all {proto}").text, re.M)
        assert state == ["UP"], f"{what}:show protocols all 里的状态是 {state}"
        assert "closed" not in s and "notify" not in s, f"{what}:会话断过"

    def allow(what, s, rows, at):
        """最多容许差几条:队列上限,加上离开队列、对端还没数到的字节折成的条数。各项都用当场的数。"""
        each = s["bytes"] / s["ann"]
        out, unread = max(max(x[1], x[3]) for x in rows), max(max(x[2], x[4]) for x in rows)
        own = TX_CHUNK + 4096  # 我方写到一半的一块,最后一条报文可以超出
        peer = (16 << 10) + 4096  # 对端读进来、还没拆完的
        n = CAP + int((out + unread + own + peer) / each)
        near = min(rows, key=lambda x: abs(x[0] - at))
        print(f"{what}:上限 = 队列 {CAP} + (我方套接字 {out} + 对端套接字 {unread} + 我方写缓冲 {own} + 对端读缓冲 {peer}) 字节 / 每条 {each:.2f} 字节 = {n}"
              f";实测积压峰值 我方 {max(x[1] for x in rows)}、对端 {max(x[2] for x in rows)},缓冲上限 {rows[-1][3]}、{rows[-1][4]};写 READY 时 我方 {near[1]}、对端 {near[2]};采了 {len(rows)} 次")
        return n

    # 1. 灌到一半断开重连
    n = 600000
    inject("", n)
    pid, out = sink("", 1 << 20)
    lab.wait_until("发到一半", lambda: read(out).get("ann", 0) > n // 6, 60, 0.2)
    assert not any(y == "UP/READY" for _, y in marks("slow", 0)), "第一次灌到一半就写了 READY"
    gone(b, pid, "slow")
    at = len(d.log())
    pid, out = sink("", 1 << 20)
    w = Wire(a, b, "192.0.2.2")
    w.start()
    s = full("slow", out)
    assert s["ann"] == n and s["wd"] == 0, f"重连后对端收到宣告 {s['ann']} 撤销 {s['wd']},应为 {n}"
    ended("重连后", s, n, n)
    check("重连后", "slow", at, s, w.stop(), judge=False)
    gone(b, pid, "slow")
    d("disable full")

    # 2. 上一轮的结尾还留在手里时重灌。先看对端一条不读时能装多少
    fp = inject("p", 480000 // PATHS)
    pid, out = sink("p", 0)
    lab.wait_until("建立", lambda: "Established" in d("show protocols pslow").text, 20)

    def settled():
        x = exported("pslow")
        time.sleep(1.5)
        return x > 0 and exported("pslow") == x

    lab.wait_until("装满", settled, 60, 0.2)
    room = exported("pslow")
    print(f"对端一条不读时取出了 {room} 条")
    assert CAP < room < 480000, "没有真的装满"
    gone(b, pid, "pslow")
    for k in range(10):
        # 取一次最多 256 个前缀 × 32 条;在能装的条数上下找
        nets = (room + (k + 1) // 2 * (-1) ** k * 3000) // PATHS // 6 * 6
        gone(f, fp, "pfull")
        lab.wait_until("表空了", lambda: d("show route table many count").text.startswith("0 of "), 30)
        fp = inject("p", nets)
        at = len(d.log())
        pid, out = sink("p", 0)
        lab.wait_until("建立", lambda: "Established" in d("show protocols pslow").text, 20)
        lab.wait_until("不动了", settled, 60, 0.2)
        x, m = exported("pslow"), marks("pslow", at)
        hit = x == nets * PATHS and [y for _, y in m] == ["UP/FEEDING"]
        print(f"第 {k + 1} 次:表 {nets * PATHS} 条,取出 {x},日志 {[y for _, y in m]}")
        if hit:
            break
        gone(b, pid, "pslow")
    assert hit, "试了十个大小,都没碰上结尾被留下的时刻:这次没测到"
    more = 300000 // PATHS // 6 * 6
    inject("more", more)
    wire = Wire(a, b, "192.0.2.10")
    wire.start()
    d("reload out pslow")
    time.sleep(1)
    with open(out + ".rate", "w") as w:
        w.write(str(2 << 20))
    s = full("pslow", out)
    assert s["ann"] - CAP > 200000, f"重灌发得太少,分不出早晚:只收到 {s['ann']}"
    ended("重灌", s, nets * PATHS, (nets + more) * PATHS)
    check("重灌", "pslow", at, s, wire.stop())
    t.rec("就绪", "通过")
