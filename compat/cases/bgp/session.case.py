"""会话生命周期:计时器与退避、各种断开的代码与说明、两边同时连、对端重启、接口断、对端停读、不认识的来源、状态字样、日志限速。"""
import json
import os
import re
import signal
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from common import every, head, link, settle, wait_from  # noqa: E402

COVERS = ["BGP-015", "BGP-028", "BGP-043", "BGP-044", "BGP-046", "LOG-005"]
MUTATE = ("error wait time 2, 8;", "error wait time 1, 1;")
# 原因只写官方那一遍实际记下的
EMPTY_OK = {
    "没有对端时的状态:只在这几个之间变": "官方记录:([], True),没见过这三种以外的状态",
    "disable:我方日志": '官方记录:空。同一条过滤,官方在"对端正常停"记下 <RMT> up: Received: Administrative shutdown',
    "disable:最近错误": '官方记录:没有 Last error 这一行。同样的取法,官方在"接口断"记下 Error: Neighbor lost',
    "disable 带说明:我方日志": '官方记录:空。同一条过滤,官方在"对端正常停"记下 <RMT> up: Received: Administrative shutdown',
    "disable 带说明:最近错误": '官方记录:没有 Last error 这一行。同样的取法,官方在"接口断"记下 Error: Neighbor lost',
    "restart:我方日志": '官方记录:空。同一条过滤,官方在"对端正常停"记下 <RMT> up: Received: Administrative shutdown',
    "restart:最近错误": '官方记录:没有 Last error 这一行。同样的取法,官方在"接口断"记下 Error: Neighbor lost',
    "配置变更:我方日志": '官方记录:空。同一条过滤,官方在"对端正常停"记下 <RMT> up: Received: Administrative shutdown',
    "配置变更:最近错误": '官方记录:没有 Last error 这一行。同样的取法,官方在"接口断"记下 Error: Neighbor lost',
    "协议删除:我方日志": '官方记录:空。同一条过滤,官方在"对端正常停"记下 <RMT> up: Received: Administrative shutdown',
    "协议删除:最近错误": '官方记录:没有 Last error 这一行。同样的取法,官方在"接口断"记下 Error: Neighbor lost',
    "对端强杀再起:我方日志": '官方记录:空。同一条过滤,官方在"对端正常停"记下 <RMT> up: Received: Administrative shutdown',
    "对端强杀再起:对端日志": '官方记录:空。同一条过滤,官方在"disable"记下 <RMT> d: Received: Administrative shutdown',
    "接口断:我方日志": '官方记录:空。同一条过滤,官方在"对端正常停"记下 <RMT> up: Received: Administrative shutdown',
    "接口断:对端日志": '官方记录:空。同一条过滤,官方在"disable"记下 <RMT> d: Received: Administrative shutdown',
    "对端 disable 带说明:对端日志": '官方记录:空。同一条过滤,官方在"disable"记下 <RMT> d: Received: Administrative shutdown',
    "对端正常停:对端日志": '官方记录:空。同一条过滤,官方在"disable"记下 <RMT> d: Received: Administrative shutdown',
}
CAPS = "010400010001" + "0200" + "4104" + struct.pack("!I", 64501).hex()


def dut(opts="", x="", lim="", both=True):
    return head(1) + f"""debug protocols {{ states }};
protocol static s1 {{ ipv4; route 198.51.100.0/24 unreachable; }}
{f'protocol bgp up {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; connect retry time 3; connect delay time 1; error wait time 2, 8; error forget time 20; {opts} ipv4 {{ import all; {lim} export where source = RTS_STATIC; }}; }}' if both else ''}
{x}
"""


def peer(opts="", n=1):
    r = " ".join(f"route 203.0.{i}.0/24 unreachable;" for i in range(n))
    return head(2) + f"""debug protocols {{ states }};
protocol static s1 {{ ipv4; {r} }}
protocol bgp d {{ local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; connect retry time 3; connect delay time 1; error wait time 1, 1; {opts} ipv4 {{ import all; export where source = RTS_STATIC; }}; }}
"""


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/29"], ["192.0.2.2/29", "192.0.2.3/29"])
    d = t.dut(a, dut())
    info = lambda: d("show protocols up").text.split("\n")[1].split()[3:4] + d("show protocols up").text.split("\n")[1].split()[6:]
    drop = lambda x: re.sub(r"^\S+ \S+ ", "", x)
    # 没有对端:反复连,状态字样
    seen = set()
    end = time.monotonic() + 8
    while time.monotonic() < end:
        seen.add(d("show protocols up").text.split("\n")[1].split()[6])
        time.sleep(0.02)
    t.rec("没有对端时的状态:只在这几个之间变", (sorted(seen - {"Idle", "Active", "Connect"}), "Connect" in seen or "Active" in seen))
    p = t.peer(b, peer())
    up = lambda w: lab.wait_until(w, lambda: info()[-1] == "Established", 40)
    up("首次建立")
    t.rec("默认的计时器", [re.sub(r"[\d.]+/", "剩/", x.strip()) for x in d("show protocols all up").text.split("\n") if "timer" in x])

    def why(w, act, back=None):
        """做一件事,看两边日志怎么写、状态怎么显示。"""
        n, m = len(d.log()), len(p.log())
        act()
        settle(w + ":断开", lambda: "Established" not in d("show protocols").text.split("up ")[-1].split("\n")[0], 30)
        time.sleep(1.5)
        t.rec(w + ":我方日志", "\n".join(sorted({drop(x) for x in d.log()[n:].split("\n") if re.search(r"<(RMT|ERR|WARN|BUG)>", x)})))
        t.rec(w + ":对端日志", "\n".join(sorted({drop(x) for x in p.log()[m:].split("\n") if re.search(r"<(RMT|ERR)>", x)})))
        t.rec(w + ":最近错误", [x.strip() for x in d("show protocols all up").text.split("\n") if "Last error" in x])
        if back:
            back()
        up(w + ":恢复")

    # 运行器只改坏启动时那份配置,重写时要自己跟上
    conf = lambda c: (d.write(c.replace(*t.mutate) if t.mutate else c), d("configure"))
    why("disable", lambda: d("disable up"), lambda: d("enable up"))
    why("disable 带说明", lambda: d('disable up "maintenance"'), lambda: d("enable up"))
    why("restart", lambda: d("restart up"))
    why("对端 disable 带说明", lambda: p('disable d "bye bye"'), lambda: p("enable d"))
    why("配置变更", lambda: conf(dut("hold time 200;")), lambda: conf(dut()))
    why("协议删除", lambda: conf(dut(both=False)), lambda: conf(dut()))
    why("我方超限", lambda: (conf(dut(lim="import limit 2 action disable;")), p.write(peer(n=5)), p("configure")), lambda: (p.write(peer()), p("configure"), conf(dut()), d("enable up")))
    why("对端强杀再起", lambda: p.kill(), lambda: (lab.wait_until("没了", lambda: p.pid() is None), p.start()))
    wait_from(d, "up", "203.0.0.0/24")
    t.routes("强杀再起后路由不重复", d("show route protocol up all").raw)
    why("接口断", lambda: a.ip("link set eth0 down"), lambda: a.ip("link set eth0 up"))
    why("对端正常停", lambda: p.stop(), lambda: p.start())

    # 退避:对端每次 OPEN 都写错 AS,量两次尝试之间的间隔
    p.stop()
    f = f"{b.dir}/play"

    def play(steps, src="192.0.2.2", bg=False, **h):
        with open(f, "w") as fh:
            json.dump([{"as": 64501, "id": "192.0.2.2", "hold": 90, **h}, *steps], fh)
        argv = ["python3", "-B", os.path.join(HERE, "../rawbgp.py"), src, "192.0.2.1", f, f + ".out"]
        if os.path.exists(f + ".out"):
            os.unlink(f + ".out")
        if bg:
            return b.ask(op="spawn", argv=argv, cwd="/", output="/dev/null")["pid"]
        b.run(argv, timeout=60)
        with open(f + ".out") as fh:
            return fh.read()

    # 对端建立后不再出声:按协商出的 3 秒断开
    lab.wait_until("等对端", lambda: info()[-1] != "Established" and ("Active" in info() or "Connect" in info()), 20)
    n, t0 = len(d.log()), time.monotonic()
    out = play([["connect"], ["open", CAPS], ["ka"], ["recv", 12]], hold=3)
    t.rec("对端不出声:对方收到的断开通知", [x for x in out.split("\n") if "NOTIFICATION" in x])
    t.rec("对端不出声:3 秒上下断开", 2 <= time.monotonic() - t0 <= 6)
    t.rec("对端不出声:日志", "\n".join(sorted({drop(x) for x in d.log()[n:].split("\n") if re.search(r"<(RMT|ERR)>", x)})))

    d("restart up")
    n = len(d.log())
    # 4 字节 AS 能力里也要写错:被测认的是它
    bad = CAPS[:-8] + f"{64999:08x}"
    play([["listen"], ["open", bad], ["recv", 2]] * 4, **{"as": 64999})
    at = [x for x in d.log()[n:].split("\n") if "Bad peer AS" in x]
    t.rec("AS 写错:错误", sorted({drop(x) for x in at}))
    sec = [time.mktime(time.strptime(x[:19], "%Y-%m-%d %H:%M:%S")) for x in at]
    gaps = [int(y - x) for x, y in zip(sec, sec[1:])]
    t.rec("退避:间隔一次比一次长(约 2、4、8 秒,各加 1 秒连接等待)", (len(gaps), every(zip(gaps, (3, 5, 9)), lambda x: abs(x[0] - x[1]) <= 2, 3)))

    # 不认识的来源、对端停读
    lab.wait_until("可以连", lambda: info()[-1] in ("Active", "Connect", "Passive") or "Active" in info(), 20)
    n = len(d.log())
    out = play([["connect"], ["recv", 1.5]], src="192.0.2.3")
    t.rec("不认识的来源:对方看到", out)
    t.rec("不认识的来源:日志", "\n".join(sorted({re.sub(r"port \d+", "port N", drop(x)) for x in d.log()[n:].split("\n") if "nexpected" in x})))
    conf(dut("hold time 9; send hold time 6;", x='protocol static big { ipv4; ' + " ".join(f"route {30 + (i >> 16)}.{i >> 8 & 255}.{i & 255}.0/24 unreachable {{ bgp_path.prepend({i + 1}); }};" for i in range(60000)) + " }"))
    n = len(d.log())
    pid = play([["connect"], ["open", CAPS], ["ka"], ["wait", 1], ["ka"], *([["wait", 2], ["ka"]] * 12), ["close"]], bg=True)
    lab.wait_until("会话起来", lambda: "Established" in d.log()[n:] or info()[-1] == "Established", 20)
    t0 = time.monotonic()
    settle("对端停读:断开", lambda: re.search(r"up: (Error|Socket)", d.log()[n:]), 40)
    dt = time.monotonic() - t0
    t.rec("对端停读:30 秒内断开(发送缓冲填满后再过 6 秒)", dt <= 30)
    t.rec("对端停读:日志", "\n".join(sorted({drop(x) for x in d.log()[n:].split("\n") if re.search(r"<(RMT|ERR)>", x)})))
    os.kill(pid, signal.SIGKILL)
    # 两边同时主动连:反复重启两边,最后都只剩一条会话
    conf(dut("connect delay time 0;"))
    p.write(peer("connect delay time 0;"))
    p.start()
    up("同时连")
    for i in range(6):
        d("restart up")
        p("restart d")
        up(f"同时连第 {i} 次")
        wait_from(d, "up", "203.0.0.0/24")
    x = a.sh(["ss", "-Htn", "state", "established"])
    t.rec("同时连:只剩一条连接", len([y for y in x.split("\n") if ":179" in y]))
