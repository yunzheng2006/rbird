"""对端卡住不读时删掉大半路由、又设较小的导出上限:没超就不该报;会话多久断;断开重来以后上限照常管用。

对端进程停住(SIGSTOP),先换一遍属性把发送缓冲灌满。两个会话:一个靠发送保持时间断,一个靠保持时间断。
rbird 这时撤销还排着,核不了,要写明没核过;官方没有这句话,比的时候去掉。
"""
import os
import re
import signal
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

COVERS = ["BGP-058"]
EMPTY_OK = {"卡住时报过几次超": "那时还没有真超,该是 0;最后真超那一步报 2 次", "到这时报过几次超": "同上"}
MUTATE = ("export limit 50 action disable", "export limit 3 action disable")
N, LEFT = 8000, 5
B = "error wait time 1, 2; connect retry time 1; connect delay time 1;"
# 名字:(两种保持时间, 该在几秒内断)
ALL = {"bysend": ("hold time 240; send hold time 10;", 10), "byhold": ("hold time 12; send hold time 200;", 12)}
YET = " [NOT CHECKED YET]"


def dut(n, tag, low):
    # 各条属性不同、又很长,一个报文只装得下一条,缓冲才灌得满
    long = "".join(f"bgp_path.prepend({100000 + k}); " for k in range(200))
    out = [head(1), f"function far(int a; int b) {{ {long}bgp_path.prepend(a); bgp_path.prepend(b); }}\nprotocol static s {{ ipv4;\n"]
    out += [f"route {30 + (i >> 16)}.{i >> 8 & 255}.{i & 255}.0/24 unreachable {{ far({i + 1}, {tag}); }};\n" for i in range(n)]
    out.append("}\n")
    limit = "export limit 50 action disable;" if low else ""
    for i, (x, (hold, _)) in enumerate(ALL.items()):
        out.append(f"protocol bgp {x} {{ local 192.0.2.{4 * i + 1} as 64500; neighbor 192.0.2.{4 * i + 2} as 64501; {hold} {B} ipv4 {{ import none; export all; {limit} }}; }}\n")
    return "".join(out)


def peer():
    return head(2) + "".join(f"protocol bgp {x} {{ local 192.0.2.{4 * i + 2} as 64501; neighbor 192.0.2.{4 * i + 1} as 64500; hold time 240; {B} ipv4 {{ import all; export none; }}; }}\n" for i, x in enumerate(ALL))


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30", "192.0.2.5/30"], ["192.0.2.2/30", "192.0.2.6/30"])
    d = t.dut(a, dut(N, 100001, False))
    p = t.peer(b, peer())
    show = lambda x: d(f"show protocols all {x}").text

    def put(text):
        # 上限是后来才写进配置的,改坏也要在这里改
        if t.mutate:
            text, t.mutated = text.replace(*t.mutate), True
        d.write(text)

    def exported(x):
        m = re.search(r"(\d+) exported", show(x))
        return int(m[1]) if m else -1

    lab.wait_until("都发齐了", lambda: all(exported(x) == N for x in ALL) and all(p(f"show route protocol {x} count").text.startswith(f"{N} of") for x in ALL), 90, 0.5)
    n = len(d.log())
    os.kill(p.pid(), signal.SIGSTOP)
    try:
        t0 = time.monotonic()
        # 换属性:全部重发一遍,对端不收
        put(dut(N, 100002, False))
        d("configure")
        time.sleep(3)
        put(dut(LEFT, 100002, True))
        d("configure")
        time.sleep(2)
        for x in ALL:
            s = show(x)
            t.rec(f"{x}:卡住时会话还在", "Established" in s)
            if "Established" not in s:
                # 误报上限被停了:后面都等不到,就此停下,让结果去比
                t.rec(f"{x}:为什么断", [re.sub(r"^.*?<", "<", y) for y in d.log()[n:].split("\n") if x in y and re.search("limit|Error", y)])
                return
            line = re.findall(r"Export limit:.*", s)
            t.rec(f"{x}:卡住时的上限", [y.replace(YET, "") for y in line])
            if t.impl == "rbird":
                print(f"{x} 卡住时:{line} 发着 {exported(x)} 条")
                if exported(x) > 50 and YET not in "".join(line):
                    raise lab.Fail(f"{x}:发着的比上限多,又没写明没核过")
        t.rec("卡住时报过几次超", d.log()[n:].count("hits route export limit"))
        down = {}
        while len(down) < len(ALL) and time.monotonic() - t0 < 60:
            for x in ALL:
                if x not in down and re.search(rf"{x}: (Error|Socket)", d.log()[n:]):
                    down[x] = time.monotonic() - t0
            time.sleep(0.1)
        print(f"{t.impl} 断开用时(秒):" + ",".join(f"{x} {v:.1f}" for x, v in down.items()))
        for x, (_, sec) in ALL.items():
            t.rec(f"{x}:{sec} 秒上下断开", x in down and sec - 4 <= down[x] <= sec + 6)
        t.rec("断开的原因", "\n".join(sorted({re.sub(r"^.*?<", "<", y) for y in d.log()[n:].split("\n") if re.search(r"(bysend|byhold): Error", y)})))
    finally:
        os.kill(p.pid(), signal.SIGCONT)
    lab.wait_until("断开重来、发齐", lambda: all(exported(x) == LEFT and "Established" in show(x) for x in ALL), 60, 0.5)
    time.sleep(1)
    for x in ALL:
        t.rec(f"{x}:重来以后的上限", re.findall(r"Export limit:.*", show(x)))
    t.rec("到这时报过几次超", d.log()[n:].count("hits route export limit"))
    # 上限照常管用
    put(dut(200, 100002, True))
    d("configure")
    lab.wait_until("真超了就停", lambda: all("Established" not in show(x) for x in ALL), 20)
    t.rec("真超了报几次", d.log()[n:].count("hits route export limit"))
