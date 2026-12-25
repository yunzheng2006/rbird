"""长时间抖动:每 2 秒断一次线、断一次会话、改一次配置,持续 --secs 秒;最后状态要与从头启动的一样,内存不能一直涨。

  python3 -B compat/cases/load/flap.py --impl bird|rbird [--secs 600] [--only 动作]
--only:只反复做一种,看内存是哪一种在涨。eth0/eth1 断线,sess 重启会话,filter 改过滤器并 configure,same 配置不变也 configure,pipe 重启 pipe。
"""
import argparse
import os
import re
import statistics
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "../../harness"), os.path.join(HERE, "..")]
import lab  # noqa: E402
from common import head, link  # noqa: E402

T = "connect delay time 1; connect retry time 1; error wait time 1, 1;"
N = 5000
MANY = "".join(f"route 198.{18 + (i >> 16)}.{i >> 8 & 255}.{i & 255}/32 unreachable; " for i in range(N))
DUT = head(1) + f"""ipv4 table side;
protocol static own {{ ipv4; route 203.0.113.0/24 unreachable; route 203.0.114.0/24 recursive 198.18.255.2; }}
protocol ospf v2 o {{ ipv4 {{ import all; export none; }}; area 0 {{ stubnet 198.18.255.1/32 {{ cost 1; }}; interface "eth*" {{ type ptp; cost 10; hello 1; dead 4; bfd yes; }}; }}; }}
protocol bfd {{ interface "*" {{ min rx interval 200 ms; min tx interval 200 ms; multiplier 3; }}; }}
protocol pipe pp {{ table master4; peer table side; import none; export where source = RTS_BGP; }}
protocol kernel k {{ ipv4 {{ table side; export all; }}; kernel table 3100; }}
protocol bgp b {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; {T} ipv4 {{ import all; export where proto = "own"; }}; }}
"""
PEER = head(2) + f"""protocol static many {{ ipv4; {MANY} }}
protocol ospf v2 o {{ ipv4 {{ import none; export none; }}; area 0 {{ stubnet 198.18.255.2/32 {{ cost 1; }}; interface "eth*" {{ type ptp; cost 10; hello 1; dead 4; bfd yes; }}; }}; }}
protocol bfd {{ interface "*" {{ min rx interval 200 ms; min tx interval 200 ms; multiplier 3; }}; }}
protocol bgp b {{ local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; {T} ipv4 {{ import all; export where proto = "many"; next hop self; }}; }}
"""


def wires(a, b):
    link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"], 1)
    link(a, b, "eth1", "eth1", ["192.0.2.5/30"], ["192.0.2.6/30"], 2)


def shake(a, b, d, p, secs, only=None):
    """反复抖 secs 秒,再放回原样。返回头尾两次的样子和沿途量到的。"""

    def view():
        strip = lambda x: re.sub(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d", "", x)
        return sorted(strip(d("show route table all").raw).split("\n")), a.routes(3100), sorted(strip(p("show route protocol b").raw).split("\n"))

    def good():
        return a.routes(3100).count("198.18.") + a.routes(3100).count("198.19.") >= N and d("show ospf neighbors").text.count("Full/") == 2 and "203.0.114" in p("show route protocol b").text

    lab.wait_until("开始", good, 60, 0.5)
    time.sleep(8)
    first, pid = view(), d.pid()
    fds = []
    end, i, mem, book = time.monotonic() + secs, 0, [], [(0, d("show memory").text)]
    while time.monotonic() < end:
        k = i % 5 if not only else {"eth0": 0, "sess": 1, "eth1": 2}.get(only, 9)
        if only == "filter":
            d.write(DUT.replace("import all; export where proto", "import filter { bgp_med = %d; accept; }; export where proto" % i)), d("configure"), time.sleep(1)
        elif only == "same":
            d("configure"), time.sleep(1)
        elif only == "pipe":
            d("restart pp"), time.sleep(1)
        elif k == 0:
            a.ip("link set eth0 down"), time.sleep(1), a.ip("link set eth0 up")
        elif k == 1:
            p("restart b"), time.sleep(1)
        elif k == 2:
            a.ip("link set eth1 down"), time.sleep(1), a.ip("link set eth1 up")
        elif k == 3:
            d.write(DUT.replace("import all; export where proto", "import filter { bgp_med = %d; accept; }; export where proto" % i)), d("configure"), time.sleep(1)
        else:
            d.write(DUT), d("configure"), d("restart pp"), time.sleep(1)
        time.sleep(1)
        i += 1
        if d.pid() != pid:
            raise lab.Fail(f"进程没了:第 {i} 轮\n{d.stderr()}")
        if i % 15 == 0:
            mem.append(d.rss_kb())
            fds.append(len(os.listdir(f"/proc/{pid}/fd")))
        if i % 100 == 0:
            book.append((i, d("show memory").text))
    d.write(DUT)
    d("configure")
    lab.wait_until("恢复", good, 90, 0.5)
    time.sleep(10)
    last = view()
    third = max(1, len(mem) // 3)
    grow = max(mem[-third:]) / max(mem[third : 2 * third] or mem)
    bad = [w for w, x, y in zip(("全部路由表", "内核", "对端收到的"), first, last) if x != y]
    odd = [x for x in d.log().split("\n") if re.search("<(BUG|FATAL)>", x)]
    # 每百轮涨多少:用后一半的点做直线拟合,真泄漏不会停
    half = mem[len(mem) // 2:]
    slope = statistics.linear_regression(range(len(half)), half).slope * 100 / 15 if len(half) > 2 else 0
    # 断线途中套接字数本来就在变,所以比前后两段的最大值
    cut = max(1, len(fds) // 3)
    leak = bool(fds) and max(fds[-cut:]) > max(fds[:cut]) + 2
    return dict(first=first, last=last, rounds=i, mem=mem, fds=fds, book=book, grow=grow, slope=slope, leak=leak, bad=bad, odd=odd)


def report(impl, r):
    if len(r["book"]) > 1:
        for n, x in (r["book"][1], r["book"][-1]):
            print(f"第 {n} 轮的 show memory\n{x}")
    print(f"描述符 {r['fds']}{',在涨' if r['leak'] else ''}")
    print(f"后一半每百轮涨 {r['slope']:.0f} KB")
    print(f"{impl}:{r['rounds']} 轮,内存 KB {r['mem']},后段/中段 {r['grow']:.2f},与开始不同的:{r['bad'] or '没有'},BUG 日志 {len(r['odd'])}")
    for x, y in zip(r["first"], r["last"]):
        if x != y and isinstance(x, list):
            print("\n".join([f"- {z}" for z in x if z not in y][:5] + [f"+ {z}" for z in y if z not in x][:5]))
    sys.stdout.flush()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--impl", required=True)
    ap.add_argument("--secs", type=int, default=600)
    ap.add_argument("--only", choices=["eth0", "sess", "eth1", "filter", "same", "pipe"])
    o = ap.parse_args()
    with lab.Lab() as l:
        a, b = l.node("a"), l.node("b")
        wires(a, b)
        try:
            r = shake(a, b, a.daemon(o.impl, DUT), b.daemon("bird", PEER), o.secs, o.only)
        except lab.Fail as e:
            print(e, flush=True)
            os._exit(1)
        report(o.impl, r)
        os._exit(1 if r["bad"] or r["odd"] or r["leak"] or r["grow"] > 1.1 else 0)


if __name__ == "__main__":
    main()
