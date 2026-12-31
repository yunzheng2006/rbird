"""控制口被人占着、拖着时:断开的客户端排着的查询随之消失;收得很慢的不能一直占住名额,受限口占不满;连接打满不空转、腾出来能恢复。只跑 rbird。"""
import os
import re
import socket
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "cases"))
from common import head  # noqa: E402

MANY = "\n".join(f"route {20 + (i >> 16)}.{i >> 8 & 255}.{i & 255}.0/24 unreachable;" for i in range(200000))
CONF = head() + f"protocol static many {{ ipv4; {MANY} }}\n"


def run(t):
    import lab

    a = t.lab.node("a")
    low = f"{a.dir}/r.ctl"
    first = CONF + f'cli "{low}" {{ restrict }};\n'
    d = t.dut(a, first)
    lab.wait_until("收齐", lambda: d("show route count").text.startswith("200000"), 60)
    queries = lambda: re.search(r"Queries: *(.*)", d("show status load").text)[1]

    def timed(cmd):
        t0 = time.monotonic()
        c = d.ctl()
        c.s.settimeout(90)
        c(cmd)
        c.close()
        return time.monotonic() - t0

    # 受限口的查询一个都不收输出:主控制口的照样马上开始
    lows = [lab.Ctl(low) for _ in range(40)]
    for c in lows:
        c.send("show route all")
    lab.wait_until("受限口占到上限", lambda: queries() == "12 running, 28 waiting", 10)
    took = timed("show route count")
    print("受限口拖着时,主控制口查一遍用了", round(took, 2), "秒")
    assert took < 3, took
    for c in lows:
        c.close()
    lab.wait_until("受限口的清干净", lambda: queries() == "0 running, 0 waiting", 20)

    # 排着的、在跑的一起断开,反复几轮:一个不留,内存不涨
    base = None
    for _ in range(8):
        cs = [d.ctl() for _ in range(116)]
        for c in cs:
            c.send("show route all")
        lab.wait_until("排上队", lambda: queries() == "16 running, 100 waiting", 10)
        for c in cs:
            c.close()
        lab.wait_until("断开就清掉", lambda: queries() == "0 running, 0 waiting", 20)
        base = base or d.rss_kb()
    more = (d.rss_kb() - base) >> 10
    print("又断了七轮,内存多了", more, "MB")
    assert more < 10, more

    # 名额全被慢吞吞的占着:一半每秒收 1 字节,一半每秒收 4 KB(每次都让查询往前走一点)
    cs, stop = [d.ctl() for _ in range(16)], threading.Event()
    for c in cs:
        c.s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        c.send("show route all")

    def trickle():
        live = set(range(16))
        while live and not stop.wait(1):
            for i in sorted(live):
                try:
                    if not cs[i].s.recv(1 if i % 2 else 4096):
                        live.discard(i)
                except OSError:
                    live.discard(i)

    lab.wait_until("占满", lambda: queries() == "16 running, 0 waiting", 10)
    h = threading.Thread(target=trickle, daemon=True)
    h.start()
    one, status = timed("show route 20.0.5.0/24"), timed("show status")
    took = timed("show route count")
    stop.set()
    h.join()
    print("名额被占满时:单个前缀", round(one, 2), "看状态", round(status, 2), "翻大表", round(took, 1), "秒")
    assert one < 1 and status < 1 and took < 45, (one, status, took)
    n = d.log().count("reads its output too slowly")
    assert n == 1, f"一个人在等,断开了 {n} 个"
    for c in cs:
        c.close()
    lab.wait_until("慢的清干净", lambda: queries() == "0 running, 0 waiting", 20)
    # 只有一个慢的,名额没满:不影响别人,也不断开它
    c = d.ctl()
    c.send("show route all")
    assert max(timed("show route count") for _ in range(5)) < 3
    c.close()

    # 连接打满。多出来的在内核里等;这时重配置新开一个控制口,也不能空转
    cs = [d.ctl() for _ in range(512)]
    wait = []
    for _ in range(4):
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(1)
        s.connect(d.sock)
        wait.append(s)
    extra = f"{a.dir}/x.ctl"
    d.write(first + f'cli "{extra}";\n')
    assert cs[0]("configure").code in (3, 4)
    lab.wait_until("新控制口", lambda: os.path.exists(extra), 10)
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(1)
    s.connect(extra)
    wait.append(s)
    time.sleep(1)
    cpu = d.cpu_seconds()
    time.sleep(5)
    cpu = d.cpu_seconds() - cpu
    for s in wait:
        try:
            raise AssertionError(f"满了还接:{s.recv(100)}")
        except TimeoutError:
            pass
    print("连接打满、有人在等,5 秒用了 CPU", round(cpu, 2), "秒")
    assert cpu < 0.5, cpu
    # 走一个进一个
    for c in cs[1:]:
        c.close()
    for s in wait:
        s.settimeout(5)
        assert s.recv(100).startswith(b"0001 "), "腾出来了没有接"
        s.close()
    assert d("show status").code == 13
    assert d.log().count("Too many control connections") == 1
    t.rec("名额与连接打满", f"单个前缀 {one:.2f} 秒,看状态 {status:.2f} 秒,翻大表 {took:.1f} 秒;多了 {more} MB;等着的 {len(wait)} 个都接上;打满时 5 秒用 CPU {cpu:.2f} 秒")
