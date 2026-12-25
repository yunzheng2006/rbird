"""收得慢的客户端什么时候断(官方从不断,有意差异,协调方定):
只有查询名额全满、并且真有查询因此排队时才断(受限口按它自己的名额算,只断受限口的);先断受限口的,再断管理口的,同类里先断累计拖得最久的;记日志,尽量给客户端留一行话。
名额有空时停多久都不断;正常速度收的,名额满了、有人在等也不断。"""
import os
import re
import socket
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head  # noqa: E402

COVERS = ["CMD-086"]
N = 200000
MANY = "\n".join(f"route {20 + (i >> 16)}.{i >> 8 & 255}.{i & 255}.0/24 unreachable;" for i in range(N))
SLOTS, LOW_SLOTS = 16, 12
SLOW = r"<(?:WARN|INFO|ERR)>.*too slow"


def run(t):
    import lab

    a = t.lab.node("a")
    low = f"{a.dir}/r.ctl"
    d = t.dut(a, head() + f'cli "{low}" {{ restrict }};\nprotocol static many {{ ipv4; {MANY} }}\n')
    lab.wait_until("收齐", lambda: d("show route count").text.startswith(str(N)), 60)
    cut = lambda: len(re.findall(SLOW, d.log()))
    queries = lambda: tuple(map(int, re.search(r"Queries: *(\d+) running, (\d+) waiting", d("show status load").text).groups()))
    idle = lambda: lab.wait_until("都清干净", lambda: queries() == (0, 0), 30)

    def stall(path=None):
        """发一条整表查询,然后一个字节都不收:停在分页器里的人。"""
        c = lab.Ctl(path) if path else d.ctl()
        c.s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        c.send("show route all")
        return c

    def drain(c, rate=None):
        """收到头:(是否完整, 前缀数, 最后一行)。rate:每秒最多收多少字节。"""
        buf, tail, nets = c.buf, b"", 0
        c.s.settimeout(30)
        t0, got = time.monotonic(), 0
        while True:
            *lines, buf = (tail + buf).split(b"\n")
            for x in lines:
                nets += re.match(rb"(?:1007[- ]| )?\d+\.\d+\.\d+\.0/24 ", x) is not None
                last = x
                if x.startswith(b"0000 "):
                    return True, nets, x.decode()
            tail = buf
            try:
                buf = c.s.recv(65536)
            except OSError:
                buf = b""
            if not buf:
                return False, nets, (last if lines or nets else b"").decode(errors="replace") + tail.decode(errors="replace")
            got += len(buf)
            if rate and (w := got / rate - (time.monotonic() - t0)) > 0:
                time.sleep(w)

    # 一、只有一个人停在分页器里,名额还空着:75 秒(两倍多于判断时限)里别人照查,谁也不断;之后他接着看,一行不少
    c = stall()
    end = time.monotonic() + 75
    while time.monotonic() < end:
        t0 = time.monotonic()
        d("show route count")
        assert time.monotonic() - t0 < 3
        time.sleep(1)
    assert cut() == 0, "名额没满就断了"
    assert drain(c)[:2] == (True, N), "停过之后接着收,内容不全"
    c.close()

    # 二、停住的占到只差一个名额、没有人在等:也不断
    idle()
    cs = [stall() for _ in range(SLOTS - 1)]
    lab.wait_until("占住", lambda: queries()[0] == SLOTS - 1, 10)
    time.sleep(45)
    assert cut() == 0, "名额还有空就断了"
    for c in cs:
        c.close()
    idle()

    # 三、名额全满、有人在等:断的是累计拖得最久的那一个,别的都不动;正常速度收的也不动
    cs = [stall()]
    time.sleep(6)
    cs += [stall() for _ in range(SLOTS - 2)]
    good, res = d.ctl(), {}
    good.send("show route all")
    h = threading.Thread(target=lambda: res.update(good=drain(good, 400_000)))  # 每秒 400 KB:远程终端的速度
    h.start()
    lab.wait_until("占满", lambda: queries()[0] == SLOTS, 10)
    t0 = time.monotonic()
    wait = d.ctl()
    wait.send("show route count")
    wait.s.settimeout(90)
    r = wait.read()
    took = time.monotonic() - t0
    assert r.text.startswith(str(N)), r
    print("排队的查询等了", round(took, 1), "秒;断了", cut(), "个")
    t.rec("名额全满:排队等了几秒、断了几个", (round(took, 1), cut()))
    assert took < 60, took
    assert cut() == 1, f"一个人在等,断了 {cut()} 个"
    ends = [drain(c) for c in cs]
    assert [k for k, x in enumerate(ends) if not x[0]] == [0], f"断的应是第 0 个(最久):{[(k, x) for k, x in enumerate(ends) if not x[0]]}"
    assert all(x[1] == N for x in ends[1:]), "没被断的内容不全"
    print("被断的收到的最后一行:", ends[0][2][-160:])
    t.rec("名额全满:各人是否收完、收到几个前缀", [x[:2] for x in ends])
    h.join(120)
    assert res["good"][:2] == (True, N), f"正常速度收的被断了:{res}"
    for c in (*cs, good, wait):
        c.close()
    idle()

    # 四、受限口先断:管理口的 4 个拖得更久,也要先断受限口里最久的
    n = cut()
    top = [stall() for _ in range(SLOTS - LOW_SLOTS)]
    time.sleep(6)
    lows = [stall(low)]
    time.sleep(4)
    lows += [stall(low) for _ in range(LOW_SLOTS - 1)]
    lab.wait_until("占满", lambda: queries()[0] == SLOTS, 10)
    assert d("show route count").text.startswith(str(N))
    assert cut() == n + 1, f"断了 {cut() - n} 个"
    ends = [drain(c) for c in lows]
    assert [k for k, x in enumerate(ends) if not x[0]] == [0], f"应断受限口里最久的第 0 个:{[(k, x) for k, x in enumerate(ends) if not x[0]]}"
    assert all(drain(c)[:2] == (True, N) for c in top), "管理口的被先断了"
    for c in (*lows, *top):
        c.close()
    idle()

    t.rec("受限口先断:各人是否收完、收到几个前缀", [x[:2] for x in ends])

    # 五、受限口自己的名额满了,总名额还空两个:管理口照查、谁也不断;受限口有查询在等,才断受限口里最久的,拖得更久的管理口不动
    n = cut()
    top = [stall() for _ in range(SLOTS - LOW_SLOTS - 2)]
    time.sleep(6)
    lows = [stall(low)]
    time.sleep(4)
    lows += [stall(low) for _ in range(LOW_SLOTS - 1)]
    lab.wait_until("受限口占满", lambda: queries()[0] == SLOTS - 2, 10)
    end = time.monotonic() + 40
    while time.monotonic() < end:
        assert d("show route count").text.startswith(str(N))
        time.sleep(2)
    assert cut() == n, "受限口没人排队就断了"
    w = lab.Ctl(low)
    w.s.settimeout(90)
    t0 = time.monotonic()
    assert w("show route count").text.startswith(str(N))
    print("受限口排队的查询等了", round(time.monotonic() - t0, 1), "秒")
    assert time.monotonic() - t0 < 60
    assert cut() == n + 1, f"断了 {cut() - n} 个"
    ends = [drain(c) for c in lows]
    assert [k for k, x in enumerate(ends) if not x[0]] == [0], f"应断受限口里最久的第 0 个:{[(k, x) for k, x in enumerate(ends) if not x[0]]}"
    assert all(drain(c)[:2] == (True, N) for c in top), "受限口的事断了管理口的"
    t.rec("受限口名额满:各人是否收完、收到几个前缀", [x[:2] for x in ends])
    t.rec("一共断了几个", cut())
