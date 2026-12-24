"""show route 边走边让出,客户端断开后立即停止遍历:有很多路由时,不必等整张表遍历完才能回应另一条命令;
客户端中途断开后 CPU 回落,不继续白跑完整张表。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head  # noqa: E402

COVERS = ["RIB-009"]
# 完整读一遍要有零点几秒 CPU,才分得出断开后停没停
N = 300000
MUTATE = ("preference 90;", "preference 91;")
MANY = "\n".join(f"route {20 + (i >> 16)}.{i >> 8 & 255}.{i & 255}.0/24 unreachable;" for i in range(N))
DUT = head() + f"protocol static many {{ ipv4 {{ preference 90; }}; {MANY} }}\n"


def run(t):
    import lab

    a = t.lab.node("a")
    d = t.dut(a, DUT)
    lab.wait_until("收齐", lambda: d("show route count").text.startswith(str(N)), 60)

    # 一、show route 途中执行另一条命令:不用等整张表跑完
    c = d.ctl()
    c.send("show route all")
    # 只收一点点就不再收
    c.s.settimeout(5)
    got = c.s.recv(8192)
    assert got, "什么也没收到"
    # 在同一连接还没读完时,另开一个连接敲命令:应该很快回来
    t0 = time.monotonic()
    r = d("show status")
    dt = time.monotonic() - t0
    t.rec("有人在遍历时另一条命令的用时", f"{'通过' if dt < 2 else '超时'}")
    assert dt < 2, f"另一条命令等了 {dt:.1f} 秒"
    c.close()

    # 二、客户端中途断开后停止遍历:从敲命令算到断开后 3 秒,总 CPU 要远少于完整读完一遍。
    # 不能只看断开几秒之后的增量:白跑完一张表用不了那么久,那样量不出来
    time.sleep(3)
    c0 = d.cpu_seconds()
    d("show route all")
    full = d.cpu_seconds() - c0
    assert full >= 0.2, f"完整读一遍只用 {full:.2f} 秒 CPU,太少,比不出停没停"
    time.sleep(3)
    c0 = d.cpu_seconds()
    c = d.ctl()
    c.send("show route all")
    c.s.settimeout(5)
    c.s.recv(8192)
    c.s.close()
    time.sleep(3)
    cut = d.cpu_seconds() - c0
    print(f"完整读完 {full:.2f} 秒 CPU,中途断开 {cut:.2f} 秒")
    t.rec("中途断开后停止遍历", cut < full / 3)
    assert cut < full / 3, f"断开后没有停:用了 {cut:.2f} 秒 CPU,完整读完是 {full:.2f} 秒"

    # 三、路由表完整:前缀数正确(用 show route count 确认,不再逐行读全表)
    cnt_text = d("show route count").text
    m = re.search(r"(\d+) of", cnt_text)
    nets = int(m[1]) if m else 0
    t.rec("完整读完的前缀数", f"{'通过' if nets == N else f'错误:{nets}'}")
    assert nets == N, f"前缀数不对:{nets} != {N}"
    # 路由内容也比:--mutate 改的优先级靠这一项比出来
    t.cmd(d, "show route for 20.0.7.0/24 all")
