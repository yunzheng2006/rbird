"""show route 边走边让出,客户端断开后立即停止遍历:有很多路由时,不必等整张表遍历完才能回应另一条命令;
客户端中途断开后 CPU 回落,不继续白跑完整张表。"""
import os
import re
import socket
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head  # noqa: E402

COVERS = ["RIB-009"]
# 不需要百万条:五万条足以让 show route all 跑到需要让出的程度
N = 50000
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

    # 二、客户端中途断开后 CPU 回落
    time.sleep(1)
    cpu0 = d.cpu_seconds()
    c = d.ctl()
    c.send("show route all")
    # 收一小部分
    c.s.settimeout(5)
    c.s.recv(8192)
    time.sleep(0.3)
    # 粗暴断开:不读完,直接关套接字
    c.s.close()
    time.sleep(2)
    cpu1 = d.cpu_seconds()
    # 再等一会儿:如果遍历还在跑,CPU 会继续涨
    time.sleep(3)
    cpu2 = d.cpu_seconds()
    # 断开后这 3 秒里不应该还在消耗大量 CPU
    idle_cpu = cpu2 - cpu1
    t.rec("断开后 3 秒的 CPU 增量", f"{'通过' if idle_cpu < 0.5 else '超标'}")
    # 允许少量后台活动(device scan 等)
    assert idle_cpu < 0.5, f"断开后 CPU 还涨了 {idle_cpu:.2f}s:遍历没有停"

    # 三、路由表完整:前缀数正确(用 show route count 确认,不再逐行读全表)
    cnt_text = d("show route count").text
    m = re.search(r"(\d+) of", cnt_text)
    nets = int(m[1]) if m else 0
    t.rec("完整读完的前缀数", f"{'通过' if nets == N else f'错误:{nets}'}")
    assert nets == N, f"前缀数不对:{nets} != {N}"
