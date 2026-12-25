"""别的进程长时间占着全机共用的内核锁:不算过载、eBGP 不限速、控制口照常答,但内核写入落后要看得见、有告警。只跑 rbird。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "cases"))
from common import head, link  # noqa: E402

T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
nets = lambda n: " ".join(f"route {40 + (i >> 16)}.{i >> 8 & 255}.{i & 255}.0/24 unreachable;" for i in range(n))
CONF = head() + f"""protocol kernel k4 {{ ipv4 {{ export all; }}; kernel table 3100; scan time 600; }}
protocol bgp up {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; {T} ipv4 {{ import all; export none; }}; }}
"""
PEER = head(2) + f"protocol static s {{ ipv4; %s }}\nprotocol bgp d {{ local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; {T} ipv4 {{ import none; export all; }}; }}\n"
# 一次删掉几十万条,整个过程占着锁
HOG = ("print('link add hog0 type dummy'); print('link set hog0 up'); "
       "[print(f'route add {20 + (i >> 16)}.{i >> 8 & 255}.{i & 255}.0/24 dev hog0 table 3999') for i in range(700000)]")


def run(t):
    import lab

    a, b, h = t.lab.node("a"), t.lab.node("b"), t.lab.node("h")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"])
    d = t.dut(a, CONF, files={"rbird.limits": "kernel-lag-warning = 500ms\n"})
    p = t.peer(b, PEER % nets(100))
    d.wait_proto("up")
    lab.wait_until("写完", lambda: d("show status kernel wait timeout 5").code == 32, 30)
    assert "none" in re.search(r"Kernel backlog: *(.*)", d("show status load").text)[1]
    h.ask(op="spawn", argv=["sh", "-c", f'while :; do python3 -c "{HOG}" | ip -batch -; ip link del hog0; done'], cwd="/", output="/dev/null")
    oldest, slow, levels, k = 0, 0.0, set(), 100
    end = time.monotonic() + 60
    while time.monotonic() < end:
        k = 6000 if k == 100 else 100
        p.write(PEER % nets(k))
        p("configure")
        for _ in range(8):
            # 让内核线程的收件口里一直有东西:以前就是凭它排了多久误判成过载的
            d("reload out k4")
            t0 = time.monotonic()
            line = d("show status kernel").text
            load = d("show status load").text
            slow = max(slow, time.monotonic() - t0)
            m = re.search(r"k4 .*behind .*oldest (\d+) ms", line)
            oldest = max(oldest, int(m[1]) if m else 0)
            levels.add(re.search(r"CPU level: *(\w+)", load)[1])
            time.sleep(0.1)
        if oldest > 1500 and "Kernel routes are behind" in d.log():
            break
    print("最久", oldest, "ms;状态命令最慢", round(slow, 2), "秒;级别", levels)
    assert oldest > 1000, "没有占住过一秒以上,这个用例没测到东西"
    # 每次问两条命令;内核线程卡着时一条最多等半秒
    assert slow < 1.2, slow
    assert levels == {"normal"} and "Load level" not in d.log(), (levels, [x for x in d.log().split("\n") if "Load level" in x])
    assert "Kernel routes are behind" in d.log(), "落后没有告警"
    t.rec("内核写入最久落后(毫秒)、状态命令最慢(秒)、出现过的级别", (oldest, round(slow, 2), sorted(levels)))
