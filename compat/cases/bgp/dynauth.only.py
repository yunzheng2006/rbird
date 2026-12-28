"""动态邻居带密码:原协议停用以后,它生成的会话仍然只收带密码的连接。官方这时会删掉内核里的密钥,所以不与它对照。"""
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

COVERS = []
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
# 被测方不主动连出去看不出来的事:它自己连出去带着密码,对端没有密码也建不起来
DUT = head(1) + f"""
protocol bgp rs {{ local 192.0.2.1 as 64500; neighbor range 192.0.2.0/28 external; dynamic name "rs"; password "k1"; authentication md5; {T} ipv4 {{ import all; export none; }}; }}
protocol bgp open {{ local 192.0.2.1 as 64500; neighbor 192.0.2.100 as 64100; passive; {T} ipv4 {{ import all; export none; }}; }}
"""


def peer(pw):
    one = lambda k, p: f"protocol bgp p{k} {{ local 192.0.2.{k} as {64500 + k}; neighbor 192.0.2.1 as 64500; {p} {T} ipv4 {{ import all; export all; }}; }}\n"
    return head(2) + one(2, pw) + one(3, 'password "k1"; authentication md5;')


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/24"], ["192.0.2.2/24", "192.0.2.3/24"])
    good = 'password "k1"; authentication md5;'
    d, p = t.dut(a, DUT), t.peer(b, peer(good))
    lab.wait_until("两个都生成", lambda: d("show protocols").text.count("Established") == 2, 30)
    d("disable rs")
    lab.wait_until("原协议停了", lambda: " down " in d("show protocols rs").text)
    up = lambda: d("show protocols").text.count("Established")
    t.rec("停用原协议后,已生成的会话", f"还有 {up()} 条建立着")
    if up() != 2:
        raise AssertionError("停用原协议不该影响已经生成的会话")

    def port():
        """不带密码能不能连上监听口。监听口还在:别的会话也用它。"""
        r = b.run(["python3", "-c", "import socket\ns=socket.socket(); s.settimeout(3); s.bind(('192.0.2.2',0)); s.connect(('192.0.2.1',179)); print('open')"], timeout=10)
        return "open" in r["out"]

    def swap(pw):
        p.write(peer(pw))
        p("configure")
        lab.wait_until("换完", lambda: "Daemon is up" in p("show status").text)

    swap("")
    lab.wait_until("断开", lambda: d("show protocols").text.count("Established") == 1)
    opened = port()
    t.rec("停用后不带密码连监听口", "连上了" if opened else "连不上")
    if opened:
        raise AssertionError("原协议停用后,不带密码也连上了")
    time.sleep(8)
    t.rec("换成不带密码的 8 秒后", f"建立着 {up()} 条,只剩另一个")
    if d("show protocols").text.count("Established") != 1:
        raise AssertionError("不带密码的对端建立了会话:\n" + d("show protocols").raw)
    swap(good)
    lab.wait_until("带密码的回来", lambda: d("show protocols").text.count("Established") == 2, 40)
    t.rec("换回带密码的", f"建立着 {up()} 条")
