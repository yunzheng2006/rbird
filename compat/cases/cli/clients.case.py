"""控制口的多个客户端:大查询不挡别人;客户端半途消失;客户端一直不读;粘在一起与拆开发的命令。"""
import os
import socket
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head  # noqa: E402

EMPTY_OK = {
    "大查询本身完整": "后一个是应答编号,0 就是正常结束;前一个是 20 万条全到",
}
COVERS = ["CMD-007", "CMD-008", "CMD-009"]
N = 200000
MUTATE = ("20.0.0.0/24 unreachable", "20.0.0.0/25 unreachable")
CONF = head() + "protocol static s1 { ipv4;\n" + "\n".join(f"route {20 + (i >> 16)}.{i >> 8 & 255}.{i & 255}.0/24 unreachable;" for i in range(N)) + "\n}\n"


def run(t):
    import lab

    d = t.dut(t.lab.node("a"), CONF)
    lab.wait_until("装入", lambda: f"{N} of {N}" in d("show route count").text, 30)
    t.cmd(d, "show route count")
    t.cmd(d, "show route 20.0.0.0/24")
    # 不读输出的客户端:发了大查询之后放着
    stuck = []
    for _ in range(5):
        s = socket.socket(socket.AF_UNIX)
        s.connect(d.node.path(d.sock))
        s.sendall(b"show route all\n")
        stuck.append(s)
    time.sleep(1)
    rss = d.rss_kb()
    slow = 0
    for _ in range(20):
        t0 = time.monotonic()
        assert d("show status").code == 13
        slow = max(slow, time.monotonic() - t0)
        time.sleep(0.05)
    t.rec("有人不读时,别的客户端 1 秒内得到应答", slow < 1)
    time.sleep(2)
    t.rec("不读的客户端不让内存一直涨(两秒内不超过 8 MB)", d.rss_kb() - rss < 8192)
    # 半途消失:资源要收回
    fds = lambda: len(os.listdir(f"/proc/{d.pid()}/fd"))
    full = fds()
    for s in stuck:
        s.close()
    lab.wait_until("描述符收回", lambda: fds() == full - 5, 10)
    cpu = d.cpu_seconds()
    time.sleep(2)
    t.rec("客户端都走了之后不再占 CPU", d.cpu_seconds() - cpu < 0.2)
    # 大查询进行中,别的客户端照常
    c = d.ctl()
    c.send("show route")
    t0 = time.monotonic()
    ok = d("show protocols").code == 0
    t.rec("大查询进行中,别的客户端 1 秒内得到应答", ok and time.monotonic() - t0 < 1)
    r = c.read()
    t.rec("大查询本身完整", (len([1 for x in r if "unreachable" in x[1]]), r.code))
    # 一次发来几条命令;一条命令分几次发来
    c.s.sendall(b"show symbols s1\nshow protocols s1\nshow route 20.0.0.0/24\n")
    t.times("粘在一起的三条", "\n--\n".join(c.read().raw for _ in range(3)))
    for x in (b"show ro", b"ute 20.0", b".0.0/24", b"\n"):
        c.s.sendall(x)
        time.sleep(0.1)
    t.times("拆开发来的一条", c.read().raw)
    # 超长的一行、空行、不可见字符
    for name, x in (("空行", b"\n"), ("只有空格", b"   \n"), ("超长", b"show route " + b"x" * 5000 + b"\n"), ("不可见字符", b"show \x01\n"), ("非 ASCII", "show 路由\n".encode())):
        k = d.ctl()
        k.s.settimeout(3)
        k.s.sendall(x)
        try:
            r = k.read()
            # 已接受的差异(docs/modules/daemon.md):一行太长时 bird 直接断开,rbird 答 9000
            t.rec(name, "拒绝" if name == "超长" and r.code == 9000 else r.raw)
        except TimeoutError:
            t.rec(name, "没有应答")
        except (OSError, EOFError, lab.Fail) as e:
            t.rec(name, "拒绝" if name == "超长" else f"连接断开({type(e).__name__})")
        k.close()
    t.rec("之后仍正常", d("show status").code)
