"""重配置排队:上一次没做完时再来,只留最后一次,undo 取消排队的;反复增删表与改配置,内存与描述符不涨;BGP 其余必须重启的项。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head  # noqa: E402

COVERS = ["RCF-015", "RCF-016", "RCF-017", "CMD-021", "CMD-061"]
EMPTY_OK = {
    "表与内核都干净": "反复增删表之后 extra 表已被删除(show route 报错),内核表 3111 也应该空",
    "日志没有异常": "没有 ERR/BUG/WARN 是正常的,空列表表示没有异常日志行",
}
MUTATE = ("route 198.18.200.0/24 unreachable;", "route 198.18.201.0/24 unreachable;")
MANY = " ".join(f"route {20 + (i >> 16)}.{i >> 8 & 255}.{i & 255}.0/24 unreachable;" for i in range(400000))


def conf(n, big=True, table=False):
    s = head() + f"protocol static mark {{ ipv4; route 198.18.{n}.0/24 unreachable; route 198.18.200.0/24 unreachable; }}\n"
    if big:
        s += f"protocol static many {{ ipv4; {MANY} }}\n"
    if table:
        s += "ipv4 table extra;\nprotocol static ex { ipv4 { table extra; }; route 198.18.99.0/24 unreachable; }\nprotocol pipe pe { table master4; peer table extra; import none; export where proto = \"mark\"; }\nprotocol kernel ke { ipv4 { table extra; export all; }; kernel table 3111; }\n"
    return s


def run(t):
    import lab

    a = t.lab.node("a")
    d = t.dut(a, conf(1))
    lab.wait_until("装满", lambda: "400002 of" in d("show route count").text, 60)
    t.routes("开始", d("show route protocol mark").raw)
    c = d.ctl()

    def burst(w, *steps):
        """各份配置先写成不同的文件,全部命令一次发出去:第一条要清 40 万条,后面几条一定落在重配置途中。"""
        cmds = []
        for x in steps:
            if x.startswith("log "):
                f = f"n{len(cmds)}.conf"
                d.write(x, f)
                cmds.append(f'configure "{d.dir}/{f}"')
            else:
                cmds.append(x)
        c.s.sendall("".join(x + "\n" for x in cmds).encode())
        out = [f"{x} => {c.read().raw}".replace(d.dir, "<目录>") for x in cmds]
        lab.wait_until(w, lambda: d("configure status").text.startswith("Daemon is up"), 40)
        time.sleep(0.5)
        t.rec(w, "\n".join(out))
        t.routes(w + ":最后生效的", d("show route protocol mark").raw)

    burst("排队:只留最后一次", conf(2, big=False), conf(3, big=False), "configure status", conf(4, big=False), "configure status")
    d.write(conf(1))
    d("configure")
    lab.wait_until("装满", lambda: "400002 of" in d("show route count").text, 60)
    burst("undo 取消排队的", conf(5, big=False), conf(6, big=False), "configure undo", "configure status")
    d.write(conf(1))
    d("configure")
    lab.wait_until("装满", lambda: "400002 of" in d("show route count").text, 60)
    burst("途中 undo", conf(7, big=False), "configure undo", "configure status", "configure undo")
    # 反复改:表带着协议一起增删
    d.write(conf(8, big=False))
    d("configure")
    lab.wait_until("安静", lambda: d("configure status").text.startswith("Daemon is up"), 60)
    fds = lambda: len(os.listdir(f"/proc/{d.pid()}/fd"))

    def cycle(k):
        for i in range(k):
            d.write(conf(8 + i % 2, big=False, table=i % 2 == 0))
            d("configure")
            lab.wait_until("完成", lambda: d("configure status").text.startswith("Daemon is up"), 20)
        d.write(conf(8, big=False))
        d("configure")
        lab.wait_until("完成", lambda: d("configure status").text.startswith("Daemon is up"), 20)
        time.sleep(1)

    cycle(30)
    f0, m0 = fds(), d.rss_kb()
    cycle(120)
    t.rec("再改 120 次:描述符不涨", fds() <= f0)
    t.rec("再改 120 次:内存涨不到 4 MB", d.rss_kb() - m0 < 4096)
    t.rec("表与内核都干净", (d("show route table extra").raw, a.routes(3111)))
    t.rec("日志没有异常", sorted({re.sub(r"^\S+ \S+ ", "", x) for x in d.log().split("\n") if re.search(r"<(ERR|BUG|WARN)>", x) and "Running configuration differs from" not in x and "Load level" not in x}))
