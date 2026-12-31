"""RPKI 通道的状态:从没连上过是 DOWN,连上是 UP,断开后退到 START、记录留着;停掉再启用从头来。
主机名解析不到要写错误日志。
"""
import json
import os
import sys
import time

CASES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../../../compat/cases")
sys.path.insert(0, CASES)
from common import head, link  # noqa: E402

COVERS = ["RPKI-001", "RPKI-007"]
EMPTY_OK = {
    "停掉:live": "停掉之后没有通道那几行,官方也是",
}
MUTATE = ("192.0.2.2 port 8282", "192.0.2.2 port 8283")
CONF = head(1) + """
roa4 table r4;
protocol rpki live { roa4 { table r4; }; remote 192.0.2.2 port 8282; retry 1; refresh keep 900; expire keep 7200; }
protocol rpki dead { roa4 { table r4; }; remote 192.0.2.2; }
protocol rpki ghost { roa4 { table r4; }; remote "nope.example.net" port 8282; }
"""


def run(t):
    from lab import wait_until

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"])
    db = f"{b.dir}/db"
    with open(db, "w") as f:
        json.dump({"serial": 1, "roas": [["198.51.100.0/24", 24, 64501]], "mode": "ok"}, f)
    argv = ["python3", "-B", f"{CASES}/rtr_server.py", "8282", db, "1", f"{db}.log"]
    pid = b.ask(op="spawn", argv=argv, cwd="/", output="/dev/null")["pid"]
    d = t.dut(a, CONF)
    count = lambda: d("show route table r4 count").text.split(" ")[0]

    def show(what, *names):
        """通道段里的状态和有没有计数,以及协议自己的状态。"""
        for p in names:
            keep = ("Status:", "Channel ", "State:", "Table:", "Routes:", "Route change stats:")
            x = d(f"show protocols all {p}").raw.split("\n")
            t.rec(f"{what}:{p}", "\n".join(y for y in x if any(k in y for k in keep)))
            t.rec(f"{what}:{p} 摘要", d(f"show protocols {p}").text.split("\n")[1].split()[3])

    wait_until("连上", lambda: count() == "1", 20)
    wait_until("解析失败", lambda: "Cannot resolve" in d.log(), 20)
    show("一开始", "live", "dead", "ghost")
    os.kill(pid, 9)
    wait_until("断开", lambda: "Established" not in d("show protocols live").text, 20)
    show("断开后", "live")
    t.rec("断开后记录", count())
    d("disable live")
    wait_until("停掉后清空", lambda: count() == "0", 10)
    show("停掉", "live")
    d("enable live")
    time.sleep(0.5)
    show("服务器没了时再启用", "live")
    err = {x.split(" ", 2)[2] for x in d.log().split("\n") if "<ERR>" in x or "<BUG>" in x}
    t.rec("错误日志", "\n".join(sorted(err)))
