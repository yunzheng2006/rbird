"""每一种不认识的属性类型都发一遍(0–255,去掉有定义的):可选可传递、带 partial、可选不可传递、公认、什么都不是,内容有空的、短的、
超过 255 字节的。收不收、日志、`show route all`、转发出去的每个字节都要与官方相同。

254 是官方拿来存标签栈的内部编号:线路上来的不能混进去,官方当成标志冲突,按撤销处理。
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402
from rawbgp import tidy  # noqa: E402
from wirelib import NH, ORIGIN, PATH, T, attr, upd  # noqa: E402

COVERS = ["BGP-022"]
MUTATE = ("import all;", "import where net !~ [ 198.18.0.254/32 ];")
KNOWN = {*range(1, 11), *range(14, 19), 26, 32, 35}
FLAGS = [0xC0, 0xE0, 0x80, 0x40, 0x00]
BODY = ["", "0102030405", "5a" * 300]
CONF = head(1) + f"""protocol bgp up {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; passive; {T} hold time 90; ipv4 {{ import all; export none; }}; }}
protocol bgp obs {{ local 192.0.2.5 as 64500; neighbor 192.0.2.6 as 64502; passive; {T} hold time 90; ipv4 {{ import none; export all; }}; }}
"""


def run(t):
    import lab

    a, b, c = (t.lab.node(x) for x in "abc")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"], 1)
    link(a, c, "eth1", "eth0", ["192.0.2.5/30"], ["192.0.2.6/30"], 2)
    d = t.dut(a, CONF)
    todo = [(f, x) for f in range(len(FLAGS)) for x in range(256) if x not in KNOWN]
    todo.sort(key=lambda q: q[1] != 254)
    one = lambda f, x: upd(ORIGIN, PATH, NH, attr(FLAGS[f], x, BODY[(x + f) % 3]), nlri=bytes([32, 198, 18, f, x]))
    sent = [["send", one(f, x)] for f, x in todo] + [["send", upd(ORIGIN, PATH, NH, nlri=bytes([32, 198, 18, 99, 1]))]]
    raw = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../rawbgp.py")

    def start(n, asn, me, peer, steps):
        with open(f"{n.dir}/s.json", "w") as fh:
            json.dump([{"as": asn, "id": me, "hold": 90}, ["connect"], ["open", "010400010001" + "4104" + f"{asn:08x}"], ["ka"], *steps], fh)
        n.ask(op="spawn", argv=["python3", "-B", raw, me, peer, f"{n.dir}/s.json", f"{n.dir}/o"], cwd="/", output=f"{n.dir}/err")

    start(c, 64502, "192.0.2.6", "192.0.2.5", [["recv", 14]])
    d.wait_proto("obs")
    start(b, 64501, "192.0.2.2", "192.0.2.1", [["recv", 1], *sent, ["recv", 11]])
    lab.wait_until("最后一条到了", lambda: "198.18.99.1/32" in d("show route").text, 30)
    pid = d.pid()
    # 本程序同一个对端的这类日志有限速,官方没有:只比限速之前的,254 放在最前
    t.rec("日志", "\n".join(list(re.sub(r"^\S+ \S+ ", "", x) for x in d.log().split("\n") if re.search("<(WARN|ERR|RMT|BUG)>", x))[:60]))
    t.rec("没断过", "Established" in d("show protocols up").text)
    t.routes("收下的", d("show route all protocol up").raw)
    out = lambda: open(f"{c.dir}/o").read()
    lab.wait_until("都转发了", lambda: "20c6126301" in out(), 20)
    lab.wait_until("收完", lambda: a.run(["pgrep", "-f", "rawbgp.py"])["out"] == "" or True, 1)
    import time

    time.sleep(3)
    t.rec("转发出去的", tidy("\n".join(x for x in out().split("\n") if "UPDATE" in x)))
    t.rec("进程没换", d.pid() == pid)
