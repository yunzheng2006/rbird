"""查询在别的线程里跑时不能变的几件事:一个连接里连发的命令按次序答;翻大表时别的连接照常答。
客户端只问不收、有查询时关闭,见 `queryflood`(官方那时迟迟不退出,没法对比)。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "cases"))
from common import head  # noqa: E402

MUTATE = ("198.51.100.0/24 unreachable", "198.51.100.0/25 unreachable")
MANY = "\n".join(f"route {20 + (i >> 16)}.{i >> 8 & 255}.{i & 255}.0/24 unreachable;" for i in range(300000))
CONF = head() + f"""ipv4 table big;
protocol static many {{ ipv4 {{ table big; }}; {MANY} }}
protocol static s1 {{ ipv4; route 198.51.100.0/24 unreachable; }}
"""


EMPTY_OK = {
    "别的连接": "前一项是应答码,0 是答成功",
    "都答完": "记的是应答码,0 是答成功",
}


def run(t):
    import lab

    a = t.lab.node("a")
    d = t.dut(a, CONF)
    lab.wait_until("收齐", lambda: "300000 of" in d("show route table big count").text, 60)
    # 一次写进去好几条:慢的在前面,后面的不能插到它前头
    c = d.ctl()
    cmds = ["show route table big where net = 198.51.100.0/24", "show status", "show route 198.51.100.0/24",
            "show route table big count", "show protocols s1", "show route nonsense", "show route table big 20.0.5.0/24", "show symbols table"]
    c.s.sendall(("\n".join(cmds) + "\n").encode())
    clean = lambda x: re.sub(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(\.\d+)?", "时刻", x)
    for x in cmds:
        r = c.read()
        ls = [y for y in clean(r.raw).split("\n") if "erver time" not in y and "Hostname" not in y]
        if x == "show status" and t.impl == "rbird":
            # 自己的版本多报一行,是有意的;只去掉这一行,而且必须正好一行
            own = [y for y in ls if re.fullmatch(r"1000 rbird \d+\.\d+\.\d+ \(\w+\)", y)]
            assert len(own) == 1, ls
            ls.remove(own[0])
        # 名字之间的先后不比,末行仍须在最后
        t.rec(f"连发:{x}", "\n".join(sorted(ls[:-1]) + ls[-1:] if "symbols" in x else ls))
    # 几个要翻完整张表的
    scan = [d.ctl() for _ in range(20)]
    for x in scan:
        x.send("show route table big where net.len = 25")
    time.sleep(0.3)
    t.rec("别的连接", [d("show protocols s1").code, clean(d("show route 198.51.100.0/24").text)])
    t.rec("都答完", [x.read().code for x in scan])
