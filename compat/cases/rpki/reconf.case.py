"""RPKI:在线改 `max version`、`min version`、`ignore max length`。能不动就不动,能重置就不重启;不重启时 ROA 一条不少。
另看版本 1 的服务器带来的三个时间(3600 / 2 / 7200):写了 `keep` 的用配置的,没写的用服务器的。"""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from common import head, link  # noqa: E402

COVERS = ["RPKI-002", "CFG-008"]
MUTATE = ("port 8300;", "port 8300; ignore max length;")
EMPTY_OK = {
    "ver0_max1:改之前的时间": "收齐后重试计时停了,显示成 ---,没有总长;另外两个时间有值",
    "ver2_max1:改之前的时间": "收齐后重试计时停了,显示成 ---,没有总长;另外两个时间有值",
    "ver2_max1_keep:改之前的时间": "收齐后重试计时停了,显示成 ---,没有总长;另外两个时间有值",
    "down_max1:改之前的时间": "收齐后重试计时停了,显示成 ---,没有总长;另外两个时间有值",
    "ver0_min1:改之前的时间": "收齐后重试计时停了,显示成 ---,没有总长;另外两个时间有值",
    "ignore_len:改之前的时间": "收齐后重试计时停了,显示成 ---,没有总长;另外两个时间有值",
    "keep_only:改之前的时间": "收齐后重试计时停了,显示成 ---,没有总长;另外两个时间有值",
    "ver0_max1:之后的时间": "收齐后重试计时停了,显示成 ---,没有总长;另外两个时间有值",
    "ver2_max1:之后的时间": "收齐后重试计时停了,显示成 ---,没有总长;另外两个时间有值",
    "ver2_max1_keep:之后的时间": "收齐后重试计时停了,显示成 ---,没有总长;另外两个时间有值",
    "ignore_len:之后的时间": "收齐后重试计时停了,显示成 ---,没有总长;另外两个时间有值",
    "keep_only:之后的时间": "收齐后重试计时停了,显示成 ---,没有总长;另外两个时间有值",
    "ver0_max1:服务器收到": "本来就在版本 0,上限改成 1 什么都不用做",
    "down_max1:服务器收到": "服务器已经杀了",
    "down_max1:改的途中最少几条": "断着时降上限,两边都重起协议、先清空",
    "ver0_min1:改的途中最少几条": "下限抬到服务器不认的版本,两边都重起协议、先清空",
}
# 名字:(服务器最高版本, 先断开服务器再改, 新加的一行)
GRID = {
    "ver0_max1": (0, False, "max version 1;"),
    "ver2_max1": (2, False, "max version 1;"),
    "ver2_max1_keep": (2, False, "max version 1; retry keep 5; refresh keep 800; expire keep 170000;"),
    "down_max1": (2, True, "max version 1;"),
    "ver0_min1": (0, False, "min version 1;"),
    "ignore_len": (1, False, "ignore max length;"),
    "keep_only": (1, False, "retry keep 5; refresh keep 800; expire keep 170000;"),
}
KEYS = list(GRID)
CONF = head(1) + "".join(f"roa4 table t{i};\n" for i in range(len(KEYS))) + "".join(
    f'protocol rpki {k} {{ roa4 {{ table t{i}; }}; remote "192.0.2.2" port {8300 + i}; retry 4; refresh 900; expire 172800; }}\n' for i, k in enumerate(KEYS))


def run(t):
    import time

    import lab
    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"])
    pid = {}
    for i, (k, (vmax, *_)) in enumerate(GRID.items()):
        with open(f"{b.dir}/db{k}", "w") as f:
            json.dump({"serial": 1, "roas": [[f"198.51.{100 + j}.0/24", 25, 64501] for j in range(20)]}, f)
        pid[k] = b.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "../rtr_server.py"), str(8300 + i), f"{b.dir}/db{k}", str(vmax), f"{b.dir}/log{k}"], cwd="/", output=f"{b.dir}/err{k}")["pid"]
    d = t.dut(a, CONF)

    def count(i):
        return int(re.search(r"(\d+) of", d(f"show route table t{i} count").text)[1])

    def timers(k):
        """三个时间的总长;剩多少看时刻,不记。"""
        x = d(f"show protocols all {k}").text
        return dict(re.findall(r"(Refresh|Retry|Expire) timer *: (?:---|\S+/)(\d*)", x))

    lab.wait_until("都收齐", lambda: all(count(i) == 20 for i in range(len(KEYS))), 30)
    for k in KEYS:
        t.rec(f"{k}:改之前的时间", timers(k))
    conf = open(d.conf_path).read()
    for i, k in enumerate(KEYS):
        _, down, line = GRID[k]
        if down:
            os.kill(pid[k], 9)
            lab.wait_until("断开", lambda: "Established" not in d(f"show protocols {k}").text, 10)
        with open(f"{b.dir}/log{k}", "w"):
            pass
        conf = conf.replace(f"port {8300 + i};", f"port {8300 + i}; {line}", 1)
        if "keep" in line:  # 后面原有的三个时间会盖掉它,去掉
            conf = conf.replace(f"{line} retry 4; refresh 900; expire 172800;", line, 1)
        d.write(conf)
        d("configure")
        low, end, seen = 20, time.monotonic() + 3, []
        while time.monotonic() < end:
            low = min(low, count(i))
            s = d(f"show protocols {k}").text.split("\n")[1].split()[3]
            if not seen or seen[-1][1] != s:
                seen.append((round(time.monotonic() - end + 3, 2), s))
        t.rec(f"{k}:改的途中最少几条", low)
        print(f"{k}:协议状态的变化(秒, 状态;只看,不比){seen}")
        with open(f"{b.dir}/log{k}") as f:
            got = f.read().split("\n")[:-1]
        # 版本被拒后官方立刻重连、rbird 隔 1 秒(有意的),次数不比,只比按次序问过什么
        print(f"{k}:服务器收到 {len(got)} 次(只看,不比)")
        t.rec(f"{k}:服务器收到", [y for j, y in enumerate(got) if j == 0 or y != got[j - 1]])
        x = d(f"show protocols all {k}").text.split("\n")
        t.rec(f"{k}:之后", [" ".join(y.split()) for y in x if "Protocol version" in y or "Status:" in y] if not (down or "min" in line) else "不比:不停重来,停在哪一步看时刻")
        if not (down or "min" in line):
            t.rec(f"{k}:之后的时间", timers(k))
        r = d(f"show route table t{i}").raw
        if not (down or "min" in line) and r.count("AS64501") != 20:
            raise lab.Fail(f"{k}:表里没查到该有的 20 条:{r[:200]}")
        t.routes(f"{k}:记录", r)
