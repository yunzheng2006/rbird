"""一台 ROA 服务器只发不收,还连发几万圈空刷新:占的内存有上限,另一台改了 ROA 照常生效;它肯收了以后,收到的
查询个个完整,不等重试计时器(这里是 600 秒)就重新收齐。

官方也能跑这份用例(运行器的 RBIRD 指向官方程序),只看记录;它一圈要把整张表走两遍,所以表很小。
"""
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from common import head, link  # noqa: E402

COVERS = ["RPKI-012"]
LAPS = 60_000
CONF = head(1) + """
roa4 table r4;
protocol rpki deaf { roa4 { table r4; }; remote 192.0.2.2 port 8282; retry 600; refresh 900; expire 7200; }
protocol rpki good { roa4 { table r4; }; remote 192.0.2.2 port 8283; retry 600; refresh 900; expire 7200; }
"""


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"])
    db = f"{b.dir}/db"

    def give(serial, nets):
        with open(db + ".new", "w") as f:
            json.dump({"serial": serial, "roas": [[n, 24, 64502] for n in nets], "mode": "ok"}, f)
        os.rename(db + ".new", db)

    give(1, ["203.0.113.0/24"])
    spawn = lambda *v: b.ask(op="spawn", argv=["python3", "-B", *map(str, v)], cwd="/", output=f"{b.dir}/err")
    spawn(f"{HERE}/../rtr_deaf.py", 8282, b.dir, LAPS)
    spawn(f"{HERE}/../rtr_server.py", 8283, db, 0, f"{b.dir}/log")
    # 重试间隔是 600 秒,头一次就要连得上
    lab.wait_until("两台都在监听", lambda: all(b.sh(["ss", "-Hltn", f"sport = :{p}"]).strip() for p in (8282, 8283)), 10)
    d = t.dut(a, CONF)
    table = lambda: d("show route table r4").text
    up = lambda p: "Established" in d(f"show protocols {p}").text
    lab.wait_until("都收齐", lambda: up("deaf") and up("good") and "198.51.100.0/24" in table() and "203.0.113.0/24" in table(), 20)
    before = d.rss_kb()
    mark = lambda n: open(f"{b.dir}/{n}", "w").close()
    unit = {"B": 1 / 1048576, "kB": 1 / 1024, "MB": 1, "GB": 1024}

    def held():
        """记账里这台服务器的队列占多少 MB;官方没有这条命令,返回空。"""
        m = re.search(r"Usage:\s+([\d.]+) (\S+) deaf\.roa4 queue", d("show status load").text)
        return float(m[1]) * unit[m[2]] if m else None

    mark("deaf")
    peak, t0, late, queue = before, time.monotonic(), None, []
    while not os.path.exists(f"{b.dir}/sent"):
        if late is None:
            # 正发到一半时,另一台改一条
            time.sleep(0.2)
            give(2, ["203.0.113.0/24", "203.0.114.0/24"])
            t1 = time.monotonic()
            lab.wait_until("另一台新加的", lambda: "203.0.114.0/24" in table(), 10)
            late = time.monotonic() - t1
        peak = max(peak, d.rss_kb())
        queue.append(held())
        if time.monotonic() - t0 > 120:
            raise lab.Fail("120 秒还没发完:被测不读了")
        time.sleep(0.02)
    time.sleep(1)
    peak = max(peak, d.rss_kb())
    t.rec("另一台的新 ROA 几秒内生效", late < 5)
    grew = (peak - before) / 1024
    print(f"发 {LAPS} 圈用了 {time.monotonic() - t0:.1f} 秒,常驻多了 {grew:.1f} MB,记账里它的队列最高 {max((q for q in queue if q is not None), default=None)} MB(看了 {len(queue)} 次),另一台 {late:.2f} 秒生效")
    if grew > 16:
        raise lab.Fail(f"常驻多了 {grew:.1f} MB")
    if up("deaf"):
        raise lab.Fail("还没有数据就说同步好了,用例没造出要测的情形")

    mark("hear")
    t1 = time.monotonic()
    lab.wait_until("肯收以后重新收齐", lambda: up("deaf") and "198.51.101.0/24" in table(), 30)
    print(f"肯收之后 {time.monotonic() - t1:.1f} 秒收齐")
    with open(f"{b.dir}/heard") as f:
        heard = f.read().split("\n")
    print(f"收到 {len(heard)} 个查询,最后一个 {heard[-1]!r}")
    if any(x.split()[0] not in ("1", "2") for x in heard):
        raise lab.Fail(f"收到坏报文:{heard[-3:]}")
    if len(heard) >= LAPS:
        raise lab.Fail("一个都没盖掉:没有真的堵住,测不出东西")
    t.rec("最后一个查询", heard[-1])
    t.routes("最后的表", table())
    t.rec("告警", sorted({x.split("<WARN> ")[1] for x in d.log().split("\n") if "<WARN> " in x}))
