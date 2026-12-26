"""启动时 ROA 与路由同时来,ROA 的来源发了一半就卡住:已经收到的照样管用,路由照样收完,会话不因此断,
也不因此请对端重发。之后 ROA 整个换过也不发刷新请求(没有配 import table)。保持时间取最短的 3 秒。

写了 `rpki reload off`:不写的话,ROA 首次收齐时 rbird 会在本机重判一次(RPKI-013,见 `recheck.only.py`),已经拒掉的会
自己回来,与官方不同。官方加不加这句,结果一样。"""
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from common import head, link  # noqa: E402

COVERS = ["RPKI-005", "RPKI-011"]
MUTATE = ("if roa_check(r4, net, bgp_path.last) = ROA_INVALID then reject;", "")
# 没出错、没请重发就该是 0;能不能数出来,由最后手工重载那一次证明
EMPTY_OK = {
    "ROA 来源卡住 12 秒:对端看到的": "没出错、没请重发就该是 0",
    "ROA 整个换过:对端看到的": "没出错、没请重发就该是 0",
    "手工重载:对端看到的": "出错该是 0;请求重发这次不是 0",
}
N, ROAS = 2000, 3000
nth = lambda k: f"10.{k >> 8}.{k & 255}.0/24"

DUT = head(1) + """
roa4 table r4;
protocol rpki rtr { roa4 { table r4; }; remote "192.0.2.2" port 8282; retry 600; refresh 900; expire 7200; }
filter imp { if roa_check(r4, net, bgp_path.last) = ROA_INVALID then reject; accept; }
protocol bgp up { local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; hold time 3; error wait time 1, 2; connect retry time 1; connect delay time 1; ipv4 { import filter imp; export none; rpki reload off; }; }
"""
PEER = head(2) + "protocol static s { ipv4;\n" + "".join(f"  route {nth(k)} unreachable;\n" for k in range(N)) + """}
protocol bgp d { debug { packets, events, states }; local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; hold time 3; error wait time 1, 2; connect retry time 1; connect delay time 1; ipv4 { import none; export all; }; }
"""


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"])
    db = f"{b.dir}/db"

    def give(serial, bad, mode):
        """每 7 条里有一条来源不对;不合格的那几条排在最后。"""
        v = [[nth(k), 24, 64501] for k in range(ROAS) if k % 7 or not bad] + [[nth(k), 24, 65000] for k in range(ROAS) if bad and k % 7 == 0]
        with open(db + ".new", "w") as f:
            json.dump({"serial": serial, "roas": v, "mode": mode}, f)
        os.rename(db + ".new", db)

    give(1, True, "short")
    b.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "../rtr_server.py"), "8282", db, "2", f"{b.dir}/log"], cwd="/", output=f"{b.dir}/err")
    # 重试间隔是 600 秒(短了会把卡住的会话断掉重来),所以头一次就要连得上:先等它开始监听,版本也不必降
    lab.wait_until("ROA 来源开始监听", lambda: b.sh(["ss", "-Hltn", "sport = :8282"]).strip(), 10)
    d = t.dut(a, DUT)
    lab.wait_until("ROA 收到一半卡住", lambda: f" {ROAS} networks in table r4" in d("show route table r4 count").text, 30)
    p = t.peer(b, PEER)
    left = N - len(range(0, N, 7))
    lab.wait_until("路由收完", lambda: d("show route protocol up count").text.startswith(f"{left} of"), 30)
    # 保持时间的四倍:停读、忘了发保活都会在这里断
    time.sleep(12)

    def state(what):
        t.routes(f"{what}:收下的", d("show route protocol up").raw)
        t.rec(f"{what}:通道", re.findall(r"^\s+(?:Routes|Import updates):.*$", d("show protocols all up").text, re.M))
        log = p.log()
        t.rec(f"{what}:对端看到的", {"建立": log.count("BGP session established"), "请求重发": log.count("Got ROUTE-REFRESH"), "出错": log.count("<RMT>") + log.count("Error:")})
        if "BGP session established" not in log:
            raise AssertionError("对端日志里没有建立会话,数不出东西")

    state("ROA 来源卡住 12 秒")
    # 全改对:已经拒掉的不会自己回来。首次同步没完时不理会"有更新"的通知,所以重启协议来换
    give(2, False, "ok")
    d("restart rtr")
    good = len([k for k in range(ROAS) if k % 7]) + len(range(0, ROAS, 7))
    lab.wait_until("ROA 换过", lambda: (x := d("show route table r4").text).count("AS64501") >= good and "AS65000" not in x, 30)
    time.sleep(6)
    state("ROA 整个换过")
    # 手工要一次:上面的 0 是真没发,不是数不出来
    d("reload in up")
    lab.wait_until("重发收完", lambda: d("show route protocol up count").text.startswith(f"{N} of"), 30)
    state("手工重载")
