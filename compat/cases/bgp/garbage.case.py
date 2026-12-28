"""对端发乱码、超长报文、半个报文后停住:只断这一条会话,别的会话、进程不受影响。"""
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402
from rawbgp import msg  # noqa: E402

EMPTY_OK = {
    "没建立就停住(半个头):日志": "还没收满一个报文头,没有可记的",
}
COVERS = ["EXC-007", "OVL-015"]
MUTATE = ("hold time 6;", "hold time 60;")
T = "connect delay time 1; connect retry time 1; error wait time 1, 1;"
DUT = head() + f"""protocol static s1 {{ ipv4; route 203.0.113.0/24 unreachable; }}
protocol bgp bad {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; passive; hold time 6; {T} ipv4 {{ import all; export none; }}; }}
protocol bgp good {{ local 192.0.2.1 as 64500; neighbor 192.0.2.3 as 64502; hold time 9; {T} ipv4 {{ import all; export where proto = "s1"; }}; }}
"""
PEER = head(3) + f"""debug protocols {{ states }};
protocol static s {{ ipv4; route 198.51.100.0/24 unreachable; }}
protocol bgp x {{ local 192.0.2.3 as 64502; neighbor 192.0.2.1 as 64500; hold time 9; {T} ipv4 {{ import all; export where proto = "s"; }}; }}
"""
M = "ff" * 16
OK = "40010100" + "40020602010000fbf5" + "400304c0000202"
UP = lambda body: msg(2, bytes.fromhex(body)).hex()
# 名字: (会话建立前就发, 报文)
BAD = {
    "没建立就发乱码": (True, "16030100" * 40),
    "没建立就停住(半个头)": (True, M[:20]),
    "标记不对": (False, "00" * 16 + "001304"),
    "长度小于 19": (False, M + "001204"),
    "长度 65535": (False, M + "ffff02"),
    "长度 4097": (False, M + "100102" + "00" * 4078),
    "未知类型": (False, M + "001309"),
    "KEEPALIVE 带内容": (False, M + "00140400"),
    "属性总长超出报文": (False, UP("0000" + "ffff" + OK)),
    "撤销总长超出报文": (False, UP("ffff" + "0000")),
    "前缀长度 33": (False, UP("0000" + f"{len(OK) // 2:04x}" + OK + "21c0000201")),
    "前缀少字节": (False, UP("0000" + f"{len(OK) // 2:04x}" + OK + "18c633")),
    "全是 ff": (False, "ff" * 4096),
    "说 4000 字节只给一半": (False, M + "0fa002" + "0000" + "00" * 1000),
}


def run(t):
    import lab

    a, b, c = (t.lab.node(x) for x in "abc")
    link(a, b, "eth0", "eth0", ["192.0.2.1/31"], ["192.0.2.2/24"], 1)
    link(a, c, "eth1", "eth0", [], ["192.0.2.3/24"], 2)
    a.ip("route add 192.0.2.2/32 dev eth0 src 192.0.2.1")
    a.ip("route add 192.0.2.3/32 dev eth1 src 192.0.2.1")
    d = t.dut(a, DUT.replace("neighbor", "multihop; neighbor"))
    p = t.peer(c, PEER.replace("neighbor", "multihop; neighbor"))
    d.wait_proto("good")
    lab.wait_until("路由", lambda: "198.51.100.0" in d("show route").text and "203.0.113.0" in p("show route").text)
    pid, mark = d.pid(), len(p.log())
    raw = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../rawbgp.py")
    for k, (name, (early, data)) in enumerate(BAD.items()):
        n = len(d.log())
        s = [{"as": 64501, "id": "192.0.2.2", "hold": 6}, ["connect"]]
        s += [] if early else [["open", "010400010001" + "41040000fbf5"], ["ka"], ["recv", 1]]
        s += [["send", data], ["recv", 12 if "停住" not in name else 4], ["close"]]
        with open(f"{b.dir}/s{k}.json", "w") as f:
            json.dump(s, f)
        r = b.run(["python3", "-B", raw, "192.0.2.2", "192.0.2.1", f"{b.dir}/s{k}.json", f"{b.dir}/o{k}"], timeout=60)
        with open(f"{b.dir}/o{k}") as f:
            t.rec(name + ":对端看到", f.read() + r["err"])
        time.sleep(0.3)
        t.rec(name + ":日志", "\n".join(re.sub(r"^\S+ \S+ ", "", x) for x in d.log()[n:].split("\n") if re.search("<(WARN|ERR|RMT|BUG)>", x)))
        lab.wait_until("可以再连", lambda: "Passive" in d("show protocols bad").text or "Active" in d("show protocols bad").text, 20)
        time.sleep(1.2)
    t.rec("进程没换", d.pid() == pid)
    cuts = lambda: re.findall(r"State changed to (?:stop|down|start)", p.log()[mark:])
    t.rec("另一条会话没断过", not cuts())
    t.routes("最后的路由", d("show route all").raw)
    # 上面靠"日志里没有"来判:真断了必须看得到
    d.kill()
    lab.wait_until("真断了日志里看得到", cuts, 30)
