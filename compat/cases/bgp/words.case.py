"""会话的每种状态各摆出一条停在那里的会话,看 `show protocols` 与 `show protocols all` 的字样;还有各种没连上、被断开的说法。"""
import json
import os
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from common import head, link, settle  # noqa: E402

COVERS = ["BGP-014", "BGP-029", "BGP-030"]
MUTATE = ("connect delay time 100;", "connect delay time 1;")
CAPS = "010400010001" + "4104" + struct.pack("!I", 64501).hex()
# 名字 → (邻居末位, 选项, 对端的剧本;没有剧本就是没人应)
FAST = "connect delay time 1; connect retry time 100;"
OPEN, STAY = ["open", CAPS], ["wait", 60]
SES = {
    "idle": (2, "passive; error wait time 100, 100;", [["connect"], ["open", CAPS[:-8] + "0000ffff"], ["recv", 1], ["close"]]),
    "connecting": (3, FAST, None),  # 对端的防火墙把 SYN 丢掉
    "act": (4, "connect delay time 100;", None),
    "sent": (5, FAST, [["listen"], STAY]),
    "confirm": (6, FAST, [["listen"], OPEN, STAY]),
    "est": (7, FAST, [["listen"], OPEN, ["ka"], STAY]),
    "closing": (8, FAST, [["listen"], OPEN, ["ka"], STAY]),  # 对端不读:发送缓冲塞满后停掉,断开通知送不出去
    "off": (9, "disabled;", None),
    "waiting": (10, "passive;", None),
    "refused": (11, FAST, None),
    "nobody": (99, FAST, None),
    "told": (12, "passive;", [["connect"], OPEN, ["ka"], ["wait", 1], ["send", (b"\xff" * 16 + struct.pack("!HBBB", 21, 3, 6, 2)).hex()], ["wait", 1], ["close"]]),
}
STEADY = ("closing", "idle", "connecting", "act", "sent", "confirm", "est", "off", "waiting", "told")  # closing 只停得住 10 秒,先看


def run(t):
    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/24"], [f"192.0.2.{k}/24" for k in range(2, 13)])
    b.sh(["sh", "-c", "nft add table inet x; nft 'add chain inet x i { type filter hook input priority 0; }'; nft add rule inet x i ip daddr 192.0.2.3 tcp dport 179 drop"])
    for n, (k, _, steps) in SES.items():
        if steps:
            f = f"{b.dir}/{n}"
            with open(f, "w") as fh:
                json.dump([{"as": 65535 if n == "idle" else 64501, "id": f"192.0.2.{k}", "hold": 90}, *steps], fh)
            b.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "../rawbgp.py"), f"192.0.2.{k}", "192.0.2.1", f, f + ".out"], cwd="/", output=f + ".err")
    big = " ".join(f"route {30 + (i >> 16)}.{i >> 8 & 255}.{i & 255}.0/24 unreachable {{ bgp_path.prepend({i + 1}); }};" for i in range(60000))
    d = t.dut(a, head(1) + f"protocol static big {{ ipv4; {big} }}\n" + "".join(f"protocol bgp {n} {{ local 192.0.2.1 as 64500; neighbor 192.0.2.{k} as 64501; {opt} ipv4 {{ import all; export {'all' if n == 'closing' else 'none'}; }}; }}\n" for n, (k, opt, _) in SES.items()))
    line = lambda n: d(f"show protocols {n}").text.split("\n")[1].split()
    settle("est 建立", lambda: "Established" in line("est"), 15)
    settle("closing 建立", lambda: "Established" in line("closing"), 15)
    settle("told 收到断开通知", lambda: "Received:" in line("told"), 15)
    settle("idle 出过错", lambda: "Error:" in line("idle"), 15)
    settle("refused", lambda: "refused" in line("refused"), 15)
    settle("nobody", lambda: "host" in line("nobody"), 15)
    time.sleep(3)
    d("disable closing")
    time.sleep(0.5)
    for n in STEADY:
        x = line(n)
        t.rec(f"{n}:show protocols", [x[3], *x[6:]])
        t.rec(f"{n}:show protocols all", [y.strip() for y in d(f"show protocols all {n}").text.split("\n") if "BGP state" in y or "Last error" in y])
    # 一直在重连,状态在变,只看后面的说法
    for n in ("refused", "nobody"):
        t.rec(f"{n}:说法", line(n)[7:])
