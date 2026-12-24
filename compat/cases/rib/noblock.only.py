"""百万级路由表下的更新、撤销、遍历不阻塞控制口、OSPF、BFD。

用 20 万条路由(共用场 VM 能在 600 秒内完成):灌表途中和灌完后,反复敲 CLI 命令,验证不用等很久;
OSPF 邻居和 BFD 会话全程没断过。
"""
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

# 与 RIB-008 有关,但还不算覆盖:只测了 20 万条,要求是百万级。补齐后再写回编号
COVERS = []
N = 200000
DUT = head() + """
protocol bfd { interface "*" { min rx interval 200 ms; min tx interval 200 ms; multiplier 5; }; }
protocol ospf v2 igp { ipv4 { import all; export none; }; area 0 {
  stubnet 198.18.255.1/32 { cost 1; };
  interface "o0" { type ptp; cost 10; bfd yes; };
}; }
protocol bgp full { local 192.0.2.5 as 64500; neighbor 192.0.2.6 as 64501; hold time 240;
  ipv4 { import filter { if net.len > 24 || bgp_path ~ [= * 64500 * =] then reject; accept; }; export none; }; }
"""


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "o0", "o0", ["198.18.0.1/30"], ["198.18.0.2/30"], 1)
    link(a, b, "eth0", "eth0", ["192.0.2.5/30"], ["192.0.2.6/30"], 2)

    d = t.dut(a, DUT)
    # OSPF 对端
    ospf = t.peer(b, head(2) + """
protocol bfd { interface "*" { min rx interval 200 ms; min tx interval 200 ms; multiplier 5; }; }
protocol ospf v2 igp { ipv4 { import all; export none; }; area 0 {
  stubnet 198.18.255.2/32 { cost 1; };
  interface "o0" { type ptp; cost 10; bfd yes; };
}; }
""")
    lab.wait_until("OSPF 邻居", lambda: "Full" in d("show ospf neighbors").text, 30)
    lab.wait_until("BFD 会话", lambda: "Up" in d("show bfd sessions").text, 10)

    # 起 BGP 灌表端
    inject = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../load/inject.py")
    state_file = f"{b.dir}/inject"
    b.ask(op="spawn", argv=["python3", "-B", inject, "192.0.2.6", "64501", "192.0.2.5", str(N), state_file],
          cwd="/", output=f"{b.dir}/inject.err")

    # 灌表途中不断敲 CLI 命令:每个应该在几秒内回来
    slow, total = 0, 0
    deadline = time.monotonic() + 300  # 最多等 5 分钟灌完
    while time.monotonic() < deadline:
        t0 = time.monotonic()
        r = d("show route count")
        dt = time.monotonic() - t0
        total += 1
        if dt > 3:
            slow += 1
        cnt = int(re.search(r"(\d+) of", r.text)[1]) if re.search(r"(\d+) of", r.text) else 0
        if cnt >= N:
            break
        time.sleep(2)

    t.rec("灌表期间 CLI:总次数", total)
    t.rec("灌表期间 CLI:超过 3 秒的次数", slow)
    assert slow <= total * 0.1, f"灌表途中有 {slow}/{total} 次 CLI 超过 3 秒"

    # 灌完后:OSPF 和 BFD 必须还在
    ospf_ok = "Full" in d("show ospf neighbors").text
    bfd_ok = "Up" in d("show bfd sessions").text
    t.rec("灌完后 OSPF 邻居在", ospf_ok)
    t.rec("灌完后 BFD 会话在", bfd_ok)
    assert ospf_ok, "OSPF 邻居掉了"
    assert bfd_ok, "BFD 会话掉了"

    # 灌完后路由总数
    r = d("show route count")
    t.rec("灌完后路由总数", r.text.split("\n")[0])

    # 对端日志里没有 OSPF 离开 Full、BFD 离开 Up
    olog = ospf.log()
    ospf_cuts = len(re.findall(r"Full -> ", olog))
    bfd_cuts = len(re.findall(r"Up -> ", olog))
    t.rec("对端看到 OSPF 离开 Full 的次数", ospf_cuts)
    t.rec("对端看到 BFD 离开 Up 的次数", bfd_cuts)
    assert ospf_cuts == 0, f"OSPF 断了 {ospf_cuts} 次"
    assert bfd_cuts == 0, f"BFD 断了 {bfd_cuts} 次"

    # 灌完后做一次整表遍历:过程中其他命令能回来
    c = d.ctl()
    c.send("show route")
    time.sleep(0.5)
    t0 = time.monotonic()
    r = d("show status")
    dt = time.monotonic() - t0
    t.rec("整表遍历途中 show status 用时", f"{dt:.3f}s")
    c.close()
    assert dt < 3, f"整表遍历途中另一条命令等了 {dt:.1f} 秒"
