"""三家来源不同的全表同时在时逐条相同:每个前缀的全部路由(含落选的)及全部属性。

共用场版:三路各 2 万条(合计约 4 万条不重复 + 1 万条重叠),
用不同的 AS 路径、MED、团体模拟三个上游;断开一路后再比、接回后再比。
MUTATE:改 s2 的本地偏好,让某些前缀的选路反转,验证不同最优结果也对得上。
三个对端各在自己的网络命名空间(避免 bird 端口 179 冲突),各一条 /30 链路。
"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

# 与 RIB-022 有关,但还不算覆盖:缺真实全表、v4 和 v6、1 与 4 分片、内存倍数、改坏一条落选路由的反证。补齐后再写回编号
COVERS = []
N_UNIQUE = 10000
N_SHARED = 10000
MUTATE = ("preference 100;", "preference 200;")
CONF = head(1) + """
protocol bgp s0 { local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64510; hold time 240;
  ipv4 { import all; export none; }; }
protocol bgp s1 { local 192.0.2.5 as 64500; neighbor 192.0.2.6 as 64511; hold time 240;
  ipv4 { import all; export none; }; }
protocol bgp s2 { local 192.0.2.9 as 64500; neighbor 192.0.2.10 as 64512; hold time 240;
  ipv4 { preference 100; import all; export none; }; }
"""
PEERS = [
    (64510, "192.0.2.2", "192.0.2.1"),
    (64511, "192.0.2.6", "192.0.2.5"),
    (64512, "192.0.2.10", "192.0.2.9"),
]


def pfx(base, k):
    return f"{base}.{k >> 8}.{k & 255}.0/24"


def peer_conf(i, asn, local, remote, unique_base, shared_base, med):
    routes = []
    for k in range(N_UNIQUE):
        routes.append(f"route {pfx(unique_base, k)} unreachable {{ bgp_med = {med}; bgp_community.add(({asn}, {k % 100})); }};")
    for k in range(N_SHARED):
        routes.append(f"route {pfx(shared_base, k)} unreachable {{ bgp_med = {med + k % 10}; bgp_community.add(({asn}, {200 + k % 50})); }};")
    return head(i + 10) + f"""
protocol static s {{ ipv4; {"".join(routes)} }}
protocol bgp b {{ local {local} as {asn}; neighbor {remote} as 64500; hold time 240;
  connect delay time 1; ipv4 {{ import none; export where proto = "s"; }}; }}
"""


def run(t):
    import lab

    a = t.lab.node("a")
    bs = [t.lab.node(f"b{i}") for i in range(3)]
    link(a, bs[0], "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"], 1)
    link(a, bs[1], "eth1", "eth0", ["192.0.2.5/30"], ["192.0.2.6/30"], 2)
    link(a, bs[2], "eth2", "eth0", ["192.0.2.9/30"], ["192.0.2.10/30"], 3)

    d = t.dut(a, CONF)
    for i, (asn, local, remote) in enumerate(PEERS):
        ubase = 20 + i * 10
        med = [100, 200, 50][i]
        t.peer(bs[i], peer_conf(i, asn, local, remote, ubase, 50, med))

    for i in range(3):
        d.wait_proto(f"s{i}")

    expect_nets = N_UNIQUE * 3 + N_SHARED
    lab.wait_until("三路灌满", lambda: int(re.search(r"(\d+) of", d("show route count").text)[1]) >= expect_nets, 180)
    time.sleep(3)

    # 用 t.cmd() 记录:框架会标准化路由输出并自动比较 bird 和 rbird
    t.cmd(d, "show route count")
    t.cmd(d, "show route all protocol s0")
    t.cmd(d, "show route all protocol s1")
    t.cmd(d, "show route all protocol s2")
    # 也查共享前缀里的选路(应该有多条路由的前缀)
    t.cmd(d, f"show route all {pfx(50, 0)}")

    # 断开 s1
    d("disable s1")
    time.sleep(5)
    t.cmd(d, "show route count")
    t.cmd(d, "show route all protocol s1")  # 应该是空的
    # 共享前缀的选路变了:少了 s1 那一条
    t.cmd(d, f"show route all {pfx(50, 0)}")
    t.rec("断 s1 后 s1 路由数", d("show route protocol s1 count").text.split()[0])

    # 接回 s1
    d("enable s1")
    lab.wait_until("s1 重连", lambda: "Established" in d("show protocols s1").text, 60)
    lab.wait_until("路由数恢复", lambda: int(re.search(r"(\d+) of", d("show route count").text)[1]) >= expect_nets, 180)
    time.sleep(3)
    t.cmd(d, "show route count")
    t.cmd(d, "show route all protocol s0")
    t.cmd(d, "show route all protocol s1")
    t.cmd(d, "show route all protocol s2")
    t.cmd(d, f"show route all {pfx(50, 0)}")
