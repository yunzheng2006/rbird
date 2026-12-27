"""广播口:DR 选举、BDR、2-Way/Other、DR 离开后接替。"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from ospfnet import *  # noqa: E402, F403

COVERS = ["OSPF-002", "OSPF-014"]
MUTATE = ("priority 5;", "priority 0;")


def conf(n, prio):
    return head(n) + f'protocol ospf v2 o4 {{ ipv4 {{ import all; export none; }}; area 0 {{ stubnet 198.18.255.{n}/32; interface "eth0" {{ cost 7; priority {prio}; hello 1; dead 4; wait 4; retransmit 2; }}; }}; }}\n'


def run(t):
    import time

    import lab
    h = t.lab.node("h")
    h.ip("link add br0 type bridge")
    h.ip("link set br0 up")
    ds = {}
    for n in range(1, 5):
        x = t.lab.node(f"n{n}")
        h.ip(f"link add p{n} type veth peer name eth0 address 02:00:00:00:00:0{n} netns {x.p.pid}")
        h.ip(f"link set p{n} master br0 up")
        x.up("eth0", f"192.0.2.{n}/24")
        ds[n] = x
    # 先起的先当:逐个起,次序固定
    p1 = t.peer(ds[1], conf(1, 9))
    time.sleep(6)
    d = t.dut(ds[2], conf(2, 5))
    lab.wait_until("BDR", lambda: "State: Backup" in d("show ospf interface").text, 20)
    p3 = t.peer(ds[3], conf(3, 1))
    t.peer(ds[4], conf(4, 1))
    st = lambda a, b: d("show ospf neighbors").text.count(a) == b
    lab.wait_until("都 Full", lambda: st("Full/", 3), 30)
    time.sleep(6)

    def snap(w):
        t.times(w + ":接口", d("show ospf interface").raw)
        t.rec(w + ":邻居", "\n".join(sorted(t_ for t_ in __import__("norm").times(d("show ospf neighbors").raw).split("\n"))))
        t.cmd(d, "show ospf topology")
        t.cmd(d, "show route")

    snap("稳定")
    t.times("n3 看到的", "\n".join(sorted(__import__("norm").times(p3("show ospf neighbors").raw).split("\n"))))
    p1.kill()
    lab.wait_until("接替", lambda: "State: DR" in d("show ospf interface").text, 20)
    lab.wait_until("剩两个", lambda: st("Full/", 2), 20)
    time.sleep(6)
    snap("DR 没了")
