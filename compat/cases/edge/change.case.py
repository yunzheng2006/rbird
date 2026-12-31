"""边缘节点变动:上游断与恢复、内部线断改道、对端强杀、服务地址增删、会话文件单个增删改、停用再重配置。每一步各视角逐条比。"""
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import lab  # noqa: E402
from common import wait_from  # noqa: E402
from edgecheck import Edge  # noqa: E402
from edgenet import ses  # noqa: E402

COVERS = ["SW-017"]
EMPTY_OK = {
    "up1 的线断:内核 3102": "这张表只有 up1 来的,线断了就该撤空",
    "一字不改": "第二项是出错的行,没有错就是空",
    "停用后重配置": "第二项是出错的行,没有错就是空",
    "异常日志": "没有异常就是空",
}
MUTATE = ("bgp_local_pref = 180;", "bgp_local_pref = 181;")


def run(t):
    e = Edge(t)
    e.converged()
    a, d = e.n["a"], e.d

    def cut(node, dev, on):
        if on:
            node.sh(["nft", f'add table netdev {dev}; add chain netdev {dev} i {{ type filter hook ingress device "{dev}" priority 0; policy drop; }}'])
        else:
            node.sh(["nft", "delete", "table", "netdev", dev])

    for x in (a, e.n["up1"]):  # 断线后内核会清掉 v6 地址,留着
        for i in ("eth0", "eth1"):
            x.sh(["sh", "-c", f"[ ! -e /proc/sys/net/ipv6/conf/{i} ] || echo 1 > /proc/sys/net/ipv6/conf/{i}/keep_addr_on_down"])
    # 上游的线断:出口表换到另一条,收到的全撤
    a.ip("link set eth1 down")
    lab.wait_until("up1 断", lambda: e.info("up1_v4") != "Established" and e.info("up1_v6") != "Established", 60)  # 多跳会话要等保持时间
    # 对端那侧也要等:它发现断线有早有晚,不等就去看它收到什么,结果取决于谁先断
    lab.wait_until("up1 那侧也断", lambda: "Established" not in e.p["up1"]("show protocols").text, 60)
    e.steady()
    e.snap("up1 的线断", False)
    a.ip("link set eth1 up")
    e.up("up1")
    e.steady()
    e.snap("up1 恢复", False)
    # 内部一条线静默断:BFD 先发现,OSPF 改走另一条,iBGP 会话不断
    k = len(d.log())
    cut(a, "tun0", True)
    cut(e.n["r1"], "tun0", True)
    lab.wait_until("OSPF 少一个邻居", lambda: d("show ospf neighbors core4").text.count("Full/") == 1 and d("show ospf neighbors core6").text.count("Full/") == 1, 20)
    e.steady()
    e.snap("内部一条线断", False)
    cut(a, "tun0", False)
    cut(e.n["r1"], "tun0", False)
    e.converged()
    for x in ("r1", "r2"):
        e.up(x)
    e.steady()
    e.snap("内部线恢复", False)
    # 服务地址增删:E1 主机路由随之出现、消失
    a.ip("addr add 198.18.83.2/32 dev svc0")
    a.ip("addr del 198.18.83.1/32 dev svc0")
    wait_from(e.p["r2"], "core4", "198.18.83.2/32")
    lab.wait_until("旧的没了", lambda: "[core4" not in e.p["r2"]("show route 198.18.83.1/32 protocol core4").text)
    e.steady()
    e.snap("服务地址换了", False)
    # 会话文件单个去掉、改、加回:只影响涉及的
    old = e.files["sessions/ext_peer.conf"]
    e.remove("sessions/ext_peer.conf")
    t.rec("去掉一个会话文件", e.configure())
    e.steady()
    e.snap("去掉 peer", False)
    e.write("sessions/ext_peer.conf", old)
    t.rec("加回会话文件", e.configure())
    e.up("peer")
    e.steady()
    e.write("sessions/ext_up2.conf", ses("up2").replace("bgp_local_pref = 170;", "bgp_local_pref = 190;"))
    t.rec("改一个会话的入方向", e.configure())
    e.steady()
    e.snap("up2 提高优先", False)
    e.write("protocols/zz-extra.conf", "protocol static extra4 { ipv4; route 198.18.80.0/24 reject; route 198.18.83.77/32 blackhole; }\n")
    t.rec("加一个静态文件", e.configure())
    e.steady()
    e.snap("多一个静态", False)
    e.write("function.conf", e.files["function.conf"].replace("if has(60, 1) then { bgp_path.prepend(ME); }", "if has(60, 1) then { bgp_path.prepend(ME); bgp_path.prepend(ME); }"))
    t.rec("改公用函数", e.configure())
    e.steady()
    e.snap("改了公用函数", False)
    t.rec("一字不改", e.configure())
    # 命令停用的,重配置后又打开
    t.cmd(d, 'disable "up2_*"')
    e.steady()
    e.snap("停用 up2", False)
    t.rec("停用后重配置", e.configure())
    e.up("up2")
    e.steady()
    e.snap("又打开", False)
    t.rec("异常日志", sorted({x.split(" ", 2)[2] for x in d.log()[k:].split("\n") if "<ERR>" in x or "<BUG>" in x}))
    time.sleep(0.1)
