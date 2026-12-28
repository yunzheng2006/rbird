"""加密认证 + 本机平滑重启,v2、v3。重启的是 rbird,对面是官方:重启后的序号必须接着增,否则官方当成重放一直丢,
邻接到时限也回不来。官方自己重启时 v3 的序号从 1 重新数(源码里标着没做),过不了这一场,所以只跑 rbird。"""
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402
from ospfnet import KERN, full  # noqa: E402

COVERS = ["OSPF-022", "OSPF-024"]
INST = ("core4", "core6")
LO = {4: "198.18.255.{}/32", 6: "2001:db8:ffff::{}/128"}
AUTH = 'authentication cryptographic; password "abc" { id 7; algorithm hmac sha256; };'


def conf(n):
    out = head(n) + "graceful restart wait 60;\ndebug protocols { states, events };\n"
    out += KERN.replace("kernel table 3100;", "kernel table 3100; graceful restart yes;") if n == 1 else KERN
    gr = "graceful restart yes; graceful restart time 60;" if n == 1 else ""
    for v in (4, 6):
        out += f"protocol ospf v{v // 2} core{v} {{ {gr} ipv{v} {{ import all; export none; }}; area 0 {{ stubnet {LO[v].format(n)}; interface \"eth0\" {{ type ptp; cost 10; hello 1; dead 4; {AUTH} }}; }}; }}\n"
    return out


def run(t):
    import lab
    import routemon

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30", "2001:db8:1::1/64"], ["192.0.2.2/30", "2001:db8:1::2/64"], 1)
    for i, x in ((1, a), (2, b)):
        x.up("lo", *(LO[v].format(i) for v in (4, 6)))
    pb, d = t.peer(b, conf(2)), t.dut(a, conf(1))
    wait = lambda w, s: lab.wait_until(w, lambda: all(full(x, i, 1) for x in (d, pb) for i in INST), s, 0.2)
    wait("都到 Full", 60)
    # 先攒一阵序号:重启后从头数的话,这时已经比邻居记着的小
    time.sleep(15)
    was = {x: x.routes(3100) for x in (a, b)}
    mons = [routemon.Mon(x) for x in (a, b)]
    mark, t0 = len(pb.log()), time.time()
    d("graceful restart")
    lab.wait_until("退出", lambda: d.pid() is None, 20)
    time.sleep(8)
    d.args = ["-R"]
    d.start()
    lab.wait_until("恢复完", lambda: "recovery in progress" not in d("show status").text, 40, 0.1)
    print(f"停下后 {time.time() - t0:.1f} 秒恢复完")
    wait("又都到 Full", 20)
    time.sleep(5)
    for x, m in zip((a, b), mons):
        gone = m.stop().gone(table=3100, since=t0)
        if gone or x.routes(3100) != was[x]:
            raise AssertionError(f"{x.name} 的路由动过:{gone}")
    log = pb.log()[mark:]
    if "Authentication failed" in log or "lower sequence" in log:
        raise AssertionError("官方那头拒收过:\n" + "\n".join(x for x in log.split("\n") if "uthentication" in x or "lower seq" in x)[:800])
    said = d.log()
    if said.count("Graceful restart finished") != 2:
        raise AssertionError("两个实例都该说恢复完:\n" + "\n".join(x for x in said.split("\n") if "raceful" in x))
    t.rec("加密认证下重启,两头路由全程没动,官方没拒收过", True)
