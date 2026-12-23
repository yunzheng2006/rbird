"""边缘节点从没有 RPKI 服务器改成有:原来全是 UNKNOWN;加上之后已收的路由不变,新收与重载的按 ROA 判;服务器断开不影响。"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import lab  # noqa: E402
from edgecheck import Edge  # noqa: E402
from edgenet import EXT, INT, ROAS, ROV, RPKI  # noqa: E402

COVERS = ["SW-012"]
MUTATE = ("rov() = ROA_INVALID then reject;", "rov() = ROA_VALID then reject;")


def run(t):
    e = Edge(t, rpki=False)
    e.converged()
    d = e.d
    e.snap("没有 RPKI", False)

    def again(only=""):
        """逐个重载,让先后固定:一次全部重载时谁先到没有定数。"""
        for x in (*INT, *EXT):
            if x.startswith(only):
                for v in (4, 6):
                    d(f"reload in {x}_v{v}")
                    e.steady(1)

    e.write("rov.conf", ROV % RPKI)
    t.rec("加上 RPKI", e.configure())
    lab.wait_until("ROA 到齐", lambda: "4 of 4" in d("show route table r4 count").text and "2 of 2" in d("show route table r6 count").text, 30)
    e.steady()
    e.snap("加上之后,没有重载", False)
    again()
    e.steady()
    e.snap("重载之后", False)
    e.roas(2, ROAS + [["198.18.137.0/24", 24, 64999]])
    lab.wait_until("新的 ROA", lambda: "5 of 5" in d("show route table r4 count").text, 30)
    again("up")
    e.steady()
    e.snap("ROA 又变、重载上游", False)
    e.write("rov.conf", ROV % "")
    t.rec("去掉 RPKI", e.configure())
    e.steady()
    again()
    e.steady()
    e.snap("去掉并重载", False)
