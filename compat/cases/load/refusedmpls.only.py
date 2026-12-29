"""与 `refused.only` 同样的压力和判据,每个 BGP 协议多配一个 `mpls` 通道、每条路由都分标签:`mpls` 通道不归会话管,限制收路由时
不能选它,否则没有人答复,之后一直等它,别的通道也放不开。只跑 rbird。"""
import importlib.util
import os

HERE = os.path.dirname(os.path.abspath(__file__))
COVERS = ["OVL-011", "OVL-012", "M6-mpls-channel-label-policy"]
EMPTY_OK = {"off 缺的、补齐的、没法确认的": "没打开拒收,本来就一条不缺;打开的那一遍(on)同样的三项都不空,证明抓得到"}


def run(t):
    sp = importlib.util.spec_from_file_location("refusedcase", os.path.join(HERE, "refused.only.py"))
    m = importlib.util.module_from_spec(sp)
    sp.loader.exec_module(m)
    plain = m.dut

    def dut():
        s = plain().replace("import all; export none; };", "import filter { mpls_policy = MPLS_POLICY_PREFIX; accept; }; export none; }; mpls { domain md; label range r; label policy prefix; };")
        assert s.count("mpls { domain md") == 4, s
        return s.replace("protocol device", "mpls domain md { label range r { start 10000; length 100000; }; };\nmpls table mt;\nprotocol device", 1)

    m.dut = dut
    phase = m.phase

    def checked(t, oom, tag, refuse):
        phase(t, oom, tag, refuse)

    m.phase = checked
    m.run(t)
