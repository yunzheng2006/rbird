"""拿一族的前缀去查另一族的 ROA 表,答的永远是"未知",表里有没有东西、对不对得上都一样;查自己那一族的照常。

rbird 靠这一点决定不等另一族的表(RPKI-013),所以和官方比,不只看源码。
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head  # noqa: E402

COVERS = ["RPKI-013"]
MUTATE = ("route 0.0.0.0/0 max 32 as 64999;", "route 0.0.0.0/0 max 32 as 64501;")
NETS = ("10.1.0.0/24", "10.2.0.0/24", "2001:db8:1::/48", "2001:db8:2::/48")
# 两张表都盖住一切前缀,AS 对不上:族对的必是"无效",族不对的要是"未知"
DUT = head(1) + """
roa4 table r4;
roa6 table r6;
roa4 table none4;
roa6 table none6;
protocol static s4 { roa4 { table r4; }; route 0.0.0.0/0 max 32 as 64999; route 10.2.0.0/24 max 24 as 64501; }
protocol static s6 { roa6 { table r6; }; route ::/0 max 128 as 64999; route 2001:db8:2::/48 max 48 as 64501; }
"""


def run(t):
    import lab

    d = t.dut(t.lab.node("a"), DUT)
    lab.wait_until("ROA 进表", lambda: "2001:db8:2::" in d("show route table r6").text and "10.2.0.0" in d("show route table r4").text, 10)
    for n in NETS:
        for tab in ("r4", "r6", "none4", "none6"):
            for asn in (64501, 0):
                for want in ("ROA_UNKNOWN", "ROA_VALID", "ROA_INVALID"):
                    t.rec(f"roa_check({tab}, {n}, {asn}) = {want}", d(f"eval roa_check({tab}, {n}, {asn}) = {want}").text)
