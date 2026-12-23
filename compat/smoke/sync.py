"""应答之后马上查询,看到的必须是新结果。反复来回,抓"查询越过还没做完的改动"。"""

COVERS = []
MUTATE = ("203.0.113.0/24", "203.0.112.0/24")
CONF = """
log "log" all;
router id 192.0.2.1;
ipv4 table t2;
protocol device {}
protocol static s { ipv4; route 198.51.100.0/24 unreachable; %s }
protocol pipe p { table master4; peer table t2; import none; export all; }
"""


def run(t):
    d = t.dut(t.lab.node("a"), CONF % "route 203.0.113.0/24 unreachable;")
    seen = set()
    for i in range(40):
        d.write(CONF % ("route 203.0.113.0/24 unreachable;" if i % 2 else ""))
        d("configure")
        seen.add((i % 2, d("show route 203.0.113.0/24").code, d("show route table t2 203.0.113.0/24").code))
        d("disable s")
        off = d("show route count").text
        d("enable s")
        seen.add(("停", off.split("\n")[0], d("show route 198.51.100.0/24").code))
    t.rec("看到的", "\n".join(sorted(map(str, seen))))
