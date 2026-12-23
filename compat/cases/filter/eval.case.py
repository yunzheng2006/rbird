"""过滤器运算:用 eval 直接求值,一行一个,逐条比较。"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import exits, head  # noqa: E402, F401

COVERS = ["CMD-051", "FLT-005", "FLT-006", "FLT-007", "FLT-008", "FLT-009", "FLT-010", "FLT-022", "FLT-023", "FLT-024", "FLT-030", "CFG-009"]
MUTATE = ("198.51.96.0/19{24,28}", "198.51.96.0/19{25,28}")

CONF = head() + """
define N = 64500;
define SET4 = [ 198.51.96.0/19{24,28}, 203.0.113.0/24, 192.0.2.0/24+, 10.0.0.0/8-, 0.0.0.0/32{32,32} ];
define SET6 = [ 2001:db8::/32{32,48}, 2001:db8:f::/48+, ::/128{128,128} ];
function boom(int x) -> bool { return 1 / x = 1; }
"""
NETS = ["198.51.96.0/19", "198.51.100.0/23", "198.51.100.0/24", "198.51.100.0/28", "198.51.100.0/29", "203.0.113.0/24", "203.0.113.0/25",
        "192.0.2.0/24", "192.0.2.128/32", "192.0.0.0/22", "10.0.0.0/8", "8.0.0.0/7", "0.0.0.0/0", "0.0.0.0/32"]
NETS6 = ["2001:db8::/32", "2001:db8::/31", "2001:db8:1::/48", "2001:db8:1::/49", "2001:db8:f::1/128", "::/0", "::/128"]
EXPR = [f"{n} ~ SET4" for n in NETS] + [f"{n} ~ SET6" for n in NETS6] + [
    "2001:db8::/32 ~ SET4", "198.51.100.0/24 ~ SET6", "0.0.0.0/0 = ::/0", "192.0.2.1 ~ SET4", "198.51.100.0/24.len", "198.51.100.0/24.type",
    "198.51.100.0/24.ip", "true || boom(0)", "false && boom(0)", "boom(0)", "! true || true", "1 + 2 * 3 - 4", "5 - 7", "1 < 2", "2 <= 1", "1 != 1",
    "+empty+", "+empty+.len", "+empty+.first", "+empty+.last", "+empty+.last_nonaggregated", "prepend(+empty+, N)", "prepend(prepend(+empty+, 4200000000), 0)",
    "prepend(prepend(+empty+, 2), 1) ~ [= * 1 * =]", "prepend(prepend(+empty+, 2), 1) ~ [= 2 * =]", "prepend(prepend(+empty+, 65000), 1) ~ [= * 64512..65534 * =]",
    "prepend(prepend(+empty+, 2), 1).len", "prepend(prepend(+empty+, 2), 1).first", "prepend(prepend(+empty+, 2), 1).last", "+empty+ ~ [= * =]", "+empty+ ~ [= * 1 * =]",
    "add(-empty-, (1, 2))", "add(add(-empty-, (1, 2)), (1, 2))", "delete(add(add(-empty-, (1, 2)), (3, 4)), [(1, *)])", "delete(add(-empty-, (0, 5)), [(0, *), (7, *)])",
    "(1, 2) ~ add(-empty-, (1, 2))", "add(-empty-, (1, 2)) ~ [(1, *)]", "delete(add(-empty-, (1, 2)), [(*, *)])",
    "add(add(---empty---, (N, 6, 201)), (N, 6, 205))", "delete(add(add(---empty---, (N, 6, 201)), (N, 6, 205)), [(N, 6, 201..204), (N, 12, *)])",
    "delete(add(---empty---, (N, 6, 201)), [(0..64499, *, *)])", "delete(add(---empty---, (1, 6, 201)), [(0..64499, *, *)])", "add(---empty---, (N, 1, 7)) ~ [(N, 1, *)]",
    '"island4_1" ~ "island*"', '"xisland" ~ "island*"', "RTS_OSPF ~ [ RTS_OSPF, RTS_OSPF_IA ]", "RTS_BGP ~ [ RTS_OSPF, RTS_OSPF_IA ]", "RTS_BGP = RTD_UNICAST", "NET_IP4", "ROA_INVALID"]


def run(t):
    d = t.dut(t.lab.node("a"), CONF)
    t.rec("逐条", "\n".join(f"{e}  =>  {d('eval ' + e).raw}" for e in EXPR))
