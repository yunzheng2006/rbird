"""BFD 单跳会话的源地址:接口上有两个地址,会话用的是第二个。

发包时给了出接口却没给源地址,内核会改用接口的主地址,对端找不到会话,两边都起不来。
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "cases"))
from common import head, link  # noqa: E402

MUTATE = ("local 192.0.2.5", "local 192.0.2.1")
IF = 'interface "eth0" { min rx interval 200 ms; min tx interval 200 ms; multiplier 5; };'
DUT = head(1) + f'protocol bfd bf {{ {IF} neighbor 192.0.2.2 dev "eth0" local 192.0.2.5; }}\n'
PEER = head(2) + f'protocol bfd bf {{ {IF} neighbor 192.0.2.5 dev "eth0" local 192.0.2.2; }}\n'


def run(t):
    from lab import wait_until

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/29", "192.0.2.5/29"], ["192.0.2.2/29"])
    d, p = t.dut(a, DUT), t.peer(b, PEER)
    up = lambda x: " Up " in x("show bfd sessions").text
    wait_until("两边都建立", lambda: up(d) and up(p), 20)
    t.times("被测", d("show bfd sessions").raw)
    t.times("对端", p("show bfd sessions").raw)
