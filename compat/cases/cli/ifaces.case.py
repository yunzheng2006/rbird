"""`show interfaces`、`show interfaces summary` 与官方逐字相同:停着的口、没地址的口、同口多个地址、对端地址、整段点对点、主次与作用域,以及途中增删改。

上层拿它判断地址去留,多报一条或漏报一条都会出错,所以每一步都比整份输出,并先看该有的在不在、不该有的没了没有。
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head  # noqa: E402

COVERS = ["CMD-042"]
CONF = head() + "protocol direct d1 { ipv4; ipv6; }\n"


def run(t):
    import lab

    a = t.lab.node("a")
    for i, n in enumerate(("up0", "down0", "bare0", "ptp0"), 1):
        a.ip(f"link add {n} address 02:00:00:00:01:{i:02x} type dummy")
    # 同口多个地址:同网段的次要地址、另一网段、/32、不同作用域、v6 两个
    a.up("up0", "192.0.2.1/24", "192.0.2.2/24", "198.51.100.1/25", "203.0.113.7/32", "2001:db8::1/64", "2001:db8:1::1/128")
    a.ip("addr add 198.18.1.1/24 dev up0 scope link")
    a.up("bare0")
    a.up("ptp0")
    a.ip("addr add 198.18.9.1 peer 198.18.9.2/32 dev ptp0")
    a.ip("addr add 198.18.10.1 peer 198.18.10.0/24 dev ptp0")
    a.ip("addr add 2001:db8:9::1 peer 2001:db8:9::2/128 dev ptp0 nodad")
    # 停着的口:v4 地址还在,v6 的停的时候会没
    a.ip("addr add 198.18.2.1/24 dev down0")
    d = t.dut(a, CONF)

    def snap(what, there=(), gone=()):
        text = lambda: d("show interfaces").text
        lab.wait_until(what, lambda: not [x for x in there if x not in text()] and not [x for x in gone if x in text()], 15, 0.3)
        for c in ("show interfaces", "show interfaces summary"):
            t.rec(f"{what}:{c}", d(c).raw)

    snap("开始", ("up0 up", "down0 down", "bare0 up", "ptp0 up", "192.0.2.1/24", "192.0.2.2/24", "198.51.100.1/25", "203.0.113.7/32", "198.18.1.1/24", "198.18.9.1", "198.18.2.1/24", "2001:db8:1::1", "2001:db8:9::1"))
    a.ip("link set down0 up")
    snap("停着的起来", ("down0 up",), ("down0 down",))
    a.ip("link set up0 down")
    snap("起着的停下", ("up0 down",), ("up0 up",))
    a.ip("link set up0 up")
    snap("又起来", ("up0 up",), ("up0 down",))
    # 删主要地址:同网段的次要地址跟着没,或者升上来,看内核设置;两边同一个内核,照比
    a.ip("addr del 192.0.2.1/24 dev up0")
    snap("删主要地址", ("198.51.100.1/25",), ("192.0.2.1/24",))
    a.ip("addr del 198.51.100.1/25 dev up0")
    a.ip("addr add 198.51.100.9/25 dev up0")
    snap("换一个地址", ("198.51.100.9/25",), ("198.51.100.1/25",))
    a.ip("addr del 198.18.9.1 peer 198.18.9.2/32 dev ptp0")
    snap("删对端地址", ("198.18.10.1",), ("198.18.9.",))
    a.ip("link del bare0")
    snap("删接口", ("ptp0 up",), ("bare0",))
