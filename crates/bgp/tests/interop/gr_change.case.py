"""对端平滑重启后换一套能力回来:add-path 从无到有再到无,IPv6 地址族消失再出现。
本机留下的通道必须换上新的协商结果,不再支持的地址族要关掉并清路由。

用对拍框架跑:compat/run.py crates/bgp/tests/interop/gr_change.case.py
"""

COVERS = []
MUTATE = ("add paths on;", "add paths off;")

B = "graceful restart on; graceful restart time 30; connect delay time 1; connect retry time 1; error wait time 1, 2;"
HEAD = """
log "log" all;
router id 192.0.2.{n};
debug protocols {{ states, events, packets }};
protocol device {{}}
"""


def statics(name, a4, a6):
    """同一批前缀来自两个静态协议,这样每个前缀有两条路径。"""
    out = ""
    for k in (1, 2):
        r4 = " ".join(f"route {x} unreachable;" for x in a4)
        r6 = " ".join(f"route {x} unreachable;" for x in a6)
        out += f"protocol static {name}4{k} {{ ipv4 {{ preference {200 - k}; import filter {{ bgp_med = {k}; accept; }}; }}; {r4} }}\n"
        out += f"protocol static {name}6{k} {{ ipv6 {{ preference {200 - k}; import filter {{ bgp_med = {k}; accept; }}; }}; {r6} }}\n"
    return out


# MED 只有出方向过滤器刚设过的才发给外部邻居,所以在这里再设一遍
OUT = "filter { if source != RTS_STATIC then reject; bgp_med = bgp_med; accept; }"
DUT = HEAD.format(n=1) + statics("own", ["10.1.0.0/24", "10.1.1.0/24"], ["2001:db8:a::/48"]) + f"""
protocol bgp up {{ local 192.0.2.1 as 64501; neighbor 192.0.2.2 as 64500; {B}
  ipv4 {{ import all; export {OUT}; add paths on; }};
  ipv6 {{ import all; export {OUT}; next hop address 2001:db8::1; extended next hop on; }}; }}
"""


def peer(addpath, v6, n):
    nets = [f"198.51.{100 + i}.0/24" for i in range(n)]
    c6 = f"ipv6 {{ import all; export {OUT}; next hop address 2001:db8::2; extended next hop on; }};" if v6 else ""
    return HEAD.format(n=2) + statics("s", nets, ["2001:db8:b::/48", "2001:db8:c::/48"][: 2 if n > 2 else 1]) + f"""
protocol bgp dut {{ local 192.0.2.2 as 64500; neighbor 192.0.2.1 as 64501; {B}
  ipv4 {{ import all; export {OUT}; add paths {"on" if addpath else "off"}; }};
  {c6} }}
"""


def table(d, proto):
    """每条路由的前缀和 MED,逐条列出。"""
    out, net = [], ""
    for x in d(f"show route all protocol {proto}").text.splitlines():
        w = x.split()
        if f"[{proto} " in x:
            net = w[0] if not x.startswith(" ") else net
        elif w and w[0] == "BGP.med:":
            out.append(f"{net} med {w[1]}")
    return "\n".join(sorted(out))


def channels(d, proto):
    """各通道的名字、状态和协商出的 add-path。"""
    keep, out = ("Channel ", "State:", "ADD-PATH", "RX:", "TX:", "AF announced:"), []
    for x in d(f"show protocols all {proto}").text.splitlines():
        if any(x.strip().startswith(k) for k in keep):
            out.append(x.strip())
    return "\n".join(out)


def run(t):
    from lab import wait_until

    a, b = t.lab.node("a"), t.lab.node("b")
    t.lab.link(a, b, "eth0", "eth0", ["192.0.2.1/30", "2001:db8::1/64"], ["192.0.2.2/30", "2001:db8::2/64"])
    d = t.dut(a, DUT)
    p = t.peer(b, peer(False, True, 4), args=["-R"])

    def settled(name, mine, theirs):
        wait_until(f"{name}:本机 {mine} 条、对端 {theirs} 条",
                   lambda: (len(table(d, "up").split("\n")), len(table(p, "dut").split("\n"))) == (mine, theirs))
        t.rec(f"{name}:本机收到", table(d, "up"))
        t.rec(f"{name}:对端收到", table(p, "dut"))
        t.rec(f"{name}:通道", channels(d, "up"))

    def again(conf):
        """对端猝死,换配置回来。中途确认本机确实在等它,而且路由还留着。"""
        before = table(d, "up")
        p.kill()
        wait_until("对端没了", lambda: p.pid() is None)
        wait_until("进入等待", lambda: "Established" not in d("show protocols up").text)
        t.rec("等待期间路由没少", table(d, "up") == before)
        p.write(conf)
        p.start()
        d.wait_proto("up")

    settled("起初没有 add-path", 4 + 2, 2 + 1)
    again(peer(True, True, 3))
    settled("回来后有 add-path", 3 * 2 + 2, 2 * 2 + 1)
    again(peer(False, True, 3))
    settled("add-path 又没了", 3 + 2, 2 + 1)
    again(peer(True, False, 2))
    settled("IPv6 没了", 2 * 2, 2 * 2)
    again(peer(True, True, 3))
    settled("IPv6 回来了", 3 * 2 + 2, 2 * 2 + 1)
