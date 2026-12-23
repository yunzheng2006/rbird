"""对端平滑重启:kill -9 后带着更少的路由回来。旧路由先留着,重连后两边都清掉,双方都发 End-of-RIB。"""

COVERS = []
MUTATE = ("import all;", "import where net.len = 25;")

B = "graceful restart on; graceful restart time 30; connect delay time 1; connect retry time 1; error wait time 1, 2;"
HEAD = """
log "log" all;
router id 192.0.2.{n};
debug protocols {{ states, events, packets }};
protocol device {{}}
"""
DUT = HEAD.format(n=1) + f"""
protocol static own {{ ipv4; route 10.1.0.0/24 unreachable; route 10.1.1.0/24 unreachable; }}
protocol bgp up {{ local 192.0.2.1 as 64501; neighbor 192.0.2.2 as 64500; {B}
  ipv4 {{ import all; export where proto = "own"; }}; }}
"""


def peer(routes):
    r = " ".join(f"route {x} unreachable;" for x in routes)
    return HEAD.format(n=2) + f"""
protocol static s {{ ipv4; {r} }}
protocol bgp dut {{ local 192.0.2.2 as 64500; neighbor 192.0.2.1 as 64501; {B}
  ipv4 {{ import all; export where proto = "s"; }}; }}
"""


def nets(d, proto):
    return "\n".join(sorted(x.split()[0] for x in d(f"show route protocol {proto}").text.splitlines() if f"[{proto} " in x))


def run(t):
    from lab import wait_until

    a, b = t.lab.node("a"), t.lab.node("b")
    t.lab.link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"])
    d = t.dut(a, DUT)
    p = t.peer(b, peer(["198.51.100.0/24", "198.51.101.0/24", "198.51.102.0/24"]), args=["-R"])
    wait_until("收全", lambda: len(nets(d, "up").split()) == 3 and len(nets(p, "dut").split()) == 2)

    # 被测这边在对端不在的时候撤一条、加一条
    p.kill()
    wait_until("对端没了", lambda: p.pid() is None)
    wait_until("进入等待", lambda: "Established" not in d("show protocols up").text)
    t.rec("等待期间旧路由还在", nets(d, "up"))
    d.write(DUT.replace("10.1.1.0/24", "10.1.2.0/24"))
    d("configure")
    p.write(peer(["198.51.100.0/24", "198.51.103.0/24"]))
    n = len(d.log())
    p.start()
    d.wait_proto("up")
    wait_until("旧的清掉", lambda: "198.51.102.0/24" not in nets(d, "up"))
    wait_until("新的到了", lambda: "198.51.103.0/24" in nets(d, "up"))
    wait_until("对端收到变化", lambda: "10.1.2.0/24" in nets(p, "dut"))
    t.rec("重连后:本机", nets(d, "up"))
    t.rec("重连后:对端", nets(p, "dut"))
    later = d.log()[n:]
    t.rec("End-of-RIB", ["Sending END-OF-RIB" in later, "Got END-OF-RIB" in later, "Got END-OF-RIB" in p.log()])
    t.rec("状态", d("show protocols up").text.split()[-1])
