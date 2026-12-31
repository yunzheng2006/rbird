"""危急级别下同时来 100 个 `show route all`,一部分只问不收:不拒绝,内存增量有界,OSPF / BFD 不断,看状态的命令一秒内答。只跑 rbird。"""
import re
import os
import select
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "cases"))
from common import head, link  # noqa: E402

MANY = "\n".join(f"route {20 + (i >> 16)}.{i >> 8 & 255}.{i & 255}.0/24 unreachable;" for i in range(200000))
BFD = 'protocol bfd { interface "*" { min rx interval 200 ms; min tx interval 200 ms; multiplier 5; }; }\n'
OSPF = 'protocol ospf v2 o { ipv4 { import all; export none; }; area 0 { interface "eth0" { type ptp; hello 1; dead 4; bfd yes; }; }; }\n'
CONF = head() + BFD + OSPF + f"protocol static many {{ ipv4; {MANY} }}\n"
STATUS = ["show status", "show protocols", "show ospf neighbors", "show bfd sessions", "show status load", "show status kernel", "configure status"]


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"])
    # 把界线压到最低:一启动就是危急
    d = t.dut(a, CONF, files={"rbird.limits": "memory-limit = 100M\nmemory-elevated = 1%\nmemory-high = 2%\nmemory-critical = 3%\n"})
    p = t.peer(b, head(2) + "debug protocols { events };\n" + BFD + OSPF)
    lab.wait_until("邻居", lambda: "Full/" in d("show ospf neighbors").text and " Up " in d("show bfd sessions").text, 40)
    lab.wait_until("收齐", lambda: d("show route count").text.startswith("20000"), 60)
    lab.wait_until("危急", lambda: "critical" in d("show status load").text, 10)
    # 先证明这句日志抓得到,不然后面"没断过"等于没查
    assert re.search(r"changed state from .* to Full", p.log()) and re.search(r"changed state from \S+ to Up", p.log()), p.log()[-800:]
    n = len(p.log())
    base = d.rss_kb()
    cs = [d.ctl() for _ in range(100)]
    for c in cs:
        c.send("show route all")
    slow, peak = {}, base
    for _ in range(15):
        for x in STATUS:
            t0 = time.monotonic()
            r = d(x)
            assert r[-1][0] < 9000, f"{x}: {r.raw}"
            slow[x] = max(slow.get(x, 0), time.monotonic() - t0)
        peak = max(peak, d.rss_kb())
        time.sleep(0.2)
    print("最慢(秒)", {k: round(v, 2) for k, v in slow.items()}, "内存增量 MB", (peak - base) >> 10)
    assert max(slow.values()) < 1, slow
    assert peak - base < 60 << 10, f"内存多了 {(peak - base) >> 10} MB"
    # 单个前缀不排队
    t0 = time.monotonic()
    assert "20.0.5.0/24" in d("show route 20.0.5.0/24").text and time.monotonic() - t0 < 1.5
    # 收的那些都有结果,没有一个被拒绝
    # 前面的走了后面的就轮到;谁先谁后不管
    wait, rounds, end = {c.s: c for c in cs}, [], time.monotonic() + 60
    while wait and time.monotonic() < end:
        ready = select.select(list(wait), [], [], 5)[0]
        for s in ready:
            line = wait[s].line()
            assert line[:4] == "1007", line
            wait.pop(s).close()
        rounds.append(len(ready))
    print("每轮轮到几个", rounds)
    assert not wait, f"{len(wait)} 个一直没轮到"
    lab.wait_until("线程收回", lambda: len(os.listdir(f"/proc/{d.pid()}/task")) < 40, 20)
    bad = lambda k: re.findall(rf".*changed state from {k} .*", p.log()[n:])
    assert not bad("(?:Full|Up)"), bad("(?:Full|Up)")[:5]
    # 有在跑的、排队的、只问不收的,关闭照常
    cs = [d.ctl() for _ in range(40)]
    for i, c in enumerate(cs):
        c.send("show route all" if i % 2 else "show route where net.len = 25")
    time.sleep(0.3)
    t0 = time.monotonic()
    d("down")
    lab.wait_until("退出", lambda: d.pid() is None, 30)
    assert d.rc() == 0 and time.monotonic() - t0 < 15, (d.rc(), time.monotonic() - t0)
    # 上面靠"日志里没有"来判:真停了必须看得到
    lab.wait_until("真停时对端日志里看得到", lambda: bad("Full") and bad("Up"), 60)
    t.rec("一百个大查询", f"轮到 {sum(rounds)} 个;状态命令最慢 {max(slow.values()):.2f} 秒;内存多 {(peak - base) >> 10} MB;退出码 {d.rc()}")
