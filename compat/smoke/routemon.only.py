"""旁听内核路由的公用程序(`compat/harness/routemon.py`)自己靠不靠得住:一次增删几万条一条不漏;缓冲故意开小时
必须判无效,不能悄悄少数;跟不上时报得出落后多少;换掉、多下一跳、metric 不同、IPv6、接口关掉都推得对。不跑路由程序。"""
import signal
import subprocess
import time

COVERS = []
N = 50000


def run(t):
    import routemon

    a = t.lab.node("a")
    a.dummy("d0", "192.0.2.1/24", "2001:db8::1/64")
    a.dummy("d1", "198.51.100.1/24")
    net = lambda i: f"{20 + (i >> 16)}.{i >> 8 & 255}.{i & 255}.0/24"

    def ip(lines, v6=False):
        subprocess.run(["nsenter", "-t", str(a.p.pid), "-n", "ip", "-6" if v6 else "-4", "-batch", "-"], input="\n".join(lines) + "\n", text=True, check=True)

    every = range(N)
    ip([f"route add {net(i)} via 192.0.2.2 table 3100" for i in every])
    # 什么都没发生
    r = routemon.Mon(a).stop()
    assert not r.events and len(r.before) == len(r.after) >= N, len(r.events)
    # 全删全加;整张表一条命令清掉
    m = routemon.Mon(a)
    ip([f"route del {net(i)} table 3100" for i in every])
    mid = m.mark()
    ip([f"route add {net(i)} via 192.0.2.3 table 3100" for i in every])
    ip(["route flush table 3100"])
    ip([f"route add {net(i)} via 192.0.2.3 table 3100" for i in every])
    r = m.stop()
    want = {net(i) for i in every}
    g = r.gone(table=3100)
    assert set(g) == want and set(g.values()) == {2}, (len(g), sum(g.values()))
    assert len(r.gone(table=3100, until=mid)) == N and sum(r.gone(table=3100, since=mid).values()) == N
    # 整张表一条命令清掉是最快的;跟得上才拿得准用时
    assert r.late() < 0.5, f"落后 {r.late():.2f} 秒"
    # 自己没轮上跑:这期间的都记晚了,要报出来。短到 0.08 秒的也要报,判用时的线是 0.05
    for k, stop in enumerate((0.6, 0.08, 0.08, 0.08)):
        m = routemon.Mon(a)
        time.sleep(0.05)
        m.p.send_signal(signal.SIGSTOP)
        ip([f"route add 203.0.113.{k}/32 via 192.0.2.2 table 3102"])
        time.sleep(stop)
        m.p.send_signal(signal.SIGCONT)
        time.sleep(0.2)
        late = m.stop().late()
        assert max(0.05, stop - 0.02) < late < stop + 1, f"停了 {stop} 秒,只报 {late:.3f} 秒"
    # 闲着、少量变动时不虚报
    m = routemon.Mon(a, tight=0.05)
    for k in range(20):
        ip([f"route add 203.0.113.{100 + k}/32 via 192.0.2.2 table 3102"])
        time.sleep(0.03)
    m.stop()
    worst, first, last = r.short(want, 3100)
    assert worst == N and first < mid < last, (worst, first, mid, last)
    assert r.short(want, 3101)[0] == N and r.short([net(0)], 3100, since=time.time())[0] == 0
    # 缓冲太小:必须说这次不算
    m = routemon.Mon(a, buf=4096)
    ip([f"route replace {net(i)} via 192.0.2.4 table 3100" for i in every])
    try:
        m.stop()
    except routemon.Invalid as e:
        print("缓冲太小时:", e)
    else:
        raise AssertionError("丢了通知却没有判无效")
    # 换掉不算删;metric 不同的是两条;多下一跳
    m = routemon.Mon(a)
    ip([f"route replace {net(0)} via 192.0.2.5 table 3100", f"route add {net(0)} via 192.0.2.6 table 3100 metric 7", f"route del {net(0)} table 3100 metric 0",
        f"route replace {net(1)} table 3100 nexthop via 192.0.2.5 nexthop via 198.51.100.5", f"route replace blackhole {net(2)} table 3100"])
    ip(["route add 2001:db8:1::/48 via 2001:db8::2 table 3100 metric 9", "route append 2001:db8:1::/48 via 2001:db8::3 table 3100 metric 9", "route add 2001:db8:2::/48 via 2001:db8::2 table 3100",
        "route del 2001:db8:1::/48 via 2001:db8::2 table 3100 metric 9", "route replace 2001:db8:2::/48 via 2001:db8::4 table 3100"], True)
    r = m.stop()
    assert r.gone(table=3100) == {net(0): 1, "2001:db8:1::/48": 1}, r.gone(table=3100)
    assert r.short([net(0), net(1), net(2), "2001:db8:2::/48"], 3100, since=r.events[-1].at)[0] == 0
    assert r.short([net(0), net(1), net(2)], 3100)[0] == 0, "换掉和另有一条顶着的不算缺"
    assert len(r.after[4, 3100, net(1), 0]) == 2 and len(r.after[6, 3100, "2001:db8:1::/48", 9]) == 1
    # 接口关掉:内核不逐条通知
    ip([f"route add {net(N + i)} via 198.51.100.9 table 3101" for i in range(10)])
    for links in (False, True):
        a.ip("link set d1 up")
        ip([f"route replace {net(N + i)} via 198.51.100.9 table 3101" for i in range(10)])
        m = routemon.Mon(a, links=links)
        a.ip("link set d1 down")
        try:
            r = m.stop()
        except routemon.Invalid as e:
            assert not links, e
            print("接口关掉、没有声明时:", e)
            continue
        assert links, "没有声明会动接口,却放过了没有通知的删除"
        n = {k[2] for k in r.silent if k[1] == 3101} | set(r.gone(table=3101))
        assert n == {net(N + i) for i in range(10)}, r.silent
    # 一直没补上的
    m = routemon.Mon(a)
    ip([f"route del {net(9)} table 3100"])
    worst, first, last = m.stop().short(want, 3100)
    assert worst == 1 and first and last is None
    print("通过")
    t.rec("旁听工具", f"同时缺最多 {N} 条数对;没有通知的删除认出 {len(n)} 条;一直没补上的 {worst} 条")
