"""重配置规则用例的公用部分(reconf/rules、reconf/igp):逐项改一处,看哪些协议重启、哪些原地生效、日志写什么、会话断没断、内核动没动。"""
import re
import time

from common import every, head, link

T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"

CONF = head(1) + f"""
ipv4 table side;
define SET = [ 198.51.100.0/24 ];
function helper() -> bool {{ return net ~ SET; }}
filter imp {{ if helper() then bgp_local_pref = 150; accept; }}
filter exp {{ if source = RTS_STATIC then accept; reject; }}
protocol direct d1 {{ ipv4; interface "dum*"; }}
protocol static s1 {{ ipv4; route 203.0.113.0/24 unreachable; route 203.0.113.128/25 blackhole; }}
protocol static s2 {{ ipv4; route 198.18.7.0/24 prohibit; }}
protocol pipe pp {{ table master4; peer table side; import none; export where source = RTS_STATIC; }}
protocol kernel k4 {{ ipv4 {{ export where source != RTS_DEVICE; }}; kernel table 3100; metric 640; scan time 20; }}
protocol bfd bf {{ interface "eth0" {{ min rx interval 300 ms; min tx interval 300 ms; multiplier 5; }}; }}
protocol ospf v2 o4 {{ ipv4 {{ import all; export none; }}; area 0 {{ interface "eth0" {{ type ptp; cost 10; hello 2; dead 8; }}; }}; }}
protocol bgp up {{ description "one"; local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; hold time 90; {T}
  ipv4 {{ import filter imp; export filter exp; import limit 100 action block; }}; }}
protocol bgp two {{ local 192.0.2.5 as 64500; neighbor 192.0.2.6 as 64502; {T} ipv4 {{ import all; export filter exp; }}; }}
protocol bgp inner {{ local 192.0.2.9 as 64500; neighbor 192.0.2.10 as 64500; {T} ipv4 {{ import all; export filter exp; }}; }}
"""
PEER = head(2) + f"""
protocol static s1 {{ ipv4; route 198.51.100.0/24 unreachable; route 198.51.101.0/24 unreachable; }}
protocol ospf v2 o4 {{ ipv4 {{ import none; export none; }}; area 0 {{ interface "eth0" {{ type ptp; cost 10; hello 2; dead 8; }}; }}; }}
protocol bgp d {{ local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; passive; {T} ipv4 {{ import all; export where source = RTS_STATIC; }}; }}
protocol bgp e {{ local 192.0.2.6 as 64502; neighbor 192.0.2.5 as 64500; passive; {T} ipv4 {{ import all; export none; }}; }}
protocol bgp f {{ local 192.0.2.10 as 64500; neighbor 192.0.2.9 as 64500; passive; {T} ipv4 {{ import all; export none; }}; }}
"""
UP = "protocol bgp up { "
# (说明, 原文, 替换, 会话还能不能建立)
STEPS = [
    ("只改注释与空白", "filter imp {", "# 说明\nfilter imp  {", True),
    ("改没用到的 define", "define SET", "define UNUSED = 5;\ndefine SET", True),
    ("加一个没用到的函数", "define SET", "function other() -> bool { return net.len > 3; }\ndefine SET", True),
    ("改函数引用的集合", "SET = [ 198.51.100.0/24 ]", "SET = [ 198.51.101.0/24 ]", True),
    ("改被调用的函数", "return net ~ SET;", "return !(net ~ SET);", True),
    ("改导出过滤器", "if source = RTS_STATIC then accept; reject;", "if source = RTS_STATIC && net.len = 24 then accept; reject;", True),
    ("静态:加一条", "route 203.0.113.0/24 unreachable;", "route 203.0.113.0/24 unreachable; route 198.18.8.0/24 unreachable;", True),
    ("静态:换类型", "route 203.0.113.0/24 unreachable;", "route 203.0.113.0/24 blackhole;", True),
    ("静态:通道 preference", "protocol static s2 { ipv4;", "protocol static s2 { ipv4 { preference 190; };", True),
    ("direct 换接口模式", 'interface "dum*"', 'interface "lo"', True),
    ("pipe 过滤器", "export where source = RTS_STATIC; }", "export where source = RTS_BGP; }", True),
    ("内核:扫描间隔", "scan time 20;", "scan time 30;", True),
    ("内核:metric", "metric 640;", "metric 641;", True),
    ("内核:换表", "kernel table 3100;", "kernel table 3101;", True),
    ("内核:learn", "kernel table 3100;", "kernel table 3100; learn;", True),
    ("静态:解析用的表", "protocol static s2 { ipv4;", "protocol static s2 { ipv4; igp table side;", True),
    ("内核:导出过滤器", "export where source != RTS_DEVICE;", "export where source = RTS_BGP;", True),
    ("BFD 间隔", "min rx interval 300 ms;", "min rx interval 400 ms;", True),
    ("OSPF cost", "cost 10;", "cost 20;", True),
    ("OSPF hello", "hello 2;", "hello 1;", True),
    ("OSPF 类型", "type ptp;", "type broadcast;", True),
    ("OSPF 加末节口", "area 0 {", 'area 0 { interface "dum0" { stub; };', True),
    ("OSPF stub router", "protocol ospf v2 o4 {", "protocol ospf v2 o4 { stub router;", True),
    ("BGP 描述", '"one"', '"two"', True),
    ("BGP 上限", "import limit 100", "import limit 200", True),
    ("BGP preference", "ipv4 { import filter imp;", "ipv4 { preference 120; import filter imp;", True),
    ("BGP import table", "ipv4 { import filter imp;", "ipv4 { import table; import filter imp;", True),
    ("BGP next hop self", "ipv4 { import filter imp;", "ipv4 { next hop self; import filter imp;", True),
    ("BGP add paths", "ipv4 { import filter imp;", "ipv4 { add paths rx; import filter imp;", True),
    ("BGP 保持时间", "hold time 90;", "hold time 60;", True),
    ("BGP 错误等待", UP, UP + "error forget time 100; ", True),
    ("BGP 单族变双栈", "ipv4 { import filter imp;", "ipv6 { import all; export none; next hop address 2001:db8::1; }; ipv4 { import filter imp;", True),
    ("BGP strict bind", UP, UP + "strict bind; ", False),
    ("BGP rr client", "protocol bgp inner { ", "protocol bgp inner { rr client; ", True),
    ("BGP 重连间隔", "connect retry time 1", "connect retry time 2", True),
    ("BGP 本机地址", "local 192.0.2.1 as", "local 198.18.1.1 as", False),
    ("BGP ttl security", UP, UP + "ttl security; ", False),
    ("BGP multihop", UP, UP + "multihop 3; ", True),
    ("BGP rr client(eBGP 上写错)", UP, UP + "rr client; ", True),
    ("BGP allow local as", UP, UP + "allow local as 2; ", True),
    ("BGP 平滑重启", UP, UP + "graceful restart yes; ", True),
    ("BGP bfd", UP, UP + "bfd; ", True),
    ("BGP 密码", UP, UP + 'password "x"; ', False),
    ("BGP 对端 AS", "as 64501;", "as 64511;", False),
    ("BGP 对端地址", "neighbor 192.0.2.2", "neighbor 192.0.2.3", False),
    ("协议改名", "protocol bgp two ", "protocol bgp three ", True),
    ("删一个会话", re.compile(r"protocol bgp two .*\n"), "", True),
    ("加一张表和一条静态", "ipv4 table side;", "ipv4 table side;\nipv4 table more;\nprotocol static s3 { ipv4 { table more; }; route 198.18.9.0/24 unreachable; }", True),
    ("改 router id", "router id 192.0.2.1;", "router id 192.0.2.99;", True),
]
KEEP = re.compile(r"[Ll]isten|bind|Reconfigur|Adding|Removing|Restarting|Reloading|Reconfigured|[Cc]hanged|Redistribut|shut ?down|cannot|unable|fail", re.I)


def check(t, igp):
    """igp=True 只跑 OSPF、BFD 有关的各项;False 时配置里没有这两个协议。"""
    import lab

    strip = (lambda x: x) if igp else (lambda x: "\n".join(y for y in x.split("\n") if not y.startswith(("protocol bfd", "protocol ospf"))))
    conf0, peer0 = strip(CONF), strip(PEER)
    steps = [x for x in STEPS if (x[0].startswith(("OSPF", "BFD", "BGP bfd"))) == igp or x[0] == "改 router id"]
    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"], 1)
    link(a, b, "eth1", "eth1", ["192.0.2.5/30"], ["192.0.2.6/30"], 2)
    link(a, b, "eth2", "eth2", ["192.0.2.9/30"], ["192.0.2.10/30"], 3)
    a.dummy("dum0", "198.18.1.1/24")
    d, p = t.dut(a, conf0), t.peer(b, peer0)

    def fields(name):
        """(状态, Since 与 Info);没有这个协议返回 None。"""
        x = [ln.split() for ln in d("show protocols").text.split("\n")]
        return next((ln[3:] for ln in x if ln and ln[0] == name), None)

    last = ["开始"]

    def quiet():
        """原配置下一切就绪。"""
        lab.wait_until(f"「{last[0]}」还原之后全部就绪", lambda: all((fields(n) or [""])[-1] == "Established" for n in ("up", "two", "inner")) and (not igp or "Full/" in d("show ospf neighbors o4").text)
                       and "198.51.101" in a.routes(3100) and "Daemon is up and running" in d("configure status").text, 40)

    def since():
        return {ln.split()[0]: ln.split()[4:6] for ln in d("show protocols").text.split("\n")[1:] if ln.split()}

    # Since 精确到秒:动手前至少隔一秒,重启过的一定看得出来
    def change(conf, cmd="configure"):
        quiet()
        time.sleep(1.2)
        was, n = since(), len(d.log())
        d.write(conf)
        r = d(cmd)
        first = [c for c, _ in r]
        lab.wait_until("重配置完成", lambda: d("configure status").text.startswith("Daemon is up"), 20)
        time.sleep(1.5)
        now = since()
        log = sorted({re.sub(r"^\S+ \S+ ", "", x) for x in d.log()[n:].split("\n") if KEEP.search(x)})
        return first, sorted(k for k in was if k in now and now[k] != was[k]), sorted(set(now) - set(was)), sorted(set(was) - set(now)), log

    for name, old, new, up in steps:
        conf = old.sub(new, conf0) if hasattr(old, "sub") else conf0.replace(old, new, 1)
        assert conf != conf0, name
        first, moved, added, gone, log = change(conf)
        last[0] = name
        t.rec(name, f"应答 {first}\n状态时间变了的 {moved}\n新出现 {added} 消失 {gone}\n" + "\n".join(log))
        if up:
            sess = [n for n in ("up", "two", "three", "inner") if fields(n)]
            lab.wait_until(f"{name}:会话", lambda: every(sess, lambda n: fields(n)[-1] == "Established", 1), 40)
        else:
            time.sleep(4)
            # 反复重连时状态名是瞬时的,不比
            t.rec(f"{name}:会话", [fields("up")[0], *(x for x in fields("up")[3:] if x not in ("Idle", "Active", "Connect", "OpenSent", "OpenConfirm", "Close"))])
        time.sleep(15 if name == "OSPF 类型" else 0.5)  # 广播网要等选出 DR
        # 内核锁被别的进程占住时,写内核会晚于会话建立(rbird 的控制口照常应答):等表稳定一秒再看。写得多晚由 load/restart.py 量
        last, same, end = None, time.monotonic(), time.monotonic() + 10
        while time.monotonic() - same < 1 and time.monotonic() < end:
            now = [a.routes(tb) for tb in (3100, 3101)]
            if now != last:
                last, same = now, time.monotonic()
            time.sleep(0.1)
        t.rec(name + ":内核", "\n".join(f"[{tb}] {a.routes(tb)}" for tb in (3100, 3101)))
        d.write(conf0)
        d("configure")
    quiet()
    # 完全没变:什么都不动
    first, moved, added, gone, log = change(conf0)
    t.rec("一字不改", (first, moved, added, gone, log))
    # soft:过滤器变了不重载,只记两句日志;之后 reload 才生效
    conf = conf0.replace("bgp_local_pref = 150", "bgp_local_pref = 170").replace("if source = RTS_STATIC then accept;", "if source = RTS_STATIC && net.len = 24 then accept;")
    first, moved, added, gone, log = change(conf, "configure soft")
    t.rec("soft", (first, moved, added, gone, "\n".join(log)))
    q = lambda: ("170" in d("show route 198.51.100.0/24 all").text, "203.0.113.128/25" in p("show route protocol d").text)
    t.rec("soft 之后路由没重算", q())
    t.cmd(d, "reload up")
    lab.wait_until("reload 之后生效", lambda: q() == (True, False), 10)
    t.rec("reload 之后", q())
