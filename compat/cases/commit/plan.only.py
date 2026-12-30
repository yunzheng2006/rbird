"""两段式:计划、影响清单、提交、确认、超时退回、计划失效。只跑 rbird。"""
import os
import re
import signal
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from commitlib import BASE, MARK2, V2, V3, C, need  # noqa: E402
from common import head, link, wait_from  # noqa: E402

COVERS = ["CMT-001", "CMT-002", "CMT-003", "CMT-004", "CMT-006", "CMT-007", "CMT-020", "CMT-021", "CMT-022", "CMT-025", "CMT-026", "CMT-027",
          "CMT-040", "CMT-042", "CMT-055"]
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"


def lifecycle(t):
    c = C(t, t.lab.node("a"), BASE)
    d = c.d
    c.running()
    h0 = c.history()
    # 检查不通过:配置与版本记录都不变
    d.write(BASE.replace("route 198", "rout 198"))
    r = c.ask("configure plan", ok=False)
    need("bird.conf:" in r, f"报错没有文件与行号:{r}")
    c.running()
    need(c.history() == h0, "检查没过却多了版本记录")
    # 计划不应用;官方 birdc 直接能用
    i, txt = c.plan(V2)
    need(d.birdc("configure", "plan")[0] == 0, "官方 birdc 执行 plan 失败")
    c.running()
    need("s1" in txt, f"影响清单里没有变了的协议:{txt}")
    # 没有变化要如实说
    j, same = c.plan(BASE)
    need("s1" not in same, f"没有变化却列出了协议:{same}")
    # 提交、确认、编号对不上
    i, _ = c.plan(V2)
    c.ask(f"configure commit {i} timeout 30")
    c.running(v2=True)
    c.ask("configure confirm nosuch", ok=False)
    need("undo in" in c.ask("configure status"), "编号对不上的确认不该停掉倒计时")
    # 倒计时中再来的提交:计划可以做,提交要拒绝并说明还剩多久
    k, _ = c.plan(V3)
    r = c.ask(f"configure commit {k}", ok=False)
    need(re.search(r"\d+(\.\d+)? s", r), f"拒绝时没有说还剩多久:{r}")
    c.running(v2=True)
    c.ask(f"configure confirm {i}")
    need("undo in" not in c.ask("configure status"), "确认后还在倒计时")
    # 同一份计划不能用两次;编号不存在
    c.ask(f"configure commit {i}", ok=False)
    c.ask("configure commit nosuch", ok=False)
    # 默认 300 秒
    c.commit(V3)
    m = re.search(r"undo in (\d+)", c.ask("configure status"))
    need(m and 280 < int(m[1]) <= 300, "默认倒计时不是 300 秒")
    c.ask("configure confirm")
    # 不确认:到时退回;每条命令都是新连接,发起的那个早断了
    c.commit(V2, timeout=2)
    c.running(v2=True)
    c.wait("到时退回", lambda: not c.has(MARK2), 6)
    c.running(v3=True)
    need("Config timeout expired" in d.log(), "退回没有写日志")
    # 别人先提交了
    i, _ = c.plan(V2)
    d.write(BASE)
    d("configure")
    d.write(V2)
    c.ask(f"configure commit {i}", ok=False)
    c.running()
    t.rec("生命周期", "通过")


def badfile(t):
    """倒计时中普通 configure 或 SIGHUP 读到写错的配置:倒计时不取消;能确认、能回退、到时照样退。"""
    bad = BASE.replace("route 198", "rout 198")
    for n, how in enumerate(("configure", "SIGHUP")):
        c = C(t, t.lab.node(f"bad{n}"), BASE)
        d = c.d

        def attempt():
            d.write(bad)
            if how == "configure":
                c.ask("configure", ok=False)
            else:
                k = d.log().count("syntax error")
                d.signal(signal.SIGHUP)
                c.wait("SIGHUP 报错", lambda: d.log().count("syntax error") > k)
            need("undo in" in c.ask("configure status"), f"{how} 读到错的配置,倒计时没了")

        i = c.commit(V2, timeout=4)
        attempt()
        c.running(v2=True)
        c.wait("到时照样退回", lambda: not c.has(MARK2), 8)
        c.running()
        i = c.commit(V2, timeout=60)
        attempt()
        c.ask(f"configure confirm {i}")
        c.running(v2=True)
        c.commit(V3, timeout=60)
        attempt()
        c.ask("configure rollback")
        c.running(v2=True)
        t.rec("倒计时中读到错的配置:" + how, "通过")


def stale(t):
    """计划之后动任何一个文件都要重来:改主配置、改 include、删 include、通配目录里新增。"""
    main = BASE + 'include "one.inc";\ninclude "dir/*.conf";\n'
    files = {"one.inc": "define A = 1;\n", "dir/a.conf": "define B = 1;\n", "dir/b.conf": "define D = 1;\n"}
    c = C(t, t.lab.node("b"), main, files=files)
    d = c.d
    new = main.replace("198.51.100.0/24 unreachable;", "198.51.100.0/24 unreachable; route 203.0.113.0/24 unreachable;")
    for what, act in (
        ("改主配置", lambda: d.write(new + "# x\n")),
        ("改 include", lambda: d.write("define A = 2;\n", "one.inc")),
        ("改通配里的一个", lambda: d.write("define B = 2;\n", "dir/a.conf")),
        ("删通配里的一个", lambda: os.unlink(f"{d.dir}/dir/b.conf")),
        ("通配目录里新增", lambda: d.write("define E = 1;\n", "dir/c.conf")),
    ):
        i, _ = c.plan(new)
        act()
        c.ask(f"configure commit {i}", ok=False)
        c.running()
        t.rec(what, "拒绝")
    # 改过又改回原样:内容没变,应当接受
    i, _ = c.plan(new)
    d.write("define A = 3;\n", "one.inc")
    d.write("define A = 2;\n", "one.inc")
    c.ask(f"configure commit {i}")
    c.running(v2=True)


def impact(t):
    """影响清单:每类改动各一处;宣告增减要与真正应用后一致,试算期间对端收不到任何更新。"""
    x, y = t.lab.node("x"), t.lab.node("y")
    link(x, y, "e1", "e1", ["192.0.2.1/30"], ["192.0.2.2/30"], 1)
    link(x, y, "e2", "e2", ["192.0.2.5/30"], ["192.0.2.6/30"], 2)

    def conf(cut, hold=90, gone=True, extra=""):
        return head() + f"""
filter out {{ if net ~ [ {cut} ] then reject; accept; }}
protocol static many {{ ipv4; {" ".join(f"route 198.51.{i}.0/24 unreachable;" for i in range(50))} }}
{"protocol static gone1 { ipv4; route 198.18.9.0/24 unreachable; }" if gone else ""}
{extra}
protocol bgp up1 {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; {T} ipv4 {{ import none; export filter out; }}; }}
protocol bgp up2 {{ local 192.0.2.5 as 64500; neighbor 192.0.2.6 as 64502; hold time {hold}; {T} ipv4 {{ import none; export none; }}; }}
"""

    c = C(t, x, conf("198.51.0.0/24"))
    p = t.peer(y, head(2) + "debug protocols { states, routes };\n" + "".join(
        f"protocol bgp p{k} {{ local 192.0.2.{a} as {n}; neighbor 192.0.2.{a - 1} as 64500; {T} ipv4 {{ import all; export none; }}; }}\n" for k, a, n in ((1, 2, 64501), (2, 6, 64502))))
    wait_from(p, "p1", "198.51.49.0/24")
    c.d.wait_proto("up2")
    n0 = len(p.log())
    count = lambda: len(set(re.findall(r"^(\S+/\d+) ", p("show route protocol p1").text, re.M)))
    before = count()
    # up1 只变过滤器;up2 换源地址要重启;删 gone1;加 add1
    new = conf("198.51.0.0/21+", gone=False, extra="protocol static add1 { ipv4; route 198.18.7.0/24 unreachable; }").replace("local 192.0.2.5", "local 192.0.2.5 port 1179")
    i, txt = c.plan(new)
    for w in ("add1", "gone1", "up1", "up2"):
        need(w in txt, f"影响清单里没有 {w}:{txt}")
    need(re.search(r"up2.*restart|restart.*up2", txt, re.I | re.S), f"没有说明 up2 会重启:{txt}")
    m = re.search(r"up1\.ipv4: \+(\d+) -(\d+)", txt)
    need(m, f"没有 up1 的宣告增减:{txt}")
    time.sleep(2)
    need(p.log()[n0:].strip() == "", "只做计划,对端却收到了东西")
    c.ask(f"configure commit {i}")
    c.wait("宣告更新", lambda: count() != before, 10)
    time.sleep(2)
    lg = p.log()[n0:]
    # 试算只用新过滤器过现有路由(DESIGN 6.1):增删协议带来的不计入,但应答里必须写明
    need("do not count" in txt, f"没有说明增删协议的路由未计入:{txt}")
    seen = lambda what: len(set(re.findall(rf"p1\.ipv4 > {what}.*? (\S+/\d+) ", lg)) - {"198.18.7.0/24", "198.18.9.0/24"})
    got = seen("added"), seen("removed")
    need((int(m[1]), int(m[2])) == got, f"试算 +{m[1]} -{m[2]},实际 +{got[0]} -{got[1]}")
    # 入过滤器改动不试算,要写明;会话没建立时也要写明,都不能写成没有变化
    _, txt = c.plan(new.replace("ipv4 { import none; export filter out; }", "ipv4 { import where net.len < 24; export filter out; }"))
    need("up1" in txt and "not counted" in txt, f"没有说明入过滤器的影响未计入:{txt}")
    p("disable p1")
    c.wait("会话断", lambda: "Established" not in c.d("show protocols up1").text)
    _, txt = c.plan(new.replace("198.51.0.0/21+", "198.51.0.0/22+"))
    need(re.search(r"up1\.ipv4: session down", txt), f"没有说明会话未建立:{txt}")
    t.rec("影响清单", "通过")


def norefresh(t):
    """改入过滤器:对端不支持路由刷新的会话要标明会重启,支持的不标。"""
    x, y, z = (t.lab.node(n) for n in ("nx", "ny", "nz"))
    link(x, y, "e1", "e1", ["192.0.2.1/30"], ["192.0.2.2/30"], 1)
    link(x, z, "e2", "e2", ["192.0.2.5/30"], ["192.0.2.6/30"], 2)
    conf = lambda n: head() + "".join(
        f"protocol bgp {name} {{ local 192.0.2.{k} as 64500; neighbor 192.0.2.{k + 1} as {asn}; {T} ipv4 {{ import where net.len = {n}; export none; }}; }}\n"
        for name, k, asn in (("can", 1, 64501), ("cannot", 5, 64502)))
    c = C(t, x, conf(24))
    for node, k, asn, opt in ((y, 2, 64501, ""), (z, 6, 64502, "enable route refresh off; enable enhanced route refresh off;")):
        t.peer(node, head(k) + f"protocol bgp p {{ local 192.0.2.{k} as {asn}; neighbor 192.0.2.{k - 1} as 64500; {opt} {T} ipv4 {{ import all; export all; }}; }}\n")
    for n in ("can", "cannot"):
        c.d.wait_proto(n)
    _, txt = c.plan(conf(25))
    line = {n: [ln for ln in txt.split("\n") if re.search(rf"\b{n}\b", ln)] for n in ("can", "cannot")}
    need(any("restart" in ln for ln in line["cannot"]), f"没有标明 cannot 会重启:{txt}")
    need(line["can"] and not any("restart" in ln for ln in line["can"]), f"can 不会重启,却标了或没列:{txt}")
    t.rec("对端不支持刷新", "标明重启")


def toggled(t):
    """开关按现在实际开没开算,不按新旧两份配置的写法:命令开过、关过的不能标错。"""
    conf = lambda off: head() + f"protocol static s1 {{ {'disabled yes; ' if off else ''}ipv4; route 198.51.100.0/24 unreachable; }}\n"
    c = C(t, t.lab.node("g"), conf(True))
    c.d("enable s1")
    _, txt = c.plan(conf(False))
    need("s1" not in txt, f"现在开着,新配置也没写关,却列出来了:{txt}")
    _, txt = c.plan(conf(True) + "# 只多一行说明\n")
    need("s1: disabled" in txt, f"现在开着,新配置写着关,没有列出来:{txt}")
    c.d("disable s1")
    _, txt = c.plan(conf(False))
    need("s1: enabled" in txt, f"现在关着,新配置要开,没有列出来:{txt}")
    t.rec("命令开关过的", "按现状算")


def slow(t):
    """算不完要写明,不能写成没有变化。"""
    many = "\n".join(f"route 11.{i >> 8}.{i & 255}.0/24 unreachable;" for i in range(60000))
    conf = head() + f"filter out {{ if net.len = 23 then reject; accept; }}\nprotocol static m {{ ipv4;\n{many}\n}}\nprotocol bgp b {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; {T} ipv4 {{ import none; export filter out; }}; }}\n"
    n, q = t.lab.node("s"), t.lab.node("q")
    link(n, q, "e1", "e1", ["192.0.2.1/30"], ["192.0.2.2/30"], 1)
    c = C(t, n, conf, extra="plan-time = 1\n")
    p = t.peer(q, head(2) + f"protocol bgp a {{ local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; {T} ipv4 {{ import all; export none; }}; }}\n")
    c.wait("对端收全", lambda: "60000 of 60000" in p("show route protocol a count").text, 60)
    _, txt = c.plan(conf.replace("net.len = 23", "net.len = 24"))
    need("not finished" in txt or re.search(r"b\.ipv4: \+0 -60000", txt), f"没算完却没有说明:{txt}")
    t.rec("算不完", "通过")


def run(t):
    lifecycle(t)
    badfile(t)
    stale(t)
    impact(t)
    norefresh(t)
    toggled(t)
    slow(t)
