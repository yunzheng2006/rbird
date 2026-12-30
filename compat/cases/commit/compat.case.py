"""`compat`(默认)模式:官方 birdc 的 configure 各条命令单独与交叉使用,应答与 bird 相同;脚本下发流程不改就能用。"""
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from commitlib import BASE, V2, V3  # noqa: E402
from common import exits  # noqa: E402

COVERS = ["CMT-010", "CMT-011", "CMT-028", "CMT-052", "CMT-054"]
MUTATE = ("198.51.100.0/24", "198.51.99.0/24")
BAD = BASE.replace("route 198", "rout 198")


def run(t):
    import os
    import signal

    import lab
    d = t.dut(t.lab.node("a"), BASE)
    d.wait_route("198.51.100.0/24")
    route, status = ("show", "route"), ("configure", "status")

    # 立即应用,没有倒计时,没有东西可确认
    d.write(V2)
    exits(t, d, ("configure",), route, status, ("configure", "confirm"))
    # 第二行"rbird 版本 (提交)"是有意多报的,去掉再比
    rc, out = d.birdc("show", "status")
    t.times("birdc show status", f"[{rc}]\n" + re.sub(r"(?m)^rbird \S+ \(\w+\)\n", "", out))

    # 倒计时中:再 configure 会取消倒计时;再 configure timeout 会重新计时;confirm 后 undo 仍可用
    d.write(V3)
    exits(t, d, ("configure", "timeout", "60"), status, ("configure",), status, ("configure", "undo"), route)
    exits(t, d, ("configure", "timeout", "60"), ("configure", "timeout", "90"), status, ("configure", "confirm"),
          ("configure", "confirm"), status, ("configure", "undo"), ("configure", "undo"), route)
    # 官方客户端命令行上的 -r 是它自己的只读选项,写在哪都一样:一律不应用
    d.write(V2)
    for c in (("-r",), ("-r", "60"), ("soft", "-r", "60"), ("-r", "timeout", "60"), ("timeout", "-r", "60"), ("check", "-r"), (f'"{d.conf_path}"', "-r", "60"), (f'"{d.conf_path}"', "bogus"), ("soft", "bogus")):
        exits(t, d, ("configure", *c), status, route)
    d.write(V3)
    # 倒计时中:configure check 不论对错都不影响倒计时
    exits(t, d, ("configure", "timeout", "4"), ("configure", "check"))
    d.write(BAD)
    exits(t, d, ("configure", "check"), status)
    lab.wait_until("到时退回", lambda: "Config timeout expired" in d.log(), 8)
    exits(t, d, route, status, ("configure", "confirm"), ("configure", "undo"))
    # 倒计时中 configure 一份写错的配置(或 SIGHUP):应用失败,但倒计时也没了、旧配置也没了,不会再自动退回
    for how in ("命令", "SIGHUP"):
        d.write(V2)
        exits(t, d, ("configure",))
        d.write(V3)
        exits(t, d, ("configure", "timeout", "60"), status)
        d.write(BAD)
        if how == "命令":
            exits(t, d, ("configure",))
        else:
            n = d.log().count("syntax error")
            d.signal(signal.SIGHUP)
            lab.wait_until("SIGHUP 报错", lambda: d.log().count("syntax error") > n)
        exits(t, d, status, ("configure", "confirm"), ("configure", "undo"), route)

    # 发起的连接已经断开,倒计时照样到点(birdc 执行完就退出)
    d.write(V2)
    exits(t, d, ("configure", "timeout", "2"))
    n = d.log().count("Config timeout expired")
    lab.wait_until("再次退回", lambda: d.log().count("Config timeout expired") > n, 6)
    exits(t, d, route)

    # 倒计时中收到 SIGHUP:与 configure 相同
    exits(t, d, ("configure", "timeout", "60"))
    d.write(V3)
    n = d.log().count("<INFO> Reconfigured")
    d.signal(signal.SIGHUP)
    lab.wait_until("SIGHUP 生效", lambda: d.log().count("<INFO> Reconfigured") > n)
    exits(t, d, route, status)

    # 脚本下发流程:检查暂存目录 → 换文件 → configure;失败就换回旧文件再 configure
    os.makedirs(f"{d.dir}/staging")
    d.write(BAD, "staging/bird.conf")
    exits(t, d, ("configure", "check", f'"{d.dir}/staging/bird.conf"'), route)
    d.write(V2, "staging/bird.conf")
    exits(t, d, ("configure", "check", f'"{d.dir}/staging/bird.conf"'))
    os.rename(f"{d.dir}/staging/bird.conf", d.conf_path)
    exits(t, d, ("configure",), route)
    d.write(BAD)
    exits(t, d, ("configure",), route)
    d.write(BASE)
    exits(t, d, ("configure",), route, ("configure", "soft"), status)
    # rbird 退回后多记一行"与磁盘不一致",是设计要求的(CMT-035),只去掉这一行
    t.times("日志", re.sub(r"^.*<WARN> Running configuration differs from .*\n", "", d.log(), flags=re.M).replace(d.dir, "<目录>"))
