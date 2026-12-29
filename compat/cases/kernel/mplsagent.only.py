"""别的程序直接写内核的标签路由(`ip -M route replace`,不带 proto),本程序一条不删、一条不改。只跑 rbird。

标签路由在内核里只按标签认,没有 metric 可以错开:同一个号码谁后写就是谁的,删的时候也不看是谁写的。官方会盖掉别人的,
本程序按需求不许,所以没有官方可比,逐条断言:
启动、重新扫描、改配置、禁用再启用、强杀后接管、正常退出;最后让对方在同样的号码上不停地写、删,和本程序抢。
内核要有 mpls_router、mpls_iptunnel 两个模块。
"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from commitlib import need  # noqa: E402
from common import head  # noqa: E402

COVERS = ["M6-static-route-mpls", "M6-mpls-channel-domain"]
OURS = range(5000, 5020)


def conf(labels, r1="start 5000; length 100"):
    r = " ".join(f"route mpls {x} via 192.0.2.9;" for x in labels)
    return head() + f"""
mpls domain d1 {{ label range r1 {{ {r1}; }}; }};
mpls table mt;
protocol static m1 {{ mpls {{ domain d1; table mt; label policy static; }}; {r} }}
protocol static s4 {{ ipv4; mpls {{ domain d1; table mt; label range r1; label policy prefix; }}; route 198.51.100.0/28 via 192.0.2.10; }}
protocol kernel km {{ scan time 1; mpls {{ domain d1; table mt; export all; }}; }}
"""


def run(t):
    import lab

    a = t.lab.node("a")
    a.sh(["sysctl", "-qw", "net.mpls.platform_labels=10000"])
    a.dummy("eth0", "192.0.2.1/24", "2001:db8::1/64")

    def table():
        """标签 -> 整行。"""
        out = a.sh(["ip", "-N", "-o", "-M", "route", "show"]).strip()
        return {int(x.split()[0]): " ".join(x.split()) for x in out.split("\n") if x}

    # 对方写的:一条在我们写死的标签上,一条在动态段里,两条不相干;多下一跳、换标签的都有
    theirs = {
        5003: "via inet 192.0.2.4 dev eth0",
        5050: "as 77 via inet 192.0.2.5 dev eth0",
        700: "dev lo",
        8000: "nexthop as 801/802 via inet 192.0.2.4 dev eth0 nexthop via inet6 2001:db8::4 dev eth0",
        701: "as 9 via inet 192.0.2.4 dev eth0 proto static",
    }
    for k, v in theirs.items():
        a.ip(f"-M route replace {k} {v}")
    want = table()
    need(set(want) == set(theirs), f"没写进去:{want}")

    def same(what, ours, wait=2.5):
        time.sleep(wait)
        now = table()
        for k, v in want.items():
            need(now.get(k) == v, f"{what}:别人的 {k} 变了:{v} -> {now.get(k)}")
        mine = {k for k in now if k not in want}
        need(mine == set(ours), f"{what}:自己的不对,多 {sorted(mine - set(ours))},少 {sorted(set(ours) - mine)}")
        need(all("proto 12" in now[k] or "proto bird" in now[k] for k in mine), f"{what}:{now}")

    warn = lambda d: [x for x in d.log().split("\n") if "of range r1 " in x and "already used in the kernel" in x]
    free = [x for x in OURS if x != 5003]
    d = t.dut(a, conf(OURS, "start 5020; length 100"))
    same("启动后", [*free, 5020])
    need(len(warn(d)) == 1 and "5050 (protocol 3)" in warn(d)[0], f"该提醒一次:{warn(d)}")
    need("5003 belongs to another program (protocol 3)" in d.log(), "没说 5003 是别人的")
    same("又扫了几遍", [*free, 5020], 4)
    need(len(warn(d)) == 1, "同一件事提醒了几次")

    # 对方在运行中占了我们已经写着的一条,又放掉
    a.ip("-M route replace 5007 via inet 192.0.2.4 dev eth0")
    want[5007] = table()[5007]
    same("占走一条", [x for x in free if x != 5007] + [5020], 3.5)
    d("disable m1")
    same("禁用后", [5020])
    d("enable m1")
    same("启用后", [x for x in free if x != 5007] + [5020])
    a.ip("-M route del 5007")
    del want[5007]
    same("放掉之后补上", [*free, 5020], 3.5)

    # 刚被占走、还没扫描到,这时候撤:照账本删就会删掉别人的
    for how in ("disable m1", "configure"):
        a.ip("-M route replace 5011 via inet 192.0.2.4 dev eth0")
        a.ip("-M route replace 5012 as 88 via inet 192.0.2.4 dev eth0")
        if how == "configure":
            d.write(conf([5000], "start 5020; length 100"))
        d(how)
        now = table()
        want.update({k: now.get(k) for k in (5011, 5012)})
        need(all("192.0.2.4" in (want[k] or "") for k in (5011, 5012)), f"{how}:刚占走的没了:{now}")
        same(how + ":刚占走就撤", [5020] + ([5000] if how == "configure" else []), 0.5)
        for k in (5011, 5012):
            a.ip(f"-M route del {k}")
            del want[k]
        d.write(conf(OURS, "start 5020; length 100"))
        d("enable m1")
        d("configure")
        same(how + ":都放掉之后", [*free, 5020], 3.5)
    said = len(warn(d))

    # 重配置:去掉的里头有别人占着的号码
    keep = [x for x in OURS if x > 5005]
    d.write(conf(keep, "start 5020; length 200"))
    need("Reconfigured" in d("configure").text, "configure")
    same("改配置", [*keep, 5020])
    need(len(warn(d)) == said + 1, f"重配置后该再提醒一次:{warn(d)}")
    d.write(conf(OURS, "start 5020; length 100"))
    d("configure")
    same("改回来", [*free, 5020])

    # 强杀;停着的时候对方又占了一条、改了一条自己的
    d.kill()
    lab.wait_until("退出", lambda: d.pid() is None)
    a.ip("-M route replace 5009 via inet 192.0.2.6 dev eth0")
    a.ip("-M route replace 700 via inet 192.0.2.6 dev eth0")
    now = table()
    want.update({k: now[k] for k in (5009, 700)})
    d.start()
    same("接管后", [x for x in free if x != 5009] + [5020])
    a.ip("-M route del 5009")
    del want[5009]
    same("放掉 5009", [*free, 5020], 3.5)

    # 到这里为止没有人抢:一次都不该碰到别人的,连碰了再写回也不行
    need("taken over by another program" not in d.log(), "没人抢也动了别人的路由")

    # 抢:对方对着同样的号码不停地写、删,本程序这边不停地撤了又加
    path = f"{a.dir}/race.txt"
    lines = []
    for n in range(4000):
        for x in OURS:
            if (x + n) % 3 == 0:
                lines.append(f"route replace {x} as {100 + n % 50} via inet 192.0.2.7 dev eth0")
            elif (x + n) % 3 == 1:
                lines.append(f"route del {x}")
    last = [f"route replace {x} as 99 via inet 192.0.2.7 dev eth0" for x in OURS if x % 2 == 0]
    with open(path, "w") as f:
        f.write("\n".join(lines + last + [f"route del {x}" for x in OURS if x % 2]) + "\n")
    a.ask(op="spawn", argv=["ip", "-force", "-M", "-batch", path], cwd="/", output=f"{a.dir}/race.err")
    flips, end = 0, time.monotonic() + 60
    alive = lambda: a.run(["pgrep", "-f", path])["out"].strip() != ""
    while alive():
        need(time.monotonic() < end, "对方一直没写完")
        d("disable m1")
        d("enable m1")
        flips += 1
    held = [x for x in OURS if x % 2 == 0]
    time.sleep(4)
    now = table()
    for x in held:
        need("as to 99" in now.get(x, "") or "as 99" in now.get(x, ""), f"抢完之后别人最后写的 {x} 没了:{now.get(x)}")
    want.update({x: now[x] for x in held})
    want.pop(5003, None)
    odd = [x for x in OURS if x % 2]
    same("抢完之后", [*odd, 5020], 3)
    need(flips > 5, f"只翻了 {flips} 次")
    back = len(re.findall("put it back", d.log()))
    lost = len(re.findall("could not put it back", d.log()))
    need(lost == 0, f"有 {lost} 次写不回")
    t.rec("抢", f"对方写删 {len(lines)} 次,本程序翻 {flips} 次,误动后写回 {back} 次,写不回 {lost} 次")
    d.stop()
    same("正常退出", [], 0.3)
