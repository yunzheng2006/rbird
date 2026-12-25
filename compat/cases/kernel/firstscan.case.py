"""起来以后先看后动(KRN-009),直接看 netlink 收发,逐个系统调用排先后:
一、第一次整表扫描的请求发出之前,一条路由写入都没发出去;扫描途中(结束标志 NLMSG_DONE 收到之前)只许动已经扫到的前缀。
   官方就是边扫边改的:收到一条,下一跳变了的当场换、不要的当场删,不等结束标志(2.17.5 实测);内核里没有的,扫完才加;
二、首次装入完成之前,上一个进程留下的一条都没删。装入到哪了,看协议日志和已经发出的写入。
看不到扫描结束标志、看不到写入、看不到装入日志,都算没测到,抛错,不算过。

上一个进程(kill -9)留下三种:这次还要的、改了下一跳的、不要了的。另放几条别人写的。内核里的表故意小,
扫描的应答一段就收完;先后按系统调用排,不靠把扫描拖长。装入的条数多一些,让它分好几轮。
"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import every, head  # noqa: E402

COVERS = ["KRN-009"]
MUTATE = ("metric 640;", "metric 641;")
KEEP, MOVED, GONE = "198.18.1.0/24", "198.18.2.0/24", "198.18.3.0/24"
LEFT, N = (KEEP, MOVED, GONE), 3000
ALL = N + 2  # 该装入的:N 条,加上还要的、改了下一跳的
EMPTY_OK = {"扫描请求发出之前的写入": "要的就是 0 条;扫描、写入都看到了才会记,没看到的抛错", "扫描途中动了还没扫到的": "同上", "头一次删的时候还没装入的": "同上;装入、删除都看到了才会记"}
MANY = [f"198.19.{i >> 8}.{i & 255}/32" for i in range(N)]


def conf(first):
    old = f"route {KEEP} via 192.0.2.2; route {MOVED} via 192.0.2.{2 if first else 3};" + (f" route {GONE} via 192.0.2.2;" if first else "")
    return head() + f"""debug protocols {{ states, events }};
protocol static s {{ ipv4; {old} {"" if first else " ".join(f"route {x} via 192.0.2.2;" for x in MANY)} }}
protocol kernel k4 {{ debug {{ states, events, routes }}; kernel table 3100; metric 640; scan time 600; ipv4 {{ import none; export where source = RTS_STATIC; }}; }}
"""


def read(lines):
    """strace -f -ttt 的输出 → 按先后排的 [(时刻, 什么, 内容)]:扫(发出整表请求)、见(扫到的前缀)、完(收到它的结束标志)、写、删、日志。

    一个调用可能被别的线程隔成两行。发出去的按开始算,收进来的按收完算:都往不利的一边取。
    """
    out, dump, half = [], {}, {}
    dst = lambda y: (re.search(r'nla_type=RTA_DST\}, inet_addr\("([^"]+)"\)', y) or [0, "?"])[1]
    for x in lines:
        m = re.match(r"(\d+) +(\d+\.\d+) (.*)", x)
        if not m:
            continue
        pid, at, x = m[1], float(m[2]), m[3]
        if r := re.match(r"<\.\.\. (\w+) resumed>(.*)", x):
            call, fd, body, back = r[1], half.pop(pid, None), r[2], True
        elif r := re.match(r"(\w+)\((\d+)(.*)", x):
            call, fd, body, back = r[1], r[2], r[3], False
            if "<unfinished" in x:
                half[pid] = fd
        else:
            continue
        if call in ("sendmsg", "sendto") and not back:
            if "RTM_GETROUTE" in body and "NLM_F_DUMP" in body:
                dump[fd] = True
                out.append((at, "扫", ""))
            for kind, name in (("RTM_NEWROUTE", "写"), ("RTM_DELROUTE", "删")):
                # 一次可能发好几条,逐条取前缀
                out += [(at, name, dst(y)) for y in body.split("nlmsg_type=")[1:] if y.startswith(kind)]
        elif call in ("recvmsg", "recvfrom", "read"):
            if fd in dump:
                out += [(at, "见", dst(y)) for y in body.split("nlmsg_type=")[1:] if y.startswith("RTM_NEWROUTE")]
            if "NLMSG_DONE" in body and dump.pop(fd, None):
                out.append((at, "完", ""))
        elif call in ("write", "writev") and not back:
            out.append((at, "日志", body))
    return sorted(out, key=lambda y: y[0])


def run(t):
    import lab

    def zero(what, n):
        """两边相同不够,要的是 0。官方不是 0 说明用例量错了。"""
        if n:
            raise lab.Fail(f"{what}:{n} 条,应是 0" + (";官方都不是 0,是用例写错了" if t.impl == "bird" else ""))
        t.rec(what, n)

    a = t.lab.node("a")
    a.dummy("eth0", "192.0.2.1/24")
    for i in range(5):
        a.ip(f"route add 203.0.113.{i}/32 via 192.0.2.9 table 3100 proto static")
    d = t.dut(a, conf(True))
    hops = lambda: {x.split()[0]: x.split()[2] for x in a.sh(["ip", "route", "show", "table", "3100", "proto", "bird"]).split("\n") if x}
    lab.wait_until("头一个进程写齐", lambda: every(LEFT, lambda x: x in hops(), len(LEFT)), 20)
    time.sleep(1)
    d.kill()
    lab.wait_until("没了", lambda: d.pid() is None)
    t.rec("强杀后留下的", sorted(hops().items()))
    # -D:跟踪的那头当孙进程,进程号仍是被测自己的,停、杀都照常
    trace, real = f"{d.dir}/strace", os.path.abspath(d.bin)
    with open(f"{d.dir}/traced", "w") as f:
        f.write(f'#!/bin/sh\nexec strace -D -f -v -ttt -s 200 -e trace=sendmsg,sendto,recvmsg,recvfrom,read,write,writev -o {trace} {real} "$@"\n')
    os.chmod(f"{d.dir}/traced", 0o755)
    d.write(conf(False))
    # bin 是只读属性,换个子类
    d.__class__ = type("Traced", (d.__class__,), {"bin": f"{d.dir}/traced"})
    d.start()
    want = {KEEP: "192.0.2.2", MOVED: "192.0.2.3", **{x.removesuffix("/32"): "192.0.2.2" for x in MANY}}
    lab.wait_until("对账完", lambda: hops() == want, 90)
    time.sleep(2)
    d.stop(timeout=60)
    with open(trace, errors="replace") as f:
        ev = read(f)
    done = next((i for i, x in enumerate(ev) if x[1] == "完"), None)
    if done is None:
        raise lab.Fail("没看到整表扫描的结束标志:没测到")
    wrote = [i for i, x in enumerate(ev) if x[1] in ("写", "删")]
    if len(wrote) < N:
        raise lab.Fail(f"写内核只看到 {len(wrote)} 条,应有 {N} 条以上:没看全,没测到")
    ask = next(i for i, x in enumerate(ev) if x[1] == "扫")
    if any(ev[i][2] == "?" for i in wrote):
        raise lab.Fail("有写入认不出前缀:没测到")
    seen = {x[2] for x in ev[ask:done] if x[1] == "见"}
    if not {x.split("/")[0] for x in LEFT} <= seen:
        raise lab.Fail(f"上一个进程留下的三条没都在扫描里看到,只有 {sorted(seen)[:9]}:没测到")
    zero("扫描请求发出之前的写入", sum(i < ask for i in wrote))
    zero("扫描途中动了还没扫到的", sum(ask < i < done and ev[i][2] not in {x[2] for x in ev[ask:i] if x[1] == "见"} for i in wrote))
    # 不要的那条是唯一该删的;改了下一跳的,官方和本程序都可能先删后加,也算删
    gone = [i for i in wrote if ev[i][1] == "删"]
    if not gone:
        raise lab.Fail("没看到删除:没测到")
    fed = [i for i, x in enumerate(ev) if x[1] == "日志" and "k4" in x[2] and re.search(r"< (?:added|replaced)", x[2])]
    if len(fed) < ALL:
        raise lab.Fail(f"装入日志只看到 {len(fed)} 条,应有 {ALL} 条:不知道装到哪了,没测到")
    # 一条装进来了没有,两样证据有一样就算:日志里有了,或者已经发出去写它了。本程序的日志由别的线程写,会落在动作后面,不能只看它;
    # 官方边扫边删,那时新增的还没写,只有日志
    load = {x.split("/")[0] for x in (KEEP, MOVED, *MANY)}
    known = {ev[i][2] for i in wrote if i < gone[0]} | {m[1] for i in fed if i < gone[0] and (m := re.search(r"< (?:added|replaced) ([\d.]+)/", ev[i][2]))}
    zero("头一次删的时候还没装入的", len(load - known))
    print(f"{t.impl}:扫描途中动了 {sum(ask < i < done for i in wrote)} 条,头一次删之前写出 {sum(i < gone[0] for i in wrote)} 条、日志 {sum(i < gone[0] for i in fed)} 条", flush=True)
    t.rec("对账之后", sorted(want.items())[:3])
