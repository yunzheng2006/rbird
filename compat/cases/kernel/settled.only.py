"""`show status kernel [wait [timeout N]]`:内核写完没有、积压多少、等到写完。只跑 rbird。

旁边另一个命名空间反复占住整机共用的内核锁,让写内核明显落后;每次等待返回成功后立刻看内核表,不许差一条。
"""
import os
import re
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from commitlib import need  # noqa: E402
from common import head, link  # noqa: E402

COVERS = ["KRN-019", "KRN-020", "KRN-021", "KRN-022"]
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
ASK, WAIT = "show status kernel", "show status kernel wait"


def nets(a, n):
    return [f"{a + (i >> 16)}.{i >> 8 & 255}.{i & 255}.0/24" for i in range(n)]


def chain():
    """四级 pipe,每级一条递归静态,靠上一级 pipe 过来的路由解析;最后一级写进 3102。头上一变,后果要传完八步。"""
    s = ""
    for k in range(1, 5):
        up = "master4" if k == 1 else f"c{k - 1}"
        dep = "198.18.201.1" if k == 1 else f"198.18.21{k - 1}.1"
        s += f"""ipv4 table c{k};
protocol static r{k} {{ igp table {up}; ipv4 {{ table {up}; }}; route 198.18.21{k}.0/24 recursive {dep}; }}
protocol pipe cp{k} {{ table {up}; peer table c{k}; import none; export where net ~ [ 198.18.0.0/16+ ]; }}
"""
    return s + "protocol kernel k6 { ipv4 { table c4; export where dest = RTD_UNICAST; }; kernel table 3102; scan time 600; }\n"


def conf(own, extra="", off=""):
    r = " ".join(f"route {x} unreachable;" for x in own)
    return head(1) + f"""ipv4 table side;
protocol static many {{ ipv4; {r} }}
protocol static far {{ ipv4; route 198.18.200.0/24 recursive 198.18.201.1; route 198.18.201.0/24 via 192.0.2.2; {extra} }}
protocol pipe pp {{ table master4; peer table side; import none; export where net ~ [ 198.18.0.0/16+, 20.0.0.0/16+ ]; }}
protocol kernel k4 {{ ipv4 {{ export all; }}; kernel table 3100; scan time 600; }}
protocol kernel k5 {{ {off} ipv4 {{ table side; export all; }}; kernel table 3101; scan time 600; }}
protocol bgp up {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; {T} ipv4 {{ import all; export none; }}; }}
""" + chain()


def peer(n):
    r = " ".join(f"route {x} unreachable;" for x in nets(40, n))
    return head(2) + f"""protocol static s {{ ipv4; {r} }}
protocol bgp d {{ local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; {T} ipv4 {{ import none; export all; }}; }}
"""


def run(t):
    import lab

    a, b, h = t.lab.node("a"), t.lab.node("b"), t.lab.node("h")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"])
    d, p = t.dut(a, conf(nets(20, 100))), t.peer(b, peer(50))

    def kern(tb):
        return {ln.split()[1] if ln.split()[0] in ("unreachable", "blackhole", "prohibit") else ln.split()[0] for ln in a.sh(["ip", "-4", "route", "show", "table", str(tb), "proto", "bird"], check=False).split("\n") if ln.strip()}

    def line(name):
        r = next((x for x in d(ASK).text.split("\n") if x.split()[:1] == [name]), None)
        need(r, f"`{ASK}` 里没有 {name}:{d(ASK).raw}")
        return r

    def num(name, what):
        m = re.search(rf"{what} (\d+)", line(name))
        need(m, f"{name} 一行没有 {what}:{line(name)}")
        return int(m[1])

    d.wait_proto("up")
    lab.wait_until("初始写完", lambda: "198.18.200.0/24" in kern(3101) and len(kern(3100)) >= 150, 30)
    r = d(WAIT)
    need(r.code == 32, f"空闲时等待应立刻成功:{r.raw}")
    need("synced" in line("k4") and num("k4", "pending") == 0 and num("k4", "failed") == 0 and "3100" in line("k4"), f"空闲时一行不对:{line('k4')}")
    need(d.birdc("show", "status", "kernel", "wait")[0] == 0, "官方 birdc 用不了")
    need(d("show status").text.split("\n")[-1] == "Daemon is up and running", "show status 变了")
    t.rec("空闲", "通过")

    # 占锁:装 30 万条再删网卡,一次占住几百毫秒,循环
    gen = "print('link add hog0 type dummy'); print('link set hog0 up'); [print(f'route add {20 + (i >> 16)}.{i >> 8 & 255}.{i & 255}.0/24 dev hog0 table 3999') for i in range(300000)]"
    h.ask(op="spawn", argv=["sh", "-c", f'while :; do python3 -c "{gen}" | ip -batch -; ip link del hog0; done'], cwd="/", output="/dev/null")
    late = timeouts = 0
    for i in range(16):
        # 单数轮大增、双数轮大删;每四轮让 BGP 一侧也大变
        big = i % 2 == 0
        own = nets(20, 20000) if big else nets(20, 100)
        d.write(conf(own))
        need(d("configure").code in (3, 4), "configure 没有成功")
        r0 = d(f"{WAIT} timeout 0")
        now = kern(3100)
        full = set(own) <= now and not (set(nets(20, 20000)) - set(own)) & now  # 该有的都在,该删的都没了
        if r0.code >= 8000:
            timeouts += 1
            need(r0.code == 8012, f"超时的编号应是 8012:{r0.raw}")
            m = re.search(r"pending (\d+)", r0.text)
            need(m and int(m[1]) > 0, f"超时没有说还剩多少:{r0.raw}")
        else:
            need(full, f"第 {i} 轮:timeout 0 说写完了,内核却不对(有 {len(now)} 条)")
        if "behind" in line("k4"):
            late += 1
        r = d(f"{WAIT} timeout 60")
        now, side = kern(3100), kern(3101)
        need(r.code < 8000, f"第 {i} 轮:没等到:{r.raw}")
        need(set(own) <= now, f"第 {i} 轮:等待已返回,内核少 {len(set(own) - now)} 条")
        need(big or not (set(nets(20, 20000)) - set(own)) & now, f"第 {i} 轮:等待已返回,该删的还在内核里")
        need({x for x in own if x.startswith("20.0.")} <= side and "198.18.200.0/24" in side, f"第 {i} 轮:经 pipe 的那张表没跟上")
        if i % 4 == 3:
            k = 8000 if i % 8 == 3 else 50
            p.write(peer(k))
            p("configure")
            lab.wait_until("路由表收齐", lambda: f"{k} of " in d("show route protocol up count").text, 40)
            r = d(f"{WAIT} timeout 60")
            got = {x for x in kern(3100) if x.startswith("40.")}
            need(r.code < 8000 and got == set(nets(40, k)), f"第 {i} 轮:BGP 应有 {k} 条,内核有 {len(got)} 条:{r.raw}")
    need(late > 0 and timeouts > 0, f"16 轮里没有一次看到落后({late})或超时({timeouts}),这个用例没测到东西")
    t.rec("占锁时大批增删", "通过")

    # 递归下一跳随接口变化:等待返回时后果已经落地
    a.ip("link set eth0 down")
    lab.wait_until("路由表已变", lambda: "unreachable" in d("show route 198.18.200.0/24").text, 10)
    need(d(f"{WAIT} timeout 60").code < 8000, "没等到")
    need("unreachable 198.18.200.0/24" in a.sh(["ip", "route", "show", "table", "3101"]), "接口断开的后果还没写进内核")
    need(not kern(3102), "四级链条:头上断了,末级内核表还有路由")
    a.ip("link set eth0 up")
    # 头上那条来回切:每次等待返回后,末级要么全有要么全无
    for i in range(20):
        d("disable far" if i % 2 == 0 else "enable far")
        need(d(f"{WAIT} timeout 60").code == 32, "没等到")
        got = {x for x in kern(3102) if x.startswith("198.18.21")}
        want = set() if i % 2 == 0 else {f"198.18.21{k}.0/24" for k in range(1, 5)}
        need(got == want, f"第 {i} 次切换:等待已返回,四级链条的末级是 {sorted(got)}")
    t.rec("接口变化与四级链条", "通过")

    # 等的时候不挡别人;断开的不留下;对端持续改动时也能返回
    d.write(conf(nets(20, 20000)))
    d("configure")
    res = []
    ths = [threading.Thread(target=lambda: res.append(d(f"{WAIT} timeout 60").code)) for _ in range(5)]
    for x in ths:
        x.start()
    slow = 0
    for _ in range(20):
        t0 = time.monotonic()
        need(d("show status").code == 13, "等待期间 show status 不对")
        slow = max(slow, time.monotonic() - t0)
    for x in ths:
        x.join(90)
    need(slow < 1 and len(res) == 5 and max(res) < 8000, f"等待期间别的客户端最慢 {slow:.2f} 秒,五个等待的结果 {res}")
    fds = lambda: len(os.listdir(f"/proc/{d.pid()}/fd"))
    f0 = fds()
    look = lambda: sorted((os.readlink(f"/proc/{d.pid()}/fd/{x}"), x) for x in os.listdir(f"/proc/{d.pid()}/fd") if os.path.lexists(f"/proc/{d.pid()}/fd/{x}"))
    v0, at0 = look(), len(d.log())
    d.write(conf(nets(20, 100)))
    d("configure")
    cs = [d.ctl() for _ in range(5)]
    for c in cs:
        c.send(f"{WAIT} timeout 60")
        c.close()
    try:
        lab.wait_until("断开的收回", lambda: fds() <= f0, 20)
    except Exception:
        v1 = look()
        print("描述符", f0, len(v1), "多", [x for x in v1 if x not in v0], "少", [x for x in v0 if x not in v1])
        print(a.sh(["ss", "-xanp"], check=False)[-2500:], a.sh(["ss", "-tanp"], check=False))
        print(d.log()[max(0, at0 - 600):][:3000], d("show status load").text, d("show protocols").text)
        raise
    stop = threading.Event()

    def churn():
        k = 0
        while not stop.is_set():
            p("disable s" if k % 2 else "enable s")
            k += 1
            time.sleep(0.05)

    x = threading.Thread(target=churn, daemon=True)
    x.start()
    r = d(f"{WAIT} timeout 30")
    stop.set()
    x.join()
    p("enable s")
    need(r.code < 8000, f"对端持续改动时等不到头:{r.raw}")
    c = d.ctl()
    c("restrict")
    need(c(ASK).code < 8000, "受限模式下不能查询")
    t.rec("并发、断开、持续改动", "通过")

    # 内核拒绝的:与超时分得开。停用的写 down
    d.write(conf(nets(20, 100), extra="route 198.18.50.0/24 via 192.0.2.2 { krt_prefsrc = 203.0.113.9; };", off="disabled;"))
    d("configure")
    r = d(f"{WAIT} timeout 60")
    need(r.code == 8013 and re.search(r"failed [1-9]", r.text), f"内核拒绝了一条,等待却没说:{r.raw}")
    need(num("k4", "failed") == 1 and num("k4", "pending") == 0, f"被拒绝的条数不对:{line('k4')}")
    need("down" in line("k5"), f"停用的协议应写 down:{line('k5')}")
    t.rec("被拒绝、停用", "通过")
