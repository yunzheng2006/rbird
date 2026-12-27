"""内核里留着上一次进程写的好默认时重新起动:它不许被删掉,也不许短暂盖成不可达。官方没有过空档而被测有,就判不一致。
"有那句":内核协议的导出过滤器拒掉不可达(平台模板的写法);"没那句":export all。
每种都是强杀(内核里的留着)以后再起动。忙:静态多二十万条,同核有六个进程抢。"""
import re, sys, time
sys.path.insert(0, __import__("os").path.dirname(__import__("os").path.dirname(__import__("os").path.abspath(__file__))))
from common import head, link  # noqa: E402
COVERS = []


def conf(v, skip, many):
    z, n1, n2, k = ("0.0.0.0/0", "192.0.2.2", "192.0.2.9", 32) if v == 4 else ("::/0", "2001:db8::2", "2001:db8::9", 128)
    bulk = ""
    if many:
        one = (lambda i: f"10.{i >> 13 & 255}.{i >> 5 & 255}.{(i & 31) << 3}/29") if v == 4 else (lambda i: f"2001:db8:{1 + (i >> 16):x}:{i & 65535:x}::/64")
        bulk = f"protocol static bulk {{ ipv{v} {{ table master{v}; }}; " + " ".join(f"route {one(i)} blackhole;" for i in range(200_000)) + " }\n"
    out = "export filter { if dest = RTD_UNREACHABLE then reject; accept; };" if skip else "export all;"
    return head() + f"""ipv{v} table egress{v};
protocol pipe egress_pipe{v} {{ table master{v}; peer table egress{v}; import none; export filter {{ if net = {z} then accept; reject; }}; }}
protocol kernel egress_kernel{v} {{ kernel table 1002; scan time 60; metric 2200; ipv{v} {{ table egress{v}; import none; {out} }}; }}
protocol static dflt {{ ipv{v} {{ table master{v}; }}; route {z} recursive {n2}; }}
""" + bulk + f"""protocol static underlay {{ ipv{v} {{ table master{v}; preference 250; }}; route {n1}/{k} via "e0"; route {n2}/{k} via {n1}%e0 onlink; }}
"""


def steps(path):
    out, at = [], None
    for x in open(path):
        m = re.match(r"\[?(\d{4}-\d\d-\d\dT)?(\d\d):(\d\d):(\d\d)\.(\d+)\]?\s*(.*)", x)
        if m: at, x = (int(m[2]) * 3600 + int(m[3]) * 60 + int(m[4])) * 1000 + int(m[5][:3]), m[6]
        if "table 1002" in x and "default" in x: out.append(("删" if x.startswith("Deleted") else "写", "不可达" if "unreachable" in x else "能用", at))
    return out


def run(t):
    import lab
    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "e0", "e0", ["192.0.2.1/32", "2001:db8::1/128"], ["192.0.2.2/32", "2001:db8::2/128"], 1)
    d = t.dut(a, conf(4, True, False), start=False)
    n = 0
    plan = [(v, True, "", many) for many in (False, True) for v in (4, 6)] + [(4, True, "-R", False), (4, False, "", False)]
    for v, skip, r, many in plan:
        show = lambda: a.sh(["ip", f"-{v}", "route", "show", "table", "1002"], check=False)  # 第一条写进去之前表还不存在,ip 会报错
        good = lambda: "e0" in show() and "unreachable" not in show()
        d.write(conf(v, skip, many)); d.args = []; d.start(); lab.wait_until("第一次写好", good, 90)
        hog = [a.ask(op="spawn", argv=["sh", "-c", "while :; do :; done"], cwd="/run", output="/dev/null")["pid"] for _ in range(6)] if many else []
        seen, ms = [], []
        for _ in range(10):
            d.kill()
            if not good(): raise lab.Fail("强杀以后内核里的没了,测不出东西")
            n += 1; f = f"/run/listen{n}"
            m = a.ask(op="spawn", argv=["ip", f"-{v}", "-ts", "monitor", "route"], cwd="/run", output=f)["pid"]
            time.sleep(.3); d.args = [r] if r else []; d.start(); time.sleep(8 if many else 1.8)
            lab.wait_until("最后是能用的", good, 60); time.sleep(.3)
            a.sh(["kill", str(m)]); s = steps(a.path(f))
            seen.append(" → ".join(x + y for x, y, _ in s) or "没动过")
            # 没有能用的默认的时段:从删掉能用的、或写成不可达,到下一次写能用
            bad = None
            for x, y, at in s:
                if (x, y) == ("写", "能用"):
                    if bad is not None: ms.append(at - bad)
                    bad = None
                elif bad is None: bad = at
        for p in hog: a.sh(["kill", str(p)])
        d.stop(); a.run(["ip", f"-{v}", "route", "flush", "table", "1002"])
        print(f"{d.impl} v{v} {'有那句' if skip else '没那句'} {r or '普通起动'}{' 忙' if many else ''}:" + ";".join(f"{seen.count(x)} 次 {x}" for x in sorted(set(seen))) + f";没有能用默认 {ms} 毫秒", file=sys.stderr, flush=True)
        t.rec(f"v{v} {'有那句' if skip else '没那句'} {r or '普通起动'}{' 忙' if many else ''}:内核里一直有能用的默认", not ms)
