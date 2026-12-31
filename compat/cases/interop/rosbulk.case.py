"""与 RouterOS 7(CHR)大表互通:对方发来三万条,我方发全表并在途中改动;保持时间 300;双方各自主动断开、重连。

三万条由另一台官方 bird 交给 RouterOS 转来,属性各式各样;全表由 inject.py 灌进被测。v6 会话从头到尾不动,看它在满负荷下撑过保持时间。
RouterOS 的全表太大,不整份取:比总条数、带新版本号的条数和抽样的属性,应有的样子以源头最后发出的为准。

FULL=条数(默认 100 万);HOLD=v6 会话至少开几秒(默认 330,只验用例本身时可设 0)。镜像与环境见同目录 routeros.case.py;给 CHR 的内存 ROS_MEM(默认 3072 MiB)。
"""
import hashlib
import importlib.util
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, ".."), os.path.join(HERE, "../load")]
from common import head, link  # noqa: E402

COVERS = []
EMPTY_OK = {
    "开始:抽样里不对的": "要的就是没有",
    "改动之后:RouterOS 里新版本的条数与源头差": "要的就是一条不差",
    "改动之后:抽样里不对的": "要的就是没有",
    "我方重连后:RouterOS 里新版本的条数与源头差": "要的就是一条不差",
    "我方重连后:抽样里不对的": "要的就是没有",
    "对方重连后:RouterOS 里新版本的条数与源头差": "要的就是一条不差",
    "对方重连后:抽样里不对的": "要的就是没有",
    "我方断开后各剩几条": "后一项是我方表里从它学来的,会话停了就该是 0",
    "v6 会话撑过保持时间,一直没断": "中间一项是断过几次,要的就是 0",
}
ALONE = True
MUTATE = ("bgp_large_community.add((64500, 1, 1));", "bgp_large_community.add((64500, 1, 2));")
FULL = int(os.environ.get("FULL", "1000000"))
AS, MANY = 4200000002, 30000
OUT = os.path.join(HERE, "../../../out")
T = "connect delay time 1; connect retry time 2; error wait time 1, 4; error forget time 1;"
DUT = head() + f"""debug protocols {{ states }};
filter out {{ if source = RTS_STATIC then bgp_large_community.add((64500, 1, 1)); accept; }}
protocol static s1 {{ ipv4; route 198.18.1.0/24 unreachable {{ bgp_path.prepend(4200000009); }}; }}
protocol static s6 {{ ipv6; route 2001:db8:a::/48 unreachable; }}
protocol bgp full {{ local 192.0.2.9 as 64500; neighbor 192.0.2.10 as 64501; passive; {T} ipv4 {{ import all; export none; }}; }}
protocol bgp ros {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as {AS}; hold time 300; {T} ipv4 {{ import all; export filter out; }}; }}
protocol bgp ros6 {{ local 2001:db8::1 as 64500; neighbor 2001:db8::2 as {AS}; hold time 300; {T} ipv6 {{ import all; export filter out; }}; }}
"""


def feeder():
    """给 RouterOS 的三万条:五百种属性。"""
    out = []
    for i in range(MANY):
        k, a = i % 500, (100 << 24 | 64 << 16) + i * 16
        out.append(f"route {a >> 24}.{a >> 16 & 255}.{a >> 8 & 255}.{a & 255}/28 unreachable {{ bgp_med = {k}; bgp_community.add((65010, {k})); bgp_large_community.add(({4200000100 + k % 7}, {k}, 3));"
                   + (f" bgp_path.prepend({4200000300 + k});" if k % 3 else "") + (" bgp_origin = ORIGIN_INCOMPLETE;" if k % 5 == 0 else "") + " };")
    return head(3) + "protocol static s { ipv4; " + "\n".join(out) + f" }}\nprotocol bgp r {{ local 192.0.2.3 as 64503; neighbor 192.0.2.2 as {AS}; {T} ipv4 {{ import none; export where source = RTS_STATIC; }}; }}\n"


BGP = "/routing/bgp/connection/add instance=i1 local.role=ebgp hold-time=5m keepalive-time=1m40s"
SETUP = f"""/ip/address/add address=192.0.2.2/29 interface=ether2
/ipv6/address/add address=2001:db8::2/64 interface=ether2 advertise=no
/ipv6/route/add dst-address=2001:db8:b::/48 blackhole
/routing/filter/rule/add chain=out rule="accept"
/routing/filter/rule/add chain=nothing rule="reject"
/routing/bgp/instance/add name=i1 as={AS} router-id=192.0.2.2
{BGP} name=c3 remote.address=192.0.2.3 remote.as=64503 local.address=192.0.2.2 afi=ip output.filter-chain=nothing
{BGP} name=c1 remote.address=192.0.2.1 remote.as=64500 local.address=192.0.2.2 afi=ip output.filter-chain=out
{BGP} name=c6 remote.address=2001:db8::1 remote.as=64500 local.address=2001:db8::2 afi=ipv6 output.redistribute=static output.filter-chain=out"""


def run(t):
    import lab
    import norm
    from stress import nets

    sp = importlib.util.spec_from_file_location("routeros", os.path.join(HERE, "routeros.case.py"))
    base = importlib.util.module_from_spec(sp)
    sp.loader.exec_module(base)
    os.makedirs(OUT, exist_ok=True)
    a, b, f = (t.lab.node(x) for x in "abf")
    link(a, b, "eth0", "eth0", ["192.0.2.1/29", "2001:db8::1/64"], [], 1)
    link(a, b, "eth1", "eth1", [], [], 2)
    link(a, f, "eth2", "eth0", ["192.0.2.9/30"], ["192.0.2.10/30"], 3)
    ros = base.Ros(b, int(os.environ.get("ROS_MEM", "3072")))
    b.ip("addr add 192.0.2.3/29 dev br0")
    for x in SETUP.split("\n"):
        if out := ros(x).strip():
            print(f"RouterOS:{x[:60]} → {out[:300]}")
    t.peer(b, feeder())
    d = t.dut(a, DUT)
    src = f"{f.dir}/inj"
    cmd = lambda x: open(src + ".cmd", "w").write(x)
    cmd("quiet")
    f.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "../load/inject.py"), "192.0.2.10", "64501", "192.0.2.9", str(FULL), src], cwd="/", output=f"{f.dir}/err")

    def read(p):
        try:
            with open(p) as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return {}

    def many(where):
        """RouterOS 里符合条件的条数。"""
        r = ros(f"/routing/route/print count-only where bgp {where}", must=False).strip()
        # 取不到数不能当成一个数:两边一样地取不到,比出来还是"一致"
        assert r.isdigit(), f"RouterOS 没给出条数({where}):{r[:300]}"
        return int(r)

    def slow(where):
        """同上,给要逐条匹配的条件用:百万条要两三分钟,而 RouterOS 的接口一次最多做 60 秒,所以让它在后台数。"""
        ros(":global cnt \"wait\"")
        ros(f":execute script={{:global cnt; :set cnt [/routing/route/print count-only where bgp {where}]}}")
        got = lambda: ros(":global cnt; :put $cnt", must=False).strip()
        lab.wait_until(f"RouterOS 数完({where})", lambda: got().isdigit(), 420, 3)
        return int(got())

    def calm():
        """RouterOS 处理完了:CPU 连着几次都闲。途中改动时总条数不变,看条数看不出它还在忙。"""
        seen, t0 = [], time.monotonic()

        def idle():
            seen.append(int(json.loads(ros.get("/system/resource"))["cpu-load"]))
            return len(seen) >= 5 and max(seen[-5:]) <= 5

        lab.wait_until("RouterOS 闲下来", idle, 300, 1)
        return time.monotonic() - t0

    est = lambda n: "Established" in d(f"show protocols {n}").text
    num = lambda q: int(d(q).text.split("\n")[0].split()[0])
    mine = lambda: num("show route protocol ros count")
    want = MANY + FULL + 2  # 对方转的;我方发的全表、一条 v4 静态、一条 v6 静态

    def back(w, limit=300):
        """两边都收齐,并且对得上源头最后发出的。"""
        t0, n = time.monotonic(), 0
        try:
            lab.wait_until(w + ":我方收齐", lambda: est("ros") and mine() == MANY, limit, 1)
            t1 = time.monotonic() - t0
            while (n := many("")) != want and time.monotonic() - t0 < limit:
                time.sleep(2)
        except lab.Timeout:
            print(d("show protocols").text, d.log()[-1500:], ros.get("/routing/bgp/session")[:2500], ros("/log/print without-paging", must=False)[-2500:], sep="\n--\n")
            raise
        print(f"{t.impl}:{w}:我方 {t1:.0f} 秒收齐,RouterOS {time.monotonic() - t0:.0f} 秒 {n} 条;CHR 空闲内存 {json.loads(ros.get('/system/resource')).get('free-memory')};{time.strftime('%T')}")
        t.rec(w + ":RouterOS 的 BGP 路由条数", n)
        got = norm.routes(norm.times(d("show route protocol ros all").raw))
        # 太长,只比校验值;全文留在 out/ 里,不一致时去那里找差在哪
        with open(f"{OUT}/rosbulk.{t.impl}.{w}.txt", "w") as fh:
            fh.write(got)
        t.rec(w + ":我方收到的三万条", (got.count("BGP.as_path"), hashlib.sha256(got.encode()).hexdigest()))
        t.routes(w + ":其中五条", "\n".join(d(f"show route 100.64.{i}.0/28 protocol ros all").raw for i in range(5)))
        last = read(src + ".last")
        fresh = sum(v > 0 for k, v in enumerate(last) for _ in range(min(6, FULL - k * 6)))
        if fresh:
            rest, t0 = calm(), time.monotonic()
            n = slow(r'bgp.as-path~",7[0-9][0-9][0-9][0-9]\$"')
            print(f"{t.impl}:{w}:等它闲下来 {rest:.0f} 秒;RouterOS 里新版本 {n} 条,源头最后发出 {fresh} 条;数了 {time.monotonic() - t0:.0f} 秒")
            if n != fresh:
                # 只是慢的话再数就对了;真丢了更新,再数还是少
                n = slow(r'bgp.as-path~",7[0-9][0-9][0-9][0-9]\$"')
                print(f"{t.impl}:{w}:再数一遍 {n} 条")
            t.rec(w + ":RouterOS 里新版本的条数与源头差", n - fresh)
            assert n == fresh, f"{w}:新版本少了 {fresh - n} 条"
        rows, bad = list(nets(FULL)), []
        step = FULL // 24
        for k in [*range(0, FULL, step), FULL - 1, *[i * 6 for i, v in enumerate(last) if v][:12]]:
            p = ".".join(map(str, rows[k][1:])) + ".0/24"
            g = [r for r in json.loads(ros.get(f"/routing/route?dst-address={p}") or "[]") if "bgp.as-path" in r]
            path = g[0]["bgp.as-path"].split(",") if g else []
            v = last[k // 6]
            if len(g) != 1 or path[:2] != ["64500", "64501"] or (path[-1] != str(70000 + v) if v else path[-1][:1] == "7" and len(path[-1]) == 5) or f"65010:{k // 6 % 60000}" not in g[0].get("bgp.communities", ""):
                bad.append((p, v, g))
        t.rec(w + ":抽样里不对的", bad)
        g = [r for r in json.loads(ros.get("/routing/route?dst-address=198.18.1.0/24") or "[]")]
        t.rec(w + ":我方静态那条的属性", sorted((k, v) for r in g for k, v in r.items() if k.startswith("bgp.") and "id" not in k and "session" not in k))

    def why(n):
        """这次断开、重连,日志里我方怎么说;时刻去掉。"""
        return "\n".join(re.sub(r"^\S+ \S+ ", "", x) for x in d.log()[n:].split("\n") if "> ros:" in x)

    lab.wait_until("两条会话", lambda: est("ros") and est("ros6"), 90, 0.5)
    t0 = time.monotonic()
    lab.wait_until("全表进来", lambda: num("show route protocol full count") == FULL, 180, 1)
    lab.wait_until("源头停稳", lambda: os.path.exists(src + ".last"), 30, 0.5)
    back("开始")
    keep = ("name", "remote.capabilities", "local.capabilities", "established", "hold-time", "keepalive-time", "remote.as", "local.as", "remote.afi", "local.afi", "remote.hold-time")
    t.rec("RouterOS 看会话", sorted(json.dumps({k: v for k, v in x.items() if k in keep}, sort_keys=True) for x in json.loads(ros.get("/routing/bgp/session"))))
    for n in ("ros", "ros6"):
        t.times(f"协商结果 {n}", "\n".join(x for x in d(f"show protocols all {n}").raw.split("\n") if not re.search(r"pdates:|ithdraws:|messages|timer:", x)))
        t.rec(f"{n} 的保持时间", re.findall(r"Hold timer: .*/(\d+)", d(f"show protocols all {n}").text))
    # 边发边改
    cmd("churn")
    time.sleep(6)
    cmd("quiet")
    lab.wait_until("源头停下", lambda: read(src).get("phase") == "quiet" and read(src).get("last_at", [0])[0] == read(src).get("rounds"), 60, 0.5)
    lab.wait_until("表又齐了", lambda: num("show route protocol full count") == FULL, 60, 0.5)
    time.sleep(20)
    back("改动之后")
    # 我方断开、重连
    n = len(d.log())
    d("disable ros")
    lab.wait_until("RouterOS 清掉我方的", lambda: many("") == MANY + 1, 120, 1)
    t.rec("我方断开后各剩几条", (many(""), mine()))
    d("enable ros")
    back("我方重连后")
    t.rec("我方断开重连的日志", why(n))
    # 对方断开、重连
    n = len(d.log())
    ros("/routing/bgp/connection/disable c1")
    lab.wait_until("我方清掉对方的", lambda: not est("ros") and mine() == 0, 60, 0.5)
    lab.wait_until("RouterOS 清掉我方的", lambda: many("") == MANY + 1, 120, 1)
    seen = why(n)  # 对方停着时我方反复去连,次数取决于时机,只取断开那几行
    t.rec("对方断开时我方的日志", "\n".join(seen.split("\n")[:4]))
    ros("/routing/bgp/connection/enable c1")
    back("对方重连后")
    while time.monotonic() - t0 < float(os.environ.get("HOLD", "330")):
        time.sleep(5)
    t.rec("v6 会话撑过保持时间,一直没断", (est("ros6"), len(re.findall(r"ros6: State changed to (?:stop|down|flush)", d.log())), "2001:db8:b::/48" in d("show route protocol ros6").text))
    print(f"{t.impl}:v6 会话开了 {time.monotonic() - t0:.0f} 秒")
