"""RPKI:协议版本协商、增量、两台服务器共用一对表、ROA 变化没有 import table 时 ROA 变化不重新过滤、断开与坏报文时不清已有记录。"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from common import head, link, wait_from  # noqa: E402

COVERS = ["RPKI-002", "RPKI-004", "RPKI-005", "RPKI-006", "FLT-028", "CFG-008"]
MUTATE = ("if rov() = ROA_INVALID then reject;", "")
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"

DUT = head(1) + f"""
roa4 table r4;
roa6 table r6;
protocol rpki rpki1 {{ roa4 {{ table r4; }}; roa6 {{ table r6; }}; remote "192.0.2.2" port 8282; retry 2; refresh 900; expire 172800; }}
protocol rpki rpki2 {{ roa4 {{ table r4; }}; roa6 {{ table r6; }}; remote "192.0.2.2" port 8283; retry 2; refresh 900; expire 172800; }}
function rov() -> enum roa {{
    case net.type {{
        NET_IP4: return roa_check(r4, net, bgp_path.last_nonaggregated);
        NET_IP6: return roa_check(r6, net, bgp_path.last_nonaggregated);
    }}
    return ROA_UNKNOWN;
}}
filter imp {{
    if rov() = ROA_INVALID then reject;
    if rov() = ROA_VALID then bgp_large_community.add((64500, 71, 1)); else bgp_large_community.add((64500, 71, 0));
    accept;
}}
protocol bgp up {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; {T} ipv4 {{ import filter imp; export none; }}; ipv6 {{ import filter imp; export none; next hop address 2001:db8:1::1; }}; }}
"""
PEER = head(2) + f"""
protocol static s4 {{ ipv4;
  route 198.51.100.0/24 unreachable; route 198.51.101.0/24 unreachable; route 198.51.102.0/25 unreachable;
  route 198.51.103.0/24 unreachable {{ bgp_path.prepend(65010); }}; route 203.0.113.0/24 unreachable; }}
protocol static s6 {{ ipv6; route 2001:db8:100::/48 unreachable; route 2001:db8:101::/48 unreachable; }}
protocol bgp d {{ local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; {T} ipv4 {{ import none; export all; }}; ipv6 {{ import none; export all; next hop address 2001:db8:1::2; }}; }}
"""
EMPTY_OK = {
    "增量更新后:ROA 变了、路由不变(没有配 import table):服务器 2 收到": "这一步没动服务器 2 的数据,也没断过连接,没有理由再去问它",
    "手工 reload in 之后:服务器 1 收到": "重载 BGP 只向 BGP 对端要路由,不问 ROA 服务器",
    "手工 reload in 之后:服务器 2 收到": "重载 BGP 只向 BGP 对端要路由,不问 ROA 服务器",
    "一台撤掉、另一台还有:服务器 2 收到": "这一步没动服务器 2 的数据,也没断过连接,没有理由再去问它",
    "恢复正常:服务器 2 收到": "这一步没动服务器 2 的数据,也没断过连接,没有理由再去问它",
    "回来时最高版本 1:服务器 2 收到": "这一步没动服务器 2 的数据,也没断过连接,没有理由再去问它",
}
ONE = [["198.51.100.0/24", 24, 64501], ["198.51.101.0/24", 24, 65000], ["198.51.102.0/24", 25, 64501], ["198.51.103.0/24", 24, 65010], ["2001:db8:100::/48", 48, 64501]]


def run(t):
    import time

    import lab
    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30", "2001:db8:1::1/64"], ["192.0.2.2/30", "2001:db8:1::2/64"])
    pids = {}

    def db(k, serial, roas, mode="ok"):
        f = f"{b.dir}/db{k}"
        with open(f + ".new", "w") as o:
            json.dump({"serial": serial, "roas": roas, "mode": mode}, o)
        os.rename(f + ".new", f)

    def serve(k, port, vmax):
        pids[k] = b.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "../rtr_server.py"), str(port), f"{b.dir}/db{k}", str(vmax), f"{b.dir}/log{k}"], cwd="/", output=f"{b.dir}/err{k}")["pid"]

    def heard(k):
        try:
            with open(f"{b.dir}/log{k}") as f:
                x = f.read()
            os.unlink(f"{b.dir}/log{k}")
            return x
        except OSError:
            return ""

    db(1, 5, ONE)
    db(2, 9, [["203.0.113.0/24", 24, 64501], ["198.51.100.0/24", 24, 64501]])
    serve(1, 8282, 2)
    d = t.dut(a, DUT)
    n = lambda k: f" {k} networks in table r4" in d("show route table r4 count").text
    # 两台都有的那条,先到的是最优:等第一台收完再开第二台,先后才固定
    lab.wait_until("第一台同步", lambda: n(4), 30)
    serve(2, 8283, 0)
    lab.wait_until("两台都同步", lambda: n(5) and d("show protocols").text.count("Established") >= 2, 30)
    t.peer(b, PEER)
    wait_from(d, "up", "203.0.113.0/24")
    wait_from(d, "up", "2001:db8:101::/48")

    def snap(w, f=None):
        if f:
            lab.wait_until(w, f, 30)
        time.sleep(1.5)
        t.routes(w + ":ROA", d("show route table r4").raw + "\n" + d("show route table r6").raw)
        t.routes(w + ":路由", d("show route all protocol up").raw)
        for k in (1, 2):
            t.rec(f"{w}:服务器 {k} 收到", heard(k))

    has = lambda p: f"{p} " in d("show route protocol up").text
    snap("初始")
    for k in (1, 2):
        t.times(f"协议 {k}", "\n".join(x for x in d(f"show protocols all rpki{k}").raw.split("\n") if "Refresh timer" not in x and "Retry timer" not in x and "Expire timer" not in x and "pdates:" not in x))
    # 101 的来源改对:INVALID→VALID;103 的改错:VALID→INVALID
    two = [r if r[0] not in ("198.51.101.0/24", "198.51.103.0/24") else [r[0], r[1], {"198.51.101.0/24": 64501, "198.51.103.0/24": 65011}[r[0]]] for r in ONE]
    db(1, 6, two)
    snap("增量更新后:ROA 变了、路由不变(没有配 import table)", lambda: "AS65011" in d("show route table r4").text)
    t.rec("警告", "\n".join(sorted({x.split("<WARN> ")[1] for x in d.log().split("\n") if "Automatic RPKI reload" in x})))
    t.cmd(d, "reload in up")
    snap("手工 reload in 之后", lambda: has("198.51.101.0/24") and not has("198.51.103.0/24"))
    # 100 在服务器 1 撤掉,服务器 2 还有:仍是 VALID
    db(1, 7, [r for r in two if r[0] != "198.51.100.0/24"])
    snap("一台撤掉、另一台还有")
    for mode in ("garbage", "error", "short"):
        db(1, {"garbage": 8, "error": 9, "short": 10}[mode], two, mode)
        time.sleep(3)
        t.routes(f"坏应答 {mode}:ROA 数", d("show route table r4 count").raw)
        x = heard(1)
        if not x:
            raise lab.Fail(f"{mode}:被测没来问过,坏应答没有发出去")
        t.rec(f"坏应答 {mode}:服务器 1 收到", x)
        # 坏应答之后它停在"等应答",再通知也不理。不重启的话,后面几种就都没测到
        db(1, 7, two)
        d("restart rpki1")
        lab.wait_until("重启后重新收齐", lambda: "Established" in d("show protocols rpki1").text and "AS65011" in d("show route table r4").text, 30)
        time.sleep(1)
        heard(1)
    db(1, 11, two + [["198.51.104.0/24", 24, 64501]])
    snap("恢复正常", lambda: "198.51.104.0/24" in d("show route table r4").text)
    db(1, 12, two)
    lab.wait_until("多加的那条撤掉", lambda: n(5), 30)
    os.kill(pids[1], 9)
    time.sleep(4)
    t.routes("服务器 1 没了:ROA 保留", d("show route table r4").raw)
    t.rec("服务器 1 没了:状态", d("show protocols rpki1").text.split("\n")[1].split()[6:])
    serve(1, 8282, 1)
    snap("回来时最高版本 1", lambda: d("show protocols rpki1").text.count("Established"))
    t.rec("版本", [x for x in d("show protocols all rpki1").text.split("\n") if "version" in x])
    # 反过来的次序:第二台先收完,第一台后到。两台都有的那条,最优要跟着换
    for k in (1, 2):
        d(f"disable rpki{k}")
    lab.wait_until("表清空", lambda: n(0), 10)
    d("enable rpki2")
    lab.wait_until("第二台先同步", lambda: n(2), 30)
    d("enable rpki1")
    snap("第二台先到", lambda: n(5))
