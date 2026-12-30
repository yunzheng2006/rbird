"""RTR 服务器问了一个字节也不回就断开,分得清是哪种(RPKI-002):

一 这一刻正好停了:断开以后没人听,一秒后才起来。要用版本 2 收齐,ASPA(只有版本 2 才有)也要有
二 一个地址后面有许多台,连着的那台撤了:断开以后马上连上另一台好的。同上
三 只会老版本、不认识就断开的(有的公开服务器就是这样:版本 2 不回一个字节就断,版本 1、0 正常答):要能降到 1 收齐。
   冷启动、重启协议、断线重连三种都看:前两种 5 秒内收齐;重连时 ROA 一直在、不再从 2 试、协议不自己重启

官方没有回音时不降版:前两种等一个 retry 用原来的版本再来,第三种一直收不齐。所以只跑 rbird,用时印出来。
"""
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from common import head, link  # noqa: E402

COVERS = ["RPKI-002"]
DUT = head(1) + """
aspa table at;
roa4 table r4;
protocol rpki rp { debug all; aspa { table at; }; roa4 { table r4; }; remote "192.0.2.2" port 8282; retry 2; refresh 900; expire 172800; }
"""
CUTS = 5
EMPTY_OK = {
    "断线重连:表里缺过没有": "缺 0 次才对;看了多少次另有下限,不够五十次就不过",
    "断线重连:协议自己重启过没有": "0 次才对;同一段日志里要数得到每次重连,数不到就不过",
}


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"])
    b.sh(["ip", "link", "set", "lo", "up"])
    with open(f"{b.dir}/db", "w") as f:
        json.dump({"serial": 5, "roas": [["203.0.113.0/24", 24, 64501]], "aspas": [[64603, [64501]]]}, f)
    n = [0]

    def spawn(*x):
        n[0] += 1
        return b.ask(op="spawn", argv=["python3", "-B", *map(str, x)], cwd="/", output=f"{b.dir}/err{n[0]}")["pid"]

    def serve(port, vmax=2, how="error"):
        pid = spawn(f"{HERE}/../rtr_server.py", port, f"{b.dir}/db", vmax, f"{b.dir}/log", how)
        lab.wait_until(f"{port} 在监听", lambda: heard(port), 10)
        return pid

    def heard(port):
        return bool(b.sh(["ss", "-Hltn", f"sport = :{port}"]).strip())

    def kill(pid):
        b.sh(["kill", "-9", str(pid)])
        lab.wait_until("端口空出", lambda: not heard(8282), 10)

    asked = lambda: re.findall(r"^版本 (\d)", open(f"{b.dir}/log").read(), re.M)
    # 老服务器先在,冷启动就碰上它
    pid = serve(8282, 1, "close")
    t0 = time.monotonic()
    d = t.dut(a, DUT)
    roa = lambda: "203.0.113.0/24" in d("show route table r4").text
    aspa = lambda: "64603 " in d("show route table at").text
    version = lambda: re.search(r"Protocol version:\s+(\d)", d("show protocols all rp").text)[1]

    def until(ok, limit=5):
        while time.monotonic() - t0 < limit:
            if ok():
                return time.monotonic() - t0
            time.sleep(0.01)
        return None

    def expect(name, got, want):
        t.rec(name, got)
        if got != want:
            raise lab.Fail(f"{name}:{got},该是 {want}")

    def old(name):
        s = until(roa)
        if s is None:
            raise lab.Fail(f"{name}:5 秒没收齐")
        print(f"老服务器,{name}:{s:.2f} 秒收齐")
        expect(f"{name}:问过的版本", asked(), ["2", "2", "1"])
        expect(f"{name}:用的版本", version(), "1")

    old("冷启动")
    open(f"{b.dir}/log", "w").close()
    t0 = time.monotonic()
    d("restart rp")
    old("重启协议")

    # 断线重连:隔一会儿断一次,一直盯着表
    open(f"{b.dir}/log", "w").close()
    was, seen, missing, worst = len(d.log()), 0, 0, 0.0
    for k in range(CUTS):
        kill(pid)
        t0, back, up = time.monotonic(), None, False
        while time.monotonic() - t0 < 12 and back is None:
            # 单数次先空着一秒,重连要先吃几次闭门羹
            if not up and time.monotonic() - t0 > k % 2:
                pid, up = serve(8282, 1, "close"), True
            seen, missing = seen + 1, missing + (not roa())
            if up and "Established" in d("show protocols rp").text and len(asked()) > k:
                back = time.monotonic() - t0
            time.sleep(0.01)
        if back is None:
            raise lab.Fail(f"第 {k + 1} 次断线以后 12 秒没连回来")
        worst = max(worst, back)
    print(f"老服务器,断线重连 {CUTS} 次:最慢 {worst:.2f} 秒,看表 {seen} 次,缺 {missing} 次")
    if seen < 50:
        raise lab.Fail(f"表只看了 {seen} 次")
    expect("断线重连:表里缺过没有", missing, 0)
    expect("断线重连:问过的版本", sorted(set(asked())), ["1"])
    late = d.log()[was:]
    expect("断线重连:协议自己重启过没有", len(re.findall(r"rp: (?:Shutting down|State changed to down)", late)), 0)
    if late.count("synchronized") + late.count("Established state") < CUTS:
        raise lab.Fail("日志里看不到重连,上一项不算数")

    # 好服务器,头一条连接一个字节不回就断
    good = serve(8283)
    for how, what, limit in (("gone", "断开以后没人听", 6), ("other", "断开以后马上连上另一台", 2)):
        kill(pid)
        open(f"{b.dir}/log", "w").close()
        pid = spawn(f"{HERE}/../rtr_gone.py", how)
        lab.wait_until("在监听", lambda: heard(8282), 10)
        t0 = time.monotonic()
        d("restart rp")
        if how == "gone":
            lab.wait_until("停了", lambda: not heard(8282), 10)
            time.sleep(1)
            pid = serve(8282)
        s = until(lambda: roa() and aspa(), limit)
        print(f"{what}:{'没收齐' if s is None else f'{s:.2f} 秒收齐'},版本 {version()}")
        expect(f"{what}:ROA 和 ASPA 都有", s is not None, True)
        expect(f"{what}:用的版本", version(), "2")
        expect(f"{what}:好的那台被问的版本", sorted(set(asked())), ["2"])
    b.sh(["kill", "-9", str(good)])
