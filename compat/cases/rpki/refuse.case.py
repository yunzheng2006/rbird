"""RPKI:服务器不认识版本 2 时的几种反应。断开(FIN、RST)、不理、回错误码 4(报文写版本 1 或 0)。

看按什么次序试哪几版、几秒收齐、收齐之后断线再来用哪版。预计与官方不同(RPKI-002,有意的):前三种官方不降版;第一个地址连不上、或连得上但哪一版都不回时,官方不换第二个。"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from common import head, link  # noqa: E402

COVERS = ["RPKI-002", "RPKI-007"]
MUTATE = ("retry 6;", "retry 6; max version 0;")
# 有意与官方不同的(docs/modules/rpki.md)。每项写死官方和 rbird 各该是什么,各对各的查;不是自己那份的照原样比出来
DIFF = {
    "close:按次序试过的版本": (["2"], ["2", "1"]),
    "close:几秒收齐": ("没收齐", "3 秒内"),
    "reset:按次序试过的版本": (["2"], ["2", "1"]),
    "reset:几秒收齐": ("没收齐", "3 秒内"),
    "mute:按次序试过的版本": (["2"], ["2", "1"]),
    "mute:几秒收齐": ("没收齐", "6 到 9 秒"),
    "never:按次序试过的版本": (["2"], ["2", "1", "0", "2"]),
    "never:16 秒里连了几次": ("2 到 4 次", "13 到 16 次"),  # 断开的同一版再试一次才降:一轮 2、2、1、1、0 五次
    "第一个地址连不上:换不换第二个": ("没收齐", "收齐"),
    "第一个地址close:34 秒里问过第二个地址没有": (False, True),
    "第一个地址close:34 秒时": ("没收齐", "收齐"),
    "第一个地址mute:34 秒里问过第二个地址没有": (False, True),
    "第一个地址mute:34 秒时": ("没收齐", "收齐"),
}
HOW = {"close": 1, "reset": 1, "mute": 1, "error": 1, "error0": 1, "never": -1}  # 各自认到第几版;never:哪版都断

DUT = head(1) + "roa4 table r4;\n" + "".join(
    f'protocol rpki {k} {{ roa4 {{ table r4; }}; remote "192.0.2.2" port {8300 + i}; retry 6; refresh 900; expire 172800; }}\n' for i, k in enumerate(HOW))
# 主机名解析出两个地址,第一个连不上(本机没开这个口)
DUT += 'roa4 table r5;\nprotocol rpki second { roa4 { table r5; }; remote "cache.example.net" port 8310; retry 6; refresh 900; expire 172800; }\n'
# 两个地址都连得上,第一个哪一版都不回(断开 / 不理),第二个是好的
TURN = {"close": 8320, "mute": 8321}
DUT += "roa4 table r6;\n" + "".join(f'protocol rpki turn_{k} {{ roa4 {{ table r6; }}; remote "pair.example.net" port {p}; retry 6; refresh 900; expire 172800; }}\n' for k, p in TURN.items())


def run(t):
    import time

    import lab

    def rec(name, got):
        print(f"{t.impl} {name}:{got}")
        t.rec(name, "各自该有的" if name in DIFF and got == DIFF[name][t.impl != "bird"] else got)

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/29"], ["192.0.2.2/29", "192.0.2.3/29"])
    with open(f"{a.dir}/hosts", "w") as f:
        f.write("127.0.0.1 localhost\n192.0.2.1 cache.example.net\n192.0.2.2 cache.example.net\n192.0.2.2 pair.example.net\n192.0.2.3 pair.example.net\n")
    a.sh(["mount", "--bind", f"{a.dir}/hosts", "/etc/hosts"])
    pid = {}

    def serve(i, k):
        how = "close" if k == "never" else k
        pid[k] = b.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "../rtr_server.py"), str(8300 + i), f"{b.dir}/db{k}", str(HOW[k]), f"{b.dir}/log{k}", how], cwd="/", output=f"{b.dir}/err{k}")["pid"]

    def asked(k):
        try:
            with open(f"{b.dir}/log{k}") as f:
                return [x.split()[1] for x in f.read().split("\n") if x]
        except OSError:
            return []

    for i, k in enumerate(HOW):
        with open(f"{b.dir}/db{k}", "w") as f:
            json.dump({"serial": 1, "roas": [[f"198.51.{100 + i}.0/24", 24, 64501]]}, f)
        serve(i, k)
    for k, p in TURN.items():
        with open(f"{b.dir}/dbturn", "w") as f:
            json.dump({"serial": 1, "roas": [["198.51.120.0/24", 24, 64501]]}, f)
        for ip, vmax, how in (("192.0.2.2", -1, k), ("192.0.2.3", 1, "error")):
            b.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "../rtr_server.py"), str(p), f"{b.dir}/dbturn", str(vmax), f"{b.dir}/logturn_{k}_{ip}", how, ip], cwd="/", output=f"{b.dir}/errturn_{k}_{ip}")
    with open(f"{b.dir}/dbsecond", "w") as f:
        json.dump({"serial": 1, "roas": [["198.51.121.0/24", 24, 64501]]}, f)
    b.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "../rtr_server.py"), "8310", f"{b.dir}/dbsecond", "1", f"{b.dir}/logsecond"], cwd="/", output=f"{b.dir}/errsecond")
    # 都听上了再起被测,不然第一次白连一趟,要多等一个 retry
    want = [f"0.0.0.0:{8300 + i}" for i in range(len(HOW))] + ["0.0.0.0:8310"] + [f"{ip}:{p}" for ip in ("192.0.2.2", "192.0.2.3") for p in TURN.values()]
    lab.wait_until("假服务器都听上", lambda: set(want) <= set(b.sh(["ss", "-Hltn"]).split()), 20)
    d = t.dut(a, DUT)
    t0, when = time.monotonic(), {}
    while time.monotonic() - t0 < 16:
        s = d("show protocols").text
        for x in s.split("\n"):
            f = x.split()
            if len(f) > 5 and f[0] in HOW and "Established" in x:
                when.setdefault(f[0], time.monotonic() - t0)
        time.sleep(0.2)
    for k in HOW:
        v = asked(k)
        # 不降版的每 6 秒来一次,次数看时刻,只记试过哪几版
        rec(f"{k}:按次序试过的版本", [x for i, x in enumerate(v) if i == 0 or x != v[i - 1]][:4])
        if not v:
            raise lab.Fail(f"{k}:被测没来问过")
        w = when.get(k)
        rec(f"{k}:几秒收齐", "没收齐" if w is None else "3 秒内" if w < 3 else "6 到 9 秒" if 5.5 < w < 9 else f"{w:.1f}")
    rec("第一个地址连不上:换不换第二个", "收齐" if "Established" in d("show protocols second").text else "没收齐")
    rec("never:16 秒里连了几次", "2 到 4 次" if 2 <= len(asked("never")) <= 4 else "13 到 16 次" if 13 <= len(asked("never")) <= 16 else len(asked("never")))
    # 断开的约一个 retry、不理的约四个 retry 之后轮到第二个地址
    while time.monotonic() - t0 < 34:
        time.sleep(0.5)
    for k in TURN:
        rec(f"第一个地址{k}:34 秒里问过第二个地址没有", bool(asked(f"turn_{k}_192.0.2.3")))
        rec(f"第一个地址{k}:34 秒时", "收齐" if "Established" in d(f"show protocols turn_{k}").text else "没收齐")
        if not asked(f"turn_{k}_192.0.2.2"):
            raise lab.Fail(f"turn_{k}:第一个地址没被问过,这格没测到")
    # 收齐过再断线:用原来那版回来,记录留着
    os.kill(pid["error"], 9)
    time.sleep(2)
    r = [x for x in d("show route table r4").raw.split("\n") if "198.51.103.0/24-24 AS64501" in x]
    if not r:
        raise lab.Fail("服务器没了,记录也没了")
    t.routes("服务器没了:记录还在", r[0])
    os.unlink(f"{b.dir}/logerror")
    serve(3, "error")
    lab.wait_until("回来后重新收齐", lambda: "Established" in d("show protocols error").text, 20)
    rec("error:回来时用的版本", asked("error"))
    if any("onnection refused" in x for x in d.log().split("\n") if " close:" in x or " never:" in x):
        raise lab.Fail("起头就没连上,时刻不能用")
    if d.impl != "bird":
        x = [x.split("<WARN> ")[1] for x in d.log().split("\n") if "<WARN>" in x and "RTR server" in x]
        n = sum(x.startswith("never:") for x in x)
        # 一样的失败一小时只写一行:哪版都断开的,一轮五次各不相同(2、2、1、1、0),后面几轮不再写
        if not all(any(y.startswith(k + ":") for y in x) for k in HOW) or n != 5:
            raise lab.Fail(f"失败日志不对(never {n} 行):" + "\n".join(x))
