"""对端灌超上限后断开,动作是停用:会话必须停用,不能自动重连再灌一遍。

这里超限远早于断开,官方一定停用,逐字比。两件事挤在一起的情形见 limitgone.only:官方时停时不停。
"""
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from common import head, link  # noqa: E402
from wirelib import attr, upd  # noqa: E402

COVERS = ["BGP-053"]
MUTATE = ("limit 10 action disable", "limit 600 action disable")
EMPTY_OK = {"超限后又断开、却没停用的会话": "记的是该停没停的,应是一个也没有;超限的次数不够时用例自己报错"}
N = 12
T = "connect delay time 1; connect retry time 1; error wait time 1, 1; error forget time 1;"


def conf():
    s = head(1)
    for i in range(N):
        s += f"ipv4 table t{i};\nprotocol bgp x{i} {{ local 192.0.2.1 as 64500; neighbor 192.0.2.{i + 10} as {64600 + i}; passive; {T} ipv4 {{ table t{i}; import all; export none; {'receive' if i % 2 else 'import'} limit 10 action disable; }}; }}\n"
    return s


def rounds(t, count, routes, apart):
    """每一遍:全部对端建立、各灌 routes 条、断开。apart:断开前先等超限生效。返回每遍没停用的会话。"""
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/24"], [f"192.0.2.{i + 10}/24" for i in range(N)])
    d = t.dut(a, conf())
    u32 = lambda x: "%08x" % x
    burst = {}
    for i in range(N):
        at = [attr(0x40, 1, "00"), attr(0x40, 2, "0201" + u32(64600 + i)), attr(0x40, 3, "c00002%02x" % (i + 10))]
        burst[str(i)] = [upd(*at, nlri=bytes([24, 100, 64 + (r >> 8), r & 255])) for r in range(routes)]
    f = f"{b.dir}/many"
    peers = [{"addr": f"192.0.2.{i + 10}", "as": 64600 + i, "id": f"10.1.0.{i + 1}", "caps": "010400010001" + "0200" + "4104" + u32(64600 + i)} for i in range(N)]
    with open(f + ".play", "w") as fh:
        json.dump({"peers": peers, "steps": [burst, {str(i): "close" for i in range(N)}]}, fh)
    rows = lambda: {m[1]: m[0] for m in re.finditer(r"^(x\d+) .*$", d("show protocols").text, re.M)}
    bad, total = [], 0
    for r in range(count):
        lab.wait_until("等对端", lambda: d("show protocols").text.count("Passive") == N, 20)
        n = len(d.log())
        for x in (".st", ".st.go"):
            if os.path.exists(f + x):
                os.unlink(f + x)
        pid = b.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "../manybgp.py"), "192.0.2.1", f + ".play", f + ".st"], cwd="/", output=f + ".err")["pid"]
        go = lambda k: open(f + ".st.go", "w").write(str(k))
        lab.wait_until("都建立", lambda: os.path.exists(f + ".st") and json.load(open(f + ".st")).get("up") == N, 20, 0.02)
        if apart:
            go(1)
            lab.wait_until("都超限", lambda: d.log()[n:].count("hits route") == N, 15)
            time.sleep(1)
        go(2)
        lab.wait_until("都断开", lambda: "Established" not in d("show protocols").text, 20)
        time.sleep(2)
        # 紧接着断开时,连接被重置会让没读完的报文丢掉:没报超限的不算
        hit = set(re.findall(r"Protocol (x\d+) hits route", d.log()[n:]))
        total += len(hit)
        bad += [f"第 {r + 1} 遍 {k}: {' '.join(v.split()[3:])}" for k, v in sorted(rows().items()) if k in hit and v.split()[3] != "down"]
        os.kill(pid, 9)
        d('disable "x*"')
        time.sleep(1.2)
        last = d
        if r < count - 1:
            d('enable "x*"')
    if total < N * count // 2:
        raise AssertionError(f"超限只发生了 {total} 次,等于没测")
    return bad, last


def run(t):
    bad, d = rounds(t, 6, 40, True)
    t.rec("超限后又断开、却没停用的会话", bad)
    t.rec("日志", "\n".join(sorted({re.sub(r"^\S+ \S+ ", "", x) for x in d.log().split("\n") if re.search("hits route|<WARN>|<ERR>|<BUG>", x)})))
