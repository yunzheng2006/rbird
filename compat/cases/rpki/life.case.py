"""RPKI 服务器的来去:主机名解析、开始时连不上、连上又断、解析不到;记录在过期前一直留着,过期后清空(过期时间取下限 600 秒)。"""
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from common import head, link  # noqa: E402

PAIR = True
COVERS = ["RPKI-001", "RPKI-003", "RPKI-007"]
MUTATE = ("expire keep 600;", "expire keep 1200;")
EMPTY_OK = {"都连不上时有没有记录": "这一步 ROA 服务器还没开,表里就该是 0 条;后面开了变成 1 条"}
CONF = head(1) + """
roa4 table r4;
roa6 table r6;
protocol rpki named { roa4 { table r4; }; roa6 { table r6; }; remote "cache.example.net" port 8282; retry 2; refresh keep 900; expire keep 600; }
protocol rpki ghost { roa4 { table r4; }; remote "nope.example.net" port 8282; retry 2; }
protocol rpki dead { roa4 { table r4; }; remote 192.0.2.2 port 9; retry 2; }
protocol rpki defaults { roa4 { table r4; }; remote 192.0.2.2; }
"""


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"])
    with open(f"{a.dir}/hosts", "w") as f:
        f.write("127.0.0.1 localhost\n192.0.2.2 cache.example.net\n")
    a.sh(["mount", "--bind", f"{a.dir}/hosts", "/etc/hosts"])
    db = f"{b.dir}/db"
    with open(db, "w") as f:
        json.dump({"serial": 1, "roas": [["198.51.100.0/24", 24, 64501], ["2001:db8::/32", 48, 64502]], "mode": "ok"}, f)
    serve = lambda: b.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "../rtr_server.py"), "8282", db, "1", f"{db}.log"], cwd="/", output="/dev/null")["pid"]
    d = t.dut(a, CONF)
    n = lambda: d("show route table r4 count").text.split(" ")[0]
    line = lambda p: " ".join(d(f"show protocols {p}").text.split("\n")[1].split()[3:4] + d(f"show protocols {p}").text.split("\n")[1].split()[6:])

    time.sleep(3)
    t.rec("都连不上时有没有记录", n())
    pid = serve()
    lab.wait_until("自己连上", lambda: n() == "1", 20)
    time.sleep(1)
    t.routes("ROA", d("show route table r4 all").raw + "\n" + d("show route table r6 all").raw)
    t.rec("named", line("named"))
    drop = ("timer", "pdates:", "ithdraws:")
    for p in ("named", "defaults"):
        t.times(f"show protocols all {p}", "\n".join(x for x in d(f"show protocols all {p}").raw.split("\n") if not any(y in x for y in drop)))
    os.kill(pid, 9)
    t0 = time.monotonic()
    time.sleep(20)
    t.rec("断开 20 秒:记录还在", n())
    # 过期时间从最近一次更新算起
    while time.monotonic() - t0 < 560:
        time.sleep(20)
        if n() != "1":
            break
    t.rec("断开约 560 秒:记录还在", (n(), time.monotonic() - t0 >= 555))
    lab.wait_until("过期清空", lambda: n() == "0", 90, 1)
    t.rec("过期后约 600 秒清空", 580 <= time.monotonic() - t0 <= 640)
    serve()
    lab.wait_until("回来后又有", lambda: n() == "1", 20)
    t.rec("异常日志", sorted({x.split(" ", 2)[2] for x in d.log().split("\n") if "<ERR>" in x or "<BUG>" in x}))
