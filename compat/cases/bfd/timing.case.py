"""BFD 报文与时序:自制对端看被测方发出的每个字段、慢启动与协商后的间隔、检测时间、AdminDown 与超时的区别、TTL、Poll/Final。"""
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from common import every, head, link  # noqa: E402

COVERS = ["BFD-003", "BFD-004", "BFD-006"]
MUTATE = ("multiplier 5;", "multiplier 4;")
# 报文里 diag、echo、state 为 0 是真实取值,逐字段与官方比
EMPTY_OK = {
    "v4:空闲时发的报文": "字段为 0 是真实取值",
    "v4:建立后的报文": "字段为 0 是真实取值",
    "v4:判断后的报文": "字段为 0 是真实取值",
    "v6:空闲时发的报文": "字段为 0 是真实取值",
    "v6:建立后的报文": "字段为 0 是真实取值",
    "v6:判断后的报文": "字段为 0 是真实取值",
    "对端 AdminDown:报文": "字段为 0 是真实取值",
    "v4:剧本出错": "造报文的脚本没报错",
    "v6:剧本出错": "造报文的脚本没报错",
}
CONF = head(1) + """debug protocols { events, states };
protocol bfd fast { interface "eth0" { min rx interval 200 ms; min tx interval 300 ms; idle tx interval 1000 ms; multiplier 5; }; neighbor 192.0.2.2 dev "eth0"; neighbor 2001:db8::2 dev "eth0"; }
"""


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30", "2001:db8::1/64"], ["192.0.2.2/30", "2001:db8::2/64"])
    d = t.dut(a, CONF)
    drop = lambda x: re.sub(r"^\S+ \S+ ", "", x)

    def play(steps, v6=False):
        f = f"{b.dir}/bfd"
        with open(f, "w") as fh:
            json.dump(steps, fh)
        me, him = ("2001:db8::2", "2001:db8::1") if v6 else ("192.0.2.2", "192.0.2.1")
        n = len(d.log())
        r = b.run(["python3", "-B", os.path.join(HERE, "../rawbfd.py"), me, him, "eth0", f, f + ".out"], timeout=80)
        with open(f + ".out") as fh:
            rows = [json.loads(x) for x in fh]
        out, cur = [], None
        for x in rows:
            if "step" in x:
                cur = []
                out.append((x["t"], cur))
            else:
                cur.append(x)
        return out, r["err"], "\n".join(re.sub(r"\(.*?\)", "()", drop(x)) for x in d.log()[n:].split("\n") if "fast:" in x)

    fields = lambda x: {k: x[k] for k in ("ttl", "ver", "diag", "state", "low", "mult", "len", "tx", "rx", "echo")}
    gaps = lambda rows: [y["t"] - x["t"] for x, y in zip(rows, rows[1:])]

    def within(g, lo, hi):
        """间隔都在范围内(含抖动 75%–100%,放宽 30 毫秒)。"""
        g = sorted(g)
        return bool(g) and lo - 0.03 <= g[len(g) // 10] and g[len(g) * 9 // 10] <= hi + 0.03

    # 启动日志写完了才开始取位置,否则启动那几行算进哪一段不固定;它们单独比
    boot = lambda: "\n".join(drop(x) for x in d.log().split("\n") if "fast:" in x)
    seen = [None, 0.0]

    def settled():
        now = boot()
        if now != seen[0]:
            seen[:] = [now, time.monotonic()]
        return bool(now) and time.monotonic() - seen[1] > 1

    lab.wait_until("启动日志写完", settled, 15)
    t.rec("启动日志", boot())
    for v6 in (False, True):
        w = "v6" if v6 else "v4"
        s, err, log = play([{"for": 5, "send": False}, {"for": 6, "tx": 100, "rx": 100}, {"for": 5, "tx": 100, "rx": 700}, {"for": 4, "send": False}], v6)
        idle, up, slow, gone = (x[1] for x in s)
        t.rec(w + ":空闲时发的报文", [fields(x) for x in idle[:1]])
        t.rec(w + ":空闲时约 1 秒一个", within(gaps(idle), 0.75, 1.0))
        # RFC 5881 要求源端口 49152 以上;官方 bird 用系统随机给的,不守这条,所以不比
        t.rec(w + ":源端口一直不变", len({x["port"] for x in idle}) == 1)
        est = [x for x in up if x["state"] == 3]
        t.rec(w + ":建立后的报文", [fields(x) for x in est[-1:]])
        t.rec(w + ":建立后按 300 毫秒发", within(gaps(est[3:]), 0.225, 0.3))
        t.rec(w + ":对端要求 700 毫秒后按 700 发", within(gaps([x for x in slow if x["state"] == 3][4:]), 0.525, 0.7))
        # 检测时间 = 对端倍数 3 × max(对端 100, 我方要求 200) = 600 毫秒
        dn = next((x["t"] - s[3][0] for x in gone if x["state"] == 1), None)
        t.rec(w + ":停发后 0.5 到 0.9 秒之间判断", dn is not None and 0.5 <= dn <= 0.9)
        t.rec(w + ":判断后的报文", [fields(x) for x in gone if x["state"] == 1][:1])
        t.rec(w + ":日志", log)
        t.rec(w + ":剧本出错", err)
        time.sleep(1)
    # 对端管理性关闭:立刻 down,诊断不是超时
    s, _, log = play([{"for": 5}, {"for": 3, "state": 0, "diag": 7}, {"for": 4}])
    t.rec("对端 AdminDown:之前确实建立了", s[0][1][-1]["state"] == 3)
    dn = next((x["t"] - s[1][0] for x in s[1][1] if x["state"] == 1), None)
    t.rec("对端 AdminDown:0.5 秒内跟着 down", dn is not None and dn < 0.5)
    t.rec("对端 AdminDown:报文", [fields(x) for x in s[1][1] if x["state"] == 1][:1])
    t.rec("对端 AdminDown:日志", log)
    t.rec("恢复后又建立", any(x["state"] == 3 for x in s[2][1]))
    # TTL 不是 255 的不认:先建立,再改 TTL,应按超时断
    s, _, log = play([{"for": 5}, {"for": 3, "ttl": 254, "state": 3}])
    t.rec("TTL 254:之前确实建立了", s[0][1][-1]["state"] == 3)
    t.rec("TTL 254:不认,判为断开", any(x["state"] == 1 for x in s[1][1]))
    t.rec("TTL 254:日志", "\n".join(sorted(set(log.split("\n")))))
    # Poll 要用 Final 回
    s, _, _ = play([{"for": 5}, {"for": 2, "poll": True, "state": 3}])
    t.rec("收到 Poll 回 Final", any(x["F"] for x in s[1][1]))
    t.rec("改间隔后会话还在", s[1][1][-1]["state"] == 3)
    # 我方改间隔:发 Poll,不断
    f = f"{b.dir}/bfd2"
    with open(f, "w") as fh:
        json.dump([{"for": 12}], fh)
    pid = b.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "../rawbfd.py"), "192.0.2.2", "192.0.2.1", "eth0", f, f + ".out"], cwd="/", output="/dev/null")["pid"]
    lab.wait_until("建立", lambda: re.search(r"192\.0\.2\.2 .*Up", d("show bfd sessions").text), 10)
    time.sleep(1)
    d.write(CONF.replace("min tx interval 300 ms", "min tx interval 500 ms"))
    d("configure")
    lab.wait_until("剧本完", lambda: b.ask(op="poll", pid=pid)["rc"] is not None, 20)
    with open(f + ".out") as fh:
        rows = [json.loads(x) for x in fh][1:]
    i = next(k for k, x in enumerate(rows) if x["state"] == 3)
    # 12 秒里每 0.3–0.5 秒一个,建立之后至少该有十几个
    t.rec("我方改间隔:建立后收到的够数", len(rows[i:]) >= 12)
    t.rec("我方改间隔:发了 Poll、没断、最后按新值", (any(x["P"] for x in rows[i:]), every(rows[i:], lambda x: x["state"] == 3, 12), rows[-1]["tx"]))
