"""收得慢的对端:100 万条全表,对端每秒只读 1 MB,灌到一半时前面还在改。

每条路由的每一版最多发一遍,不反复整表重发;改动停下后队列要能排空、End-of-RIB 要发出去;最后逐前缀与源头最后发出的完全相同。
"""
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from common import head, link  # noqa: E402

COVERS = ["BGP-054"]
MUTATE = ("export filter out;", "export where net != 1.2.3.0/24;")
N = 1000000
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
DUT = head(1) + f"""
filter out {{ accept; }}
protocol bgp full {{ local 192.0.2.5 as 64500; neighbor 192.0.2.6 as 64501; passive; {T} ipv4 {{ import all; export none; }}; }}
protocol bgp slow {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64502; passive; hold time 240; {T} ipv4 {{ import none; export filter out; }}; }}
"""


def read(f):
    try:
        with open(f) as x:
            return json.load(x)
    except (OSError, ValueError):
        return {}


def run(t):
    import lab

    a, b, f = (t.lab.node(x) for x in "abf")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"], 1)
    link(a, f, "eth1", "eth0", ["192.0.2.5/30"], ["192.0.2.6/30"], 2)
    d = t.dut(a, DUT)
    src, dst = f"{f.dir}/inj", f"{b.dir}/sink"
    with open(src + ".cmd", "w") as o:
        o.write("quiet")
    f.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "../load/inject.py"), "192.0.2.6", "64501", "192.0.2.5", str(N), src], cwd="/", output=f"{f.dir}/err")
    count = lambda: d("show route protocol full count").text.startswith(f"{N} of ")
    lab.wait_until("全表收齐", count, 120, 0.5)
    b.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "../slowsink.py"), "192.0.2.2", "64502", "192.0.2.1", str(1 << 20), dst], cwd="/", output=f"{b.dir}/err")
    lab.wait_until("发到一半", lambda: read(dst).get("ann", 0) > N // 4, 90, 0.5)
    half = read(dst)["ann"]
    with open(src + ".cmd", "w") as o:
        o.write("churn")
    time.sleep(6)
    with open(src + ".cmd", "w") as o:
        o.write("quiet")
    lab.wait_until("源头停下", lambda: read(src).get("phase") == "quiet" and os.path.exists(src + ".last") and read(src).get("last_at", [0])[0] == read(src).get("rounds"), 60, 0.5)
    lab.wait_until("表又齐了", count, 60, 0.5)
    t0, s = time.time(), {}
    # 对端 10 秒没再收到 UPDATE 就算排空;整表最多要 20 秒左右,给 120 秒
    while time.time() - t0 < 120:
        s = read(dst)
        if s.get("eor") and time.time() - s.get("last", 0) > 10:
            break
        time.sleep(1)
    drained = time.time() - s.get("last", 0) > 10
    with open(dst + ".dump", "w") as o:
        o.write("1")
    lab.wait_until("取对端的表", lambda: os.path.exists(dst + ".table"), 30, 0.5)
    i, got, last = read(src), read(dst + ".table"), read(src + ".last")
    sys.path.insert(0, os.path.join(HERE, "../load"))
    from stress import nets
    want = {str(x[1] << 16 | x[2] << 8 | x[3]): last[k // 6] for k, x in enumerate(nets(N))}
    have = {k: (v - 70000 if v >= 70000 else 0) for k, v in got.items() if v is not None}
    lost, stale, extra = [k for k in want if k not in have], [k for k in want if k in have and have[k] != want[k]], [k for k in have if k not in want]
    most = i["ann"]  # 源头总共发了这么多版;对端收到的不该比它多
    print(f"{t.impl}:加改动时已收 {half};源头宣告 {i['ann']} 撤销 {i['wd']};对端收到宣告 {s['ann']} 撤销 {s['wd']} End-of-RIB {s['eor']},同一前缀最多 {s['most']} 遍;停下后 {round(s['last'] - t0, 1)} 秒收完;缺 {len(lost)} 旧版 {len(stale)} 多 {len(extra)}")
    t.rec("排空", drained)
    t.rec("End-of-RIB", s["eor"])
    t.rec("宣告总数不超过源头发的版本数", s["ann"] <= most)
    t.rec("最后的表:缺、旧版、多出来的", [len(lost), len(stale), len(extra)])
    t.rec("会话没断", ["closed" not in s and "notify" not in s, "Established" in d("show protocols slow").text])
