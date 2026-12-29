"""收得慢的对端:100 万条全表,对端每秒只读 1 MB,灌到一半时前面还在改。

跑两遍:普通的;add-path、每个前缀 20 条路径的(5 万个前缀,总条数相同)。后一种一批能展开成两千多条,
队列满的时候最容易丢。

每条路由的每一版最多发一遍,不反复整表重发;改动停下后队列要能排空、End-of-RIB 要发出去;最后逐前缀与源头最后发出的完全相同。
"""
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from common import head, link  # noqa: E402

EMPTY_OK = {
    "最后的表:缺、旧版、多出来的": "全 0 就是通过",
    "20 条路径:最后的表:缺、旧版、多出来的": "全 0 就是通过",
}
COVERS = ["BGP-054"]
MUTATE = ("export filter out;", "export where net != 1.2.3.0/24;")
N = 1000000
PATHS = 20
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
DUT = head(1) + f"""
ipv4 table many;
filter out {{ accept; }}
protocol bgp full {{ local 192.0.2.5 as 64500; neighbor 192.0.2.6 as 64501; passive; {T} ipv4 {{ import all; export none; }}; }}
protocol bgp slow {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64502; passive; hold time 240; {T} ipv4 {{ import none; export filter out; }}; }}
protocol bgp pfull {{ local 192.0.2.13 as 64500; neighbor 192.0.2.14 as 64501; passive; {T} ipv4 {{ table many; import all; export none; add paths rx; }}; }}
protocol bgp pslow {{ local 192.0.2.9 as 64500; neighbor 192.0.2.10 as 64502; passive; hold time 240; {T} ipv4 {{ table many; import none; export filter out; add paths tx; }}; }}
"""


def read(f):
    try:
        with open(f) as x:
            return json.load(x)
    except (OSError, ValueError):
        return {}


def run(t):
    a, b, f = (t.lab.node(x) for x in "abf")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30", "192.0.2.9/30"], ["192.0.2.2/30", "192.0.2.10/30"], 1)
    link(a, f, "eth1", "eth0", ["192.0.2.5/30", "192.0.2.13/30"], ["192.0.2.6/30", "192.0.2.14/30"], 2)
    d = t.dut(a, DUT)
    one(t, d, b, f, "", 1, ("192.0.2.6", "192.0.2.5"), ("192.0.2.2", "192.0.2.1"))
    # 前一遍的会话不要了,免得它的表占着内存、抢 CPU
    d("disable full")
    d("disable slow")
    one(t, d, b, f, "p", PATHS, ("192.0.2.14", "192.0.2.13"), ("192.0.2.10", "192.0.2.9"))


def one(t, d, b, f, p, paths, up, down):
    import lab

    nets_n, tag = N // paths, f"{paths} 条路径:" if paths > 1 else ""
    src, dst = f"{f.dir}/{p}inj", f"{b.dir}/{p}sink"
    with open(src + ".cmd", "w") as o:
        o.write("quiet")
    f.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "../load/inject.py"), up[0], "64501", up[1], str(nets_n), src, str(paths)], cwd="/", output=f"{f.dir}/{p}err")
    # inject.py 按 6 个前缀一组发,前缀数不是 6 的倍数时最后一组短些,总条数不变
    count = lambda: d(f"show route protocol {p}full count" + (" table many" if p else "")).text.startswith(f"{nets_n * paths} of ")
    lab.wait_until(tag + "全表收齐", count, 120, 0.5)
    b.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "../slowsink.py"), down[0], "64502", down[1], str(1 << 20), dst, *(["paths"] if p else [])], cwd="/", output=f"{b.dir}/{p}err")
    lab.wait_until(tag + "发到一半", lambda: read(dst).get("ann", 0) > N // 4, 90, 0.5)
    half = read(dst)["ann"]
    with open(src + ".cmd", "w") as o:
        o.write("churn")
    time.sleep(6)
    with open(src + ".cmd", "w") as o:
        o.write("quiet")
    lab.wait_until(tag + "源头停下", lambda: read(src).get("phase") == "quiet" and os.path.exists(src + ".last") and read(src).get("last_at", [0])[0] == read(src).get("rounds"), 60, 0.5)
    lab.wait_until(tag + "表又齐了", count, 60, 0.5)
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
    lab.wait_until(tag + "取对端的表", lambda: os.path.exists(dst + ".table"), 60, 0.5)
    i, got, last = read(src), read(dst + ".table"), read(src + ".last")
    sys.path.insert(0, os.path.join(HERE, "../load"))
    from stress import nets
    version = lambda v: v - 70000 if v >= 70000 else 0
    key = lambda x: str(x[1] << 16 | x[2] << 8 | x[3])
    if p:
        # 路径号是被测自己编的,与源头的对不上:比每个前缀那几条各是哪一版
        want = {key(x): sorted(last[k // 6 * paths : (k // 6 + 1) * paths]) for k, x in enumerate(nets(nets_n))}
        have = {k: sorted(map(version, v)) for k, v in got.items()}
        lost = sum(max(0, paths - len(have.get(k, []))) for k in want)
        extra = sum(max(0, len(v) - (paths if k in want else 0)) for k, v in have.items())
        stale = sum(len(have.get(k, [])) == paths and have[k] != want[k] for k in want)
    else:
        want = {key(x): last[k // 6] for k, x in enumerate(nets(nets_n))}
        have = {k: version(v) for k, v in got.items() if v is not None}
        lost, extra = sum(k not in have for k in want), sum(k not in want for k in have)
        stale = sum(k in have and have[k] != want[k] for k in want)
    most = i["ann"]  # 源头总共发了这么多版;对端收到的不该比它多
    print(f"{t.impl}:{tag}加改动时已收 {half};源头宣告 {i['ann']} 撤销 {i['wd']};对端收到宣告 {s['ann']} 撤销 {s['wd']} End-of-RIB {s['eor']},同一条最多 {s['most']} 遍;停下后 {round(s['last'] - t0, 1)} 秒收完;缺 {lost} 旧版 {stale} 多 {extra}")
    t.rec(tag + "排空", drained)
    t.rec(tag + "End-of-RIB", s["eor"])
    t.rec(tag + "宣告总数不超过源头发的版本数", s["ann"] <= most)
    t.rec(tag + "最后的表:缺、旧版、多出来的", [lost, stale, extra])
    t.rec(tag + "会话没断", ["closed" not in s and "notify" not in s, "Established" in d(f"show protocols {p}slow").text])
