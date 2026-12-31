"""对端拿着整张表又不收,这时整张表撤掉:会话只取到上限就停,没取的留在路由表里;对端又收了以后一条不少。

N 条路由发齐,对端停下不读,来源会话关掉。从路由表取走的撤销条数看 `Export withdraws` 的 received:
不超过队列上限加上已经写进套接字的那些。套接字缓冲先调小,不然几十万条撤销全在内核里躺着,堵不起来。
接着路由全都回来,撤销和重新宣告交错着,最后也要对;再撤一次,对端照常收,要撤干净。只跑 rbird:官方来多少收多少。
"""
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from commitlib import need  # noqa: E402
from common import head, link  # noqa: E402

COVERS = ["OVL-041"]
N = 600000
CAP = 200000  # DEFAULT_TX_CAP
SLACK = 120000  # 两头的套接字缓冲、写了一半的那块、多取的一批;一条撤销四个字节
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
CONF = head(1) + f"""
protocol bgp full {{ local 192.0.2.5 as 64500; neighbor 192.0.2.6 as 64501; passive; {T} ipv4 {{ import all; export none; }}; }}
protocol bgp slow {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64502; passive; hold time 240; {T} ipv4 {{ import none; export all; }}; }}
"""


def read(f):
    try:
        with open(f) as x:
            return json.load(x)
    except (OSError, ValueError):
        return {}


def put(f, x):
    with open(f, "w") as o:
        o.write(x)


def run(t):
    import lab

    a, b, f = (t.lab.node(x) for x in "abf")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"], 1)
    link(a, f, "eth1", "eth0", ["192.0.2.5/30"], ["192.0.2.6/30"], 2)
    a.sysctl("net.ipv4.tcp_wmem", "4096 65536 65536")
    d = t.dut(a, CONF)
    dst = f"{b.dir}/sink"

    src = f"{f.dir}/inj"
    put(src + ".cmd", "quiet")
    f.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "../load/inject.py"), "192.0.2.6", "64501", "192.0.2.5", str(N), src], cwd="/", output=src + ".err")
    full = lambda: d("show route protocol full count").text.startswith(f"{N} of ")
    gone = lambda: d("show route count").text.startswith("0 of ")
    lab.wait_until("收齐", full, 120, 0.5)

    def table():
        """对端 5 秒没再收到更新,取它手里的表。"""
        time.sleep(2)
        lab.wait_until("收完", lambda: time.time() - read(dst).get("last", time.time()) > 5, 180, 0.5)
        if os.path.exists(dst + ".table"):
            os.unlink(dst + ".table")
        put(dst + ".dump", "1")
        lab.wait_until("取对端的表", lambda: os.path.exists(dst + ".table"), 60, 0.5)
        return sorted(int(k) for k, v in read(dst + ".table").items() if v is not None)

    def taken():
        """从路由表取走了多少条撤销。"""
        m = re.search(r"Export withdraws: +(\d+)", d("show protocols all slow").text)
        return int(m[1]) if m else -1

    b.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "../slowsink.py"), "192.0.2.2", "64502", "192.0.2.1", str(1 << 27), dst], cwd="/", output=dst + ".err")
    lab.wait_until("对端收齐", lambda: read(dst).get("ann") == N, 120, 0.5)
    put(dst + ".rate", "0")
    time.sleep(2)
    t0 = taken()
    d("disable full")
    lab.wait_until("表空了", gone, 60, 0.5)
    # 不再往下取了才算数
    now, still = taken(), 0
    while still < 5:
        time.sleep(1)
        was, now = now, taken()
        still = still + 1 if was == now else 0
    got = now - t0
    up = "Established" in d("show protocols all slow").text
    # 路由又回来,这时对端还不收:没取走的撤销直接合并掉,取走的接着发,后面跟着宣告
    d("enable full")
    lab.wait_until("又收齐", full, 120, 0.5)
    put(dst + ".rate", str(1 << 27))
    have = table()
    sys.path.insert(0, os.path.join(HERE, "../load"))
    from stress import nets

    want = sorted(x[1] << 16 | x[2] << 8 | x[3] for x in nets(N))
    # 再撤一次,这回对端照常收:上限不能让撤销停在半路
    d("disable full")
    lab.wait_until("表又空了", gone, 60, 0.5)
    rest = table()
    print(f"对端不收时取走的撤销 {got} 条(共 {N} 条,上限 {CAP});路由回来后对端有 {len(have)} 条;再撤一次,剩 {len(rest)} 条", flush=True)
    t.rec("取走的撤销", got)
    need(up, "会话断过")
    need(got > CAP // 2, f"没有堵起来,只取了 {got} 条")
    need(got <= CAP + SLACK, f"对端不收还在取:{got} 条")
    need(have == want, "路由回来以后对端的表不对")
    need(rest == [], f"撤完了对端还留着 {len(rest)} 条")
