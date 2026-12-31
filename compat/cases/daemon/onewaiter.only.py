"""分片一直忙着时反复"改一下、查一下":等改动生效的线程不能越积越多,全程序最多一个。

一条 pipe 的过滤器故意写得很慢,一万多条要分片算几十秒,这期间的改动都等不到生效。几个客户端轮着停、开一个小协议,
每次跟着查一遍,同时数名叫 settle 的线程。慢的那些算完以后再查,结果要是最后那次改动之后的样子。只跑 rbird。
"""
import os
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from commitlib import need  # noqa: E402
from common import head  # noqa: E402

COVERS = ["OVL-037"]
N, HOPS, CLIENTS, SECS = 15000, 250, 6, 12
CONF = (
    head()
    + "ipv4 table far;\nfilter slow { int n = 0;\n  for int a in bgp_path do for int b in bgp_path do n = n + 1;\n  if n < 10 then reject; accept; }\n"
    + "protocol pipe p { table master4; peer table far; import none; export filter slow; }\n"
    + "function long() { " + "".join(f"bgp_path.prepend({64512 + k % 1000}); " for k in range(HOPS)) + "}\n"
    + "".join(f"protocol static x{i} {{ ipv4 {{ table far; }}; route 198.18.{i}.0/24 unreachable; }}\n" for i in range(CLIENTS))
    + "protocol static many { ipv4;\n" + "".join(f"route 20.{i >> 8}.{i & 255}.0/24 unreachable {{ long(); bgp_path.prepend({4200000000 + i}); }};\n" for i in range(N)) + "}\n"
)


def run(t):
    import lab

    a = t.lab.node("a")
    d = t.dut(a, CONF)
    pid = d.pid()
    count = lambda p: int(d(f"show route table far protocol {p} count").text.split()[0])

    def waiting():
        n = 0
        for x in os.listdir(f"/proc/{pid}/task"):
            try:
                with open(f"/proc/{pid}/task/{x}/comm") as f:
                    n += f.read().strip() == "settle"
            except OSError:  # 刚退出
                pass
        return n

    stop, rounds, bad = time.monotonic() + SECS, [0] * CLIENTS, []

    def client(i):
        try:
            while time.monotonic() < stop:
                for how in ("disable", "enable"):
                    d(f"{how} x{i}")
                    d(f"show route table far protocol x{i} count")
                    rounds[i] += 1
        except Exception as e:  # noqa: BLE001
            bad.append(repr(e))

    cs = [threading.Thread(target=client, args=(i,)) for i in range(CLIENTS)]
    for c in cs:
        c.start()
    seen = []
    while time.monotonic() < stop:
        seen.append(waiting())
        time.sleep(0.02)
    busy = count("many")
    for c in cs:
        c.join()
    need(not bad, f"客户端出错:{bad[:3]}")
    # 等到了的先报信再退,报完主线程就可能起下一个:一眼看到两个不算,连着两次都多于一个才算
    most = max(min(x) for x in zip(seen, seen[1:]))
    print(f"改了又查 {sum(rounds)} 回,同时在等的线程最多 {most} 个(单看一眼最多 {max(seen)});收尾时慢的那条算到 {busy}/{N}", flush=True)
    t.rec("同时在等的线程最多几个", most)
    need(busy < N, "慢的那条早算完了,没有堵住")
    need(sum(rounds) >= 2 * CLIENTS, f"只跑了 {sum(rounds)} 回")
    need(most == 1, f"同时有 {most} 个线程在等")
    lab.wait_until("慢的那条算完", lambda: count("many") == N, 180, 0.5)
    # 等的机关没有卡住:改完马上查,看到的就是改后的
    for how, want in (("disable", 0), ("enable", 1)) * 3:
        d(f"{how} x0")
        need(count("x0") == want, f"{how} 之后看到的还是旧的")
    lab.wait_until("等的线程退了", lambda: waiting() == 0, 15)
