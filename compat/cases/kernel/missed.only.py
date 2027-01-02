"""内核读 v6 表时漏给几条没动过的,rbird 补写、内核答"已存在":不许算没写成。只跑 rbird。

两万条自己写的没人动,旁边不停地加、删排在它们前面的,每 2 秒核对一遍。漏读看运气,所以另起一个程序照样读表,
它也漏过才算这一遍有效;一直没漏过就报没量成,不当作通过。
"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from commitlib import need  # noqa: E402
from common import head  # noqa: E402

COVERS = ["KRN-019"]
N = 20000
MINE = [f"2001:db8:{i >> 8:x}:{i & 255:x}::/64" for i in range(N)]
# 一批加、一批删,前缀都排在上面那些之前
CHURN = "import random\nwhile 1:\n v = ['2001:db0:%x:%x::/64' % (random.randrange(64), random.randrange(256)) for _ in range(60)]\n for o in ('replace', 'del'): print('\\n'.join(f'route {o} {x} dev eth0 table 3100 metric 640 proto static' for x in set(v)), flush=True)"


def run(t):
    import lab

    a = t.lab.node("a")
    a.dummy("eth0", "2001:db8:ffff::1/64")
    r = " ".join(f"route {x} via 2001:db8:ffff::2;" for x in MINE)
    d = t.dut(a, head() + f"""protocol static s {{ ipv6; {r} }}
protocol kernel k6 {{ kernel table 3100; metric 640; scan time 2; ipv6 {{ import none; export where source = RTS_STATIC; }}; }}
""")

    def kern():
        o = a.sh(["ip", "-6", "route", "show", "table", "3100", "proto", "bird"], check=False).split("\n")
        return {x.split()[0]: " ".join(x.split()[1:5]) for x in o if x.strip()}

    def failed():
        m = re.search(r"^k6 .*failed (\d+)", d("show status kernel").text, re.M)
        need(m, f"看不到 k6:{d('show status kernel').raw}")
        return int(m[1])

    lab.wait_until("写完", lambda: len(kern()) == N and failed() == 0, 60)
    was = kern()
    at = len(d.log())
    for _ in range(2):
        a.ask(op="spawn", argv=["sh", "-c", f"python3 -u -c \"$0\" | ip -6 -force -batch - 2>/dev/null", CHURN], cwd="/", output="/dev/null")
    worst = blind = 0
    end = time.monotonic() + 40
    while time.monotonic() < end:
        worst = max(worst, failed())
        blind += len(kern()) < N
        time.sleep(0.2)
    exists = d.log()[at:].count("File exists")
    need(blind, "另一个程序也没漏读过:这一遍没造出漏读,什么都说明不了")
    need(not worst and not exists, f"漏读被当成没写成:最多 {worst} 条,日志里 {exists} 行 File exists(旁边的程序漏读过 {blind} 次)")
    a.sh(["pkill", "-f", "2001:db[0]"], check=False)
    time.sleep(5)
    need(kern() == was and failed() == 0, f"停手以后不一样了:{len(kern())} 条,failed {failed()}")
    t.rec("漏读", "没算成没写成")
