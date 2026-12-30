"""RTR 服务器坏着的时候,重连受重试间隔约束,不猛连(RPKI-007)。主机名有两个地址,各跑 60 秒,数一共发起了多少次连接:

一 一个连不上,另一个接受了就断、一个字节不回
二 两个轮着:刚断开我们的那个再连就被拒,换另一个又接受了、再断。每次"连不上"都让别的计数从头来

重试间隔 6 秒:60 秒最多 11 轮。一轮最多连上 5 次(头一次加 4 次不等就重连),每次之前最多先碰一次连不上的,所以每轮不过 10 次。
官方一个间隔只连一次、只用头一个地址。它也能跑这份(运行器的 RBIRD 指向官方程序),不判,只印数。
"""
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from common import head, link  # noqa: E402

COVERS = ["RPKI-007"]
SECS, RETRY = 60, 6
ROUNDS = SECS // RETRY + 1
WAYS = {"refused": 8401, "flip": 8402}
DUT = head(1) + "".join(f'roa4 table r_{k};\nprotocol rpki {k} {{ disabled; roa4 {{ table r_{k}; }}; remote "{k}.example.net" port {p}; retry {RETRY}; refresh 900; expire 172800; }}\n' for k, p in WAYS.items())


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/29"], ["192.0.2.2/29", "192.0.2.3/29"])
    with open(f"{a.dir}/hosts", "w") as f:
        f.write("127.0.0.1 localhost\n" + "".join(f"192.0.2.{i} {k}.example.net\n" for k in WAYS for i in (2, 3)))
    a.sh(["mount", "--bind", f"{a.dir}/hosts", "/etc/hosts"])
    # refused:头一个地址没人听;flip:从头一个地址开始,两个轮着听
    for k, ips in (("refused", ["192.0.2.3"]), ("flip", ["192.0.2.2", "192.0.2.3"])):
        b.ask(op="spawn", argv=["python3", "-B", f"{HERE}/../rtr_shut.py", str(WAYS[k]), f"{b.dir}/log_{k}", *ips], cwd="/", output=f"{b.dir}/err_{k}")
        lab.wait_until("在监听", lambda: b.sh(["ss", "-Hltn", f"sport = :{WAYS[k]}"]).strip(), 10)
    d = t.dut(a, DUT)
    ours = "Load level" in d("show status load").text or "rbird" in d("show status").text.lower()

    def opened():
        x = [l.split() for l in a.sh(["cat", "/proc/net/snmp"]).split("\n") if l.startswith("Tcp:")]
        return int(dict(zip(*x))["ActiveOpens"])

    for k in WAYS:
        was = opened()
        d(f"enable {k}")
        time.sleep(SECS)
        n = opened() - was
        d(f"disable {k}")
        try:
            with open(f"{b.dir}/log_{k}") as f:
                got = [l.split() for l in f.read().split("\n") if l]
        except OSError:
            got = []
        print(f"{k}:{SECS} 秒发起 {n} 次连接,接受了 {len(got)} 次,头一轮 {' '.join(x[1][-1] + '/' + x[2] for x in got[:6])}")
        t.rec(f"{k}:每轮不过 10 次", n <= 10 * ROUNDS)
        if n > 10 * ROUNDS or len(got) > 5 * ROUNDS:
            raise lab.Fail(f"{k}:{SECS} 秒连了 {n} 次、连上 {len(got)} 次,重试间隔 {RETRY} 秒,最多该 {10 * ROUNDS}、{5 * ROUNDS}")
        # 真的在反复重试,而且那台真的断过我们,才算测到
        if ours and len(got) < 2 * (ROUNDS - 2):
            raise lab.Fail(f"{k}:只连上 {len(got)} 次,没测到")
