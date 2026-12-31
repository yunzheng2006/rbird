"""客户端按各种快慢断续地收整张表,后面还排着别的命令:输出不能停在半路,排着的命令也不能没人理。

查询线程出一批就等主线程叫,主线程看客户端收得动才叫。判断和写的次序错了,客户端恰好在两次写之间收空时
就没人再叫:输出停住,要等别的事碰巧弄醒主线程。所以跑的时候不能有别的事:只有静态路由,没有邻居,
也不另开连接去问。平时撞上的机会很小,交错由 `clients.rs` 的单元测试穷举,这里看真机形态。只跑 rbird。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "cases"))
from common import head  # noqa: E402

COVERS = []
N, QUIET = 30000, 10
CONF = head() + 'protocol static s { ipv4;\ninclude "routes.inc";\n}\n'
# 名字、一次收多少、隔多久收一次、每收多少次停一下、停多久
WAYS = (
    ("不停地收", 65536, 0, 0, 0),
    ("小块", 4096, 0.0005, 0, 0),
    ("小块,常停下", 1500, 0, 200, 0.05),
    ("停一会儿一次收空", 1 << 20, 0.02, 0, 0),
    ("大段,常停下", 65536, 0, 3, 0.01),
)


def one(d, size, gap, every, rest):
    """返回(用了几秒, 收到的)。`QUIET` 秒没有新数据就是停住了。"""
    c = d.ctl()
    s, got, t0, n = c.s, [], time.monotonic(), 0
    s.settimeout(QUIET)
    # 一次发两条:头一条送完,第二条要接着执行
    s.sendall(b"show route\nshow symbols table\n")
    tail, ends = b"", 0
    while ends < 2:
        try:
            b = s.recv(size)
        except TimeoutError:
            what = "输出停在半路" if not ends else "排着的命令没人理"
            raise AssertionError(f"{what}:收到 {sum(map(len, got))} 字节后 {QUIET} 秒没有新数据") from None
        assert b, "断了"
        got.append(b)
        # 最后一行是四位编号加空格
        ends += len(re.findall(rb"\n\d{4} [^\n]*(?=\n)", tail + b)) - len(re.findall(rb"\n\d{4} [^\n]*(?=\n)", tail))
        tail = (tail + b)[-600:]
        n += 1
        if gap:
            time.sleep(gap)
        if every and n % every == 0:
            time.sleep(rest)
    c.close()
    return time.monotonic() - t0, b"".join(got)


def run(t):
    if t.impl == "bird":
        return
    a = t.lab.node("a")
    d = t.dut(a, CONF, files={"routes.inc": "".join(f"route {20 + (i >> 16)}.{i >> 8 & 255}.{i & 255}.0/24 unreachable;\n" for i in range(N))})
    time.sleep(3)
    for name, *how in WAYS:
        took = []
        for _ in range(int(os.environ.get("ROUNDS", "10"))):
            us, b = one(d, *how)
            assert len(set(re.findall(rb"^(?:1007-| )(\d\S+/24) ", b, re.M))) == N, name
            took.append(us)
        t.rec(f"{name}:几遍都收全", len(took))
        print(f"{name}:{len(took)} 遍都收全,最慢 {max(took):.2f} 秒", flush=True)
