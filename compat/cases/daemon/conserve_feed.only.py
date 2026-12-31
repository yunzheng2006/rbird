"""保守模式真的放慢了整表下发(OVL-014):不信程序自己报的数,从对端量收齐一张表要多久。只跑 rbird。

两个被测各配一个只收字节、数条数的对端,表一样大;一个平时,一个杀三次之后处在保守模式(窗口配成一小时,量完之前不会恢复)。
对端每遍重连,从头一条更新到收齐计时;平时、保守轮流,各 3 遍。两组不许重叠,而且保守的要慢。
对端不能用官方 bird:它自己收表的时间比要量的差别还大,两组分不开。
只证明整表下发慢了,慢多少只记下来,不判倍数:放慢的只是分片取路由那一步,打包和发送不歇。读取量和在途批数从这里分不出来。
"""
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402
from conservelib import look, tight, usual  # noqa: E402

COVERS = ["OVL-014"]
ALONE = True  # 比快慢,不能与别的同时跑
N, ROUNDS = int(os.environ.get("CONSERVE_ROUTES", 1000000)), 3
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"

SINK = r'''
import socket, struct, sys, time
msg = lambda t, b=b"": b"\xff" * 16 + struct.pack("!HB", 19 + len(b), t) + b
N = int(sys.argv[1])
end = time.time() + 40
while True:
    try:
        s = socket.create_connection(("192.0.2.1", 179), 5)
        s.sendall(msg(1, struct.pack("!BHH", 4, 64502, 0) + socket.inet_aton("192.0.2.2") + b"\x0e\x02\x0c\x01\x04\0\x01\0\x01\x41\x04" + struct.pack("!I", 64502)))
        x = s.recv(4096)
        if len(x) < 19: raise OSError
        break
    except OSError:
        if time.time() > end: raise
        time.sleep(0.2)
s.sendall(msg(4))
b, n, t0 = x, 0, None
while n < N:
    i = 0
    while len(b) - i >= 19:
        l = b[i + 16] << 8 | b[i + 17]
        if len(b) - i < l: break
        if b[i + 18] == 2:
            if t0 is None: t0 = time.monotonic()
            w = b[i + 19] << 8 | b[i + 20]; a = b[i + 21 + w] << 8 | b[i + 22 + w]
            n += (l - 23 - w - a) // 5
        i += l
    b = b[i:]
    if n < N:
        x = s.recv(1 << 20)
        assert x, "断了"
        b += x
print(time.monotonic() - t0)
'''


def run(t):
    import lab

    # 198.18.0.0/15 放不下这么多条,用实验网里的私有地址段
    rows = "".join(f"route 10.{i >> 16}.{i >> 8 & 255}.{i & 255}/32 unreachable;\n" for i in range(N))
    dut = head() + f"protocol static s1 {{ ipv4; {rows} }}\nprotocol bgp p {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64502; passive; {T} ipv4 {{ import none; export where source = RTS_STATIC; }}; }}\n"

    def pair(k):
        a, b = t.lab.node(f"a{k}"), t.lab.node(f"b{k}")
        link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"], k)
        d = a.daemon("rbird", dut, start=False)
        with open(f"{d.dir}/rbird.limits", "a") as f:
            f.write("crash-window = 3600 s\ncrash-count = 3\n")
        d.start()
        d.wait_route("10.0.0.0/32", timeout=60)
        return d, b

    def once(b):
        """连一次,返回从头一条更新到收齐的秒数。"""
        r = subprocess.run(["nsenter", "-t", str(b.p.pid), "-n", "python3", "-c", SINK, str(N)], capture_output=True, text=True, timeout=300)
        if r.returncode:
            raise lab.Fail(f"收包的退出 {r.returncode}:{r.stderr[-800:]}")
        return float(r.stdout)

    (calm, pb), (hurt, qb) = pair(1), pair(2)
    base = look(calm)[3]
    for k in range(3):
        hurt.kill()
        lab.wait_until(f"第 {k + 1} 次被杀", lambda: hurt.pid() is None, 10)
        hurt.start()
        hurt.wait_route("10.0.0.0/32", timeout=60)
    for x in (pb, qb):
        once(x)  # 头一遍不算
    took = {"平时": [], "保守": []}
    for r in range(ROUNDS):
        # 先后逐轮倒过来
        for who, x in [("平时", pb), ("保守", qb)][:: 1 if r % 2 == 0 else -1]:
            took[who].append(round(once(x), 3))
    print(f"{N} 条收齐用时(秒):{took}", flush=True)
    if not usual(look(calm), base) or not tight(look(hurt), base):
        raise AssertionError(f"量完时状态不对,这几遍不作数:平时 {look(calm)},保守 {look(hurt)}")
    t.rec("每组各量了几遍", {k: len(v) for k, v in took.items()})
    if min(took["保守"]) <= max(took["平时"]):
        raise AssertionError(f"保守没有更慢,或两组有重叠:{took}")
    t.rec("保守的三遍都比平时的慢", True)
