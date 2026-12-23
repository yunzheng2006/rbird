"""会话线程当场写内核,和写入线程来回换手:三个会话抢同一批前缀,随机宣告、撤销、换下一跳,
条数忽多忽少;每一轮停下来后,内核表要和路由表逐条相同。扫描关掉,写乱了、漏了没有别的东西会来补。
三种设置:5 毫秒;上限压到最低,旁边还有程序反复占住内核的锁,不停地分开又合上;从不当场写(对照)。只跑 rbird。"""
import os
import random
import re
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "cases"))
from common import head, link  # noqa: E402

PEERS = (2, 3, 4)
NETS = 300
ROUNDS = int(os.environ.get("ROUNDS", "150"))
CONF = head() + "\n".join(f"protocol bgp up{p} {{ local 192.0.2.1 as 64500; neighbor 192.0.2.{p} as {64500 + p}; passive; ipv4 {{ import all; export none; }}; }}" for p in PEERS) + """
protocol kernel k4 { kernel table 3100; metric 640; scan time 0; ipv4 { export all; }; }
"""
# 标准输入一行一轮:种子。每轮三个会话各开一个线程乱发,发完回一行
FEED = r'''
import random, socket, struct, sys, threading, time
NETS = int(sys.argv[1]); PEERS = [int(x) for x in sys.argv[2:]]
msg = lambda t, b=b"": b"\xff" * 16 + struct.pack("!HB", 19 + len(b), t) + b
net = lambda i: struct.pack("!BI", 24, (20 << 24) + (i << 8))[:4]
def ann(p, n, med, gw):
    a = b"\x40\x01\x01\0" + b"\x40\x02\x06\x02\x01" + struct.pack("!I", 64500 + p) + b"\x40\x03\x04" + bytes([192, 0, 2, gw]) + b"\x80\x04\x04" + struct.pack("!I", med)
    return msg(2, struct.pack("!HH", 0, len(a)) + a + n)
wd = lambda n: msg(2, struct.pack("!H", len(n)) + n + b"\0\0")
socks = {}
for p in PEERS:
    s = socket.create_connection(("192.0.2.1", 179), 20, (f"192.0.2.{p}", 0))
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.sendall(msg(1, struct.pack("!BHH", 4, 64500 + p, 240) + socket.inet_aton(f"192.0.2.{p}") + b"\x0e\x02\x0c\x01\x04\0\x01\0\x01\x41\x04" + struct.pack("!I", 64500 + p)))
    buf = b""
    while buf.count(b"\xff" * 16) < 2:
        buf += s.recv(4096)
    s.sendall(msg(4)); socks[p] = s
def one(p, seed):
    r, s = random.Random(seed * 10 + p), socks[p]
    for _ in range(r.randint(5, 60)):
        n = r.choice((1, 1, 1, 2, 3, 20, 200))
        v = [net(i) for i in r.sample(range(NETS), n)]
        # 前几个前缀反复改,同一前缀接连几次最容易写乱
        if r.random() < 0.5:
            v = [net(r.randrange(4))]
        s.sendall(wd(b"".join(v)) if r.random() < 0.35 else ann(p, b"".join(v), r.randrange(1000), r.randint(10, 99)))
        if r.random() < 0.6:
            time.sleep(r.choice((0.0001, 0.0005, 0.002, 0.01)))
print("up", flush=True)
for line in sys.stdin:
    ts = [threading.Thread(target=one, args=(p, int(line))) for p in PEERS]
    [t.start() for t in ts]; [t.join() for t in ts]
    print("done", flush=True)
'''

# 一次删掉十万条,整个过程占着全机共用的锁
HOG = ("print('link add hog0 type dummy'); print('link set hog0 up'); "
       "[print(f'route add {40 + (i >> 16)}.{i >> 8 & 255}.{i & 255}.0/24 dev hog0 table 3999') for i in range(100000)]")


def run(t):
    seed = int(os.environ.get("SEED", random.randrange(1 << 30)))
    print("种子", seed)
    for k, (name, extra) in enumerate((("5毫秒", "kernel-direct-time = 5ms\n"), ("不用", "kernel-direct-time = 0ms\n"), ("1毫秒", "kernel-direct-time = 1ms\n"))):
        a, b = t.lab.node(f"a{k}"), t.lab.node(f"b{k}")
        link(a, b, "eth0", "eth0", ["192.0.2.1/24"], [f"192.0.2.{p}/24" for p in PEERS])
        d = t.dut(a, CONF, files={"rbird.limits": "bgp-threads = 3\nshards = 4\nkernel-share = 100%\n" + extra})
        assert "unknown" not in d.log(), d.log()
        ns = lambda n: ["nsenter", "-t", str(n.p.pid), "-n"]
        f = subprocess.Popen([*ns(b), "python3", "-c", FEED, str(NETS), *map(str, PEERS)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        assert f.stdout.readline() == "up\n"
        tid = next(x for x in os.listdir(f"/proc/{d.pid()}/task") if open(f"/proc/{d.pid()}/task/{x}/comm").read() == "krt\n")
        wakes = lambda: int(next(x for x in open(f"/proc/{d.pid()}/task/{tid}/status") if x.startswith("voluntary")).split()[1])

        def kernel():
            o = subprocess.run([*ns(a), "ip", "route", "show", "table", "3100"], capture_output=True, text=True).stdout
            return {m[1]: m[2] for m in re.finditer(r"^(\S+) via (\S+) ", o, re.M)}

        def rib():
            o = d("show route primary").text
            return {m[1]: m[2] for m in re.finditer(r"(\d\S+/24) +unicast.*\n\s+via (\S+) on", o)}

        if name == "1毫秒":
            h = t.lab.node("h")
            h.ask(op="spawn", argv=["sh", "-c", f'while :; do python3 -c "{HOG}" | ip -batch -; ip link del hog0; done'], cwd="/", output="/dev/null")
        w, late, seen = wakes(), 0.0, 0
        for r in range(ROUNDS):
            f.stdin.write(f"{seed + r}\n")
            f.stdin.flush()
            assert f.stdout.readline() == "done\n"
            end = time.monotonic() + 15
            t0 = time.monotonic()
            while True:
                x = rib()
                y = kernel()
                if x == y and x == rib():
                    break
                if time.monotonic() > end:
                    bad = {n: (x.get(n), y.get(n)) for n in {*x, *y} if x.get(n) != y.get(n)}
                    raise AssertionError((name, "第", r, "轮", seed + r, "路由表和内核不同", dict(list(bad.items())[:5]), len(bad)))
                time.sleep(0.01)
            late, seen = max(late, time.monotonic() - t0), seen + len(x)
        assert seen > ROUNDS * 50, "没收到多少路由"
        print(f"{name}: {ROUNDS} 轮逐条相同,平均 {seen // ROUNDS} 条;写入线程醒了 {wakes() - w} 次;最晚 {late:.2f} 秒追平")
        f.stdin.close()
        f.wait(10)
        d.stop()
