"""版本怎么降、降了怎么办。同一个地址后面的服务器认的版本不一样时:错误码 4 要降就降,从没收齐过的跟着对方的答复降,两边相同;
没有回音不降,两边相同。降到 0 之后落到只认 1 的服务器:官方重起协议、表先清空,我们留着 ROA、等一个 retry 再升。"""
import json
import os
import re
import socket
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from common import head, link  # noqa: E402

COVERS = ["RPKI-014"]
MUTATE = ("max version 1;", "max version 0;")
N = 2000
PORTS = {"a": 8282, "b": 8283}
CONF = head(1) + "".join(
    f"roa4 table t{k};\nprotocol rpki p{k} {{ debug {{ states, events }}; roa4 {{ table t{k}; }}; remote 192.0.2.2 port {p}; max version 1; retry keep 2; refresh keep 900; expire keep 172800; }}\n"
    for k, p in PORTS.items())


def pdu(v, t, s, b=b""):
    return struct.pack("!BBHI", v, t, s, 8 + len(b)) + b


def answer(v):
    rows = b"".join(pdu(v, 4, 0, struct.pack("!BBBB", 1, 24, 24, 0) + bytes([10, i >> 8, i & 255, 0]) + struct.pack("!I", 64500 + i)) for i in range(N))
    return pdu(v, 3, 7) + rows + pdu(v, 7, 7, struct.pack("!I", N) + (struct.pack("!III", 3600, 600, 7200) if v else b""))


def server(port, base):
    """照 <base>.mode 里写的答:only1 / only0 只认那一版,别的回错误码 4;quiet 一问便断;say1 / say0 不管问哪版都用那一版答。"""
    s = socket.create_server(("", port))
    while True:
        c, _ = s.accept()
        try:
            while True:
                b = c.recv(8, socket.MSG_WAITALL)
                if len(b) < 8:
                    break
                v, t, _, n = struct.unpack("!BBHI", b)
                if n > 8:
                    c.recv(n - 8, socket.MSG_WAITALL)
                if t not in (1, 2):
                    continue
                with open(base + ".log", "a") as f:
                    f.write(json.dumps(v) + "\n")
                with open(base + ".mode") as f:
                    m = f.read()
                if m == "quiet":
                    break
                if (m, v) in (("only1", 0), ("only0", 1)):
                    c.sendall(pdu(1 - v, 10, 4, struct.pack("!II", 0, 0)))
                    break
                c.sendall(answer(int(m[-1])))
        except OSError:
            pass
        c.close()


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"])

    def mode(k, m):
        with open(f"{b.dir}/{k}.new", "w") as f:
            f.write(m)
        os.replace(f"{b.dir}/{k}.new", f"{b.dir}/{k}.mode")

    for k, p in PORTS.items():
        mode(k, {"a": "only1", "b": "say0"}[k])
        b.ask(op="spawn", argv=["python3", "-B", os.path.abspath(__file__), str(p), f"{b.dir}/{k}"], cwd="/", output=f"{b.dir}/{k}.err")
    time.sleep(0.5)
    d = t.dut(a, CONF)
    count = lambda k: int((re.search(r"(\d+) of", d(f"show route table t{k} count").text) or [0, -1])[1])
    version = lambda k: re.findall(r"Protocol version: +(\d)", d(f"show protocols all p{k}").text)
    up = lambda k: "Established" in d(f"show protocols p{k}").text

    def asked(k):
        with open(f"{b.dir}/{k}.log") as f:
            return [int(x) for x in f.read().split()]

    def step(name, k, m, sec, restarts=False, ours=None):
        """换一种答法、断开,看 sec 秒。restarts:官方在这一步重起协议。ours:我们问的次序与官方不同时,(官方的, 我们的)。"""
        n, at = len(asked(k)), len(d.log())
        mode(k, m)
        b.sh(["ss", "-K", "sport", "=", f":{PORTS[k]}"])
        seen, end = [], time.monotonic() + sec
        while time.monotonic() < end:
            seen.append(count(k))
            time.sleep(0.02)
        again = f"p{k}: Changing from Down to Connecting" in d.log()[at:]
        print(f"{t.impl} {name}:问过 {asked(k)[n:][:12]},条数最少 {min(seen)}")
        q = asked(k)[n:]
        q = " ".join(f"v{v}" for i, v in enumerate(q) if i == 0 or v != q[i - 1])
        if ours and not t.mutate:
            t.rec(name + ":问过的版本,各照各的", q == ours[t.impl == "rbird"] or f"是 {q}")
        else:
            t.rec(name + ":问过的版本,按先后", q)
        t.rec(name + ":现在的版本", version(k))
        t.rec(name + ":收齐着", up(k))
        t.rec(name + ":条数", count(k))
        t.rec(name + ":重起协议的只该是官方", again == (restarts and t.impl == "bird"))
        t.rec(name + ":条数没有少过,官方重起的那步除外", restarts and t.impl == "bird" or min(seen) == N)

    lab.wait_until("都收齐", lambda: count("a") == N and count("b") == N or t.mutate and count("b") == N, 20)
    t.rec("开头的版本", version("a") + version("b"))
    step("没有回音", "a", "quiet", 12)
    step("恢复", "a", "only1", 5)
    step("只认 0 的,回错误码 4", "a", "only0", 5)
    step("降到 0 之后换成只认 1 的,回错误码 4", "a", "only1", 8, True)
    step("收齐之后换成都用 1 答的", "b", "say1", 8, True)
    # 官方重起以后用最高版问,对方用 0 答就跟着降;我们照对方说的那一版再问
    step("又换成都用 0 答的", "b", "say0", 8, True, ("v1", "v1 v0"))


if __name__ == "__main__":
    server(int(sys.argv[1]), sys.argv[2])
