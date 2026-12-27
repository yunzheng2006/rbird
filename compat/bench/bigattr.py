#!/usr/bin/env python3
"""特大属性留下多少内存:对端开着扩展报文,发一千多份各不相同的大属性,再全部撤销,看常驻内存退回多少。

  python3 compat/bench/bigattr.py <被测程序> [--count 1100] [--bytes 60000]     只在专用实验机里跑

撤销之后路由表是空的,比开头多出来的就是各处缓存(和分配器没还给系统的)。
输出一行 JSON,单位 MB:start 会话刚起来,full 全收下并发给了两个对端,after 全撤销之后。
"""
import argparse
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

sys.path[:0] = [os.path.join(os.path.dirname(os.path.abspath(__file__)), "../harness")]
sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../cases"))
import guard  # noqa: E402
from common import every  # noqa: E402

guard.isolate()

PEERS = {"feed": ("192.0.2.10", 65001), "out1": ("192.0.2.21", 65002), "out2": ("192.0.2.22", 65003)}
CONF = """
log "log" all;
router id 192.0.2.1;
protocol device {}
template bgp t {
  local 192.0.2.1 as 64496; strict bind; multihop; enable extended messages;
  connect delay time 1; hold time 240;
  ipv4 { import all; export all; };
}
""" + "".join(f"protocol bgp {n} from t {{ neighbor {ip} as {asn}; }}\n" for n, (ip, asn) in PEERS.items())


def msg(kind, body=b""):
    return b"\xff" * 16 + struct.pack(">HB", len(body) + 19, kind) + body


def attr(flags, code, v):
    return struct.pack(">BBH", flags | 0x10, code, len(v)) + v


def net(i):
    return bytes([24, 10, i >> 8, i & 255])


class Peer:
    """等被测方来连;收到的更新按前缀记着,是现有还是已撤销。"""

    def __init__(self, ip, asn):
        self.have, self.big, self.s = set(), 0, None
        self.l = socket.create_server((ip, 179))
        self.ip, self.asn = ip, asn
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        s, _ = self.l.accept()
        caps = bytes([1, 4, 0, 1, 0, 1, 6, 0, 65, 4]) + struct.pack(">I", self.asn)
        s.sendall(msg(1, struct.pack(">BHH", 4, self.asn, 240) + socket.inet_aton(self.ip) + bytes([len(caps) + 2, 2, len(caps)]) + caps) + msg(4))
        buf = b""
        while d := s.recv(1 << 20):
            buf, i = buf + d, 0
            while len(buf) - i >= 19 and len(buf) - i >= (n := int.from_bytes(buf[i + 16:i + 18], "big")):
                kind, b = buf[i + 18], buf[i + 19:i + n]
                i += n
                if kind == 4:
                    self.s = s
                elif kind == 3:
                    print("收到 NOTIFICATION", b.hex(), file=sys.stderr)
                elif kind == 2:
                    w = int.from_bytes(b[:2], "big")
                    a = int.from_bytes(b[2 + w:4 + w], "big")
                    self.big += a > 4096
                    self.have -= set(self.nets(b[2:2 + w]))
                    self.have |= set(self.nets(b[4 + w + a:]))
            buf = buf[i:]

    @staticmethod
    def nets(x):
        while x:
            k = 1 + (x[0] + 7) // 8
            yield x[:k]
            x = x[k:]


def until(what, f, t=120):
    end = time.time() + t
    while not f():
        if time.time() > end:
            sys.exit("等不到:" + what)
        time.sleep(0.1)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("dut")
    p.add_argument("--count", type=int, default=1100)
    p.add_argument("--bytes", type=int, default=60000)
    a = p.parse_args()
    subprocess.run("ip link set lo up; for i in 1 10 21 22; do ip addr add 192.0.2.$i/32 dev lo; done", shell=True, check=True)
    d = tempfile.mkdtemp()
    with open(d + "/b.conf", "w") as f:
        f.write(CONF)
    peers = {n: Peer(*v) for n, v in PEERS.items()}
    x = subprocess.Popen([os.path.abspath(a.dut), "-f", "-c", "b.conf", "-s", "b.ctl", "-P", "b.pid"], cwd=d, stdout=open(d + "/out", "w"), stderr=subprocess.STDOUT)

    def rss():
        with open(f"/proc/{x.pid}/status") as f:
            return round(next(int(l.split()[1]) for l in f if l.startswith("VmRSS")) / 1024, 1)

    try:
        until("会话建立", lambda: every(peers.values(), lambda q: q.s, len(PEERS)), 40)
        time.sleep(3)
        r = {"dut": os.path.basename(a.dut), "start": rss()}
        s, outs = peers["feed"].s, [peers["out1"], peers["out2"]]
        tail = b"".join(struct.pack(">III", 64500, 1, k) for k in range(1, a.bytes // 12))
        for i in range(a.count):
            at = attr(0x40, 1, b"\0") + attr(0x40, 2, struct.pack(">BBI", 2, 1, 65001)) + attr(0x40, 3, socket.inet_aton("192.0.2.10"))
            at += attr(0xC0, 32, struct.pack(">III", 64499, 0, i) + tail)
            s.sendall(msg(2, b"\0\0" + struct.pack(">H", len(at)) + at + net(i)))
        until("全部发到", lambda: every(outs, lambda q: len(q.have) == a.count, 2))
        time.sleep(3)
        r |= {"full": rss(), "big_sent": [q.big for q in outs]}
        for i in range(a.count):
            s.sendall(msg(2, struct.pack(">H", 4) + net(i) + b"\0\0"))
        until("全部撤销", lambda: not any(q.have for q in outs))
        time.sleep(5)
        r["after"] = rss()
        r["kept"] = round(r["after"] - r["start"], 1)
        print(json.dumps(r), flush=True)
        if x.poll() is not None:
            sys.exit("被测程序退出了")
    except SystemExit:
        for n in ("out", "log"):
            if os.path.exists(f"{d}/{n}"):
                with open(f"{d}/{n}") as f:
                    print(n + ":", *f.readlines()[-15:], sep="\n  ", file=sys.stderr)
        raise
    finally:
        x.kill()


main()
