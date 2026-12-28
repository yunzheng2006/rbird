"""几个 VRF 的 BFD 共用端口时,别的用户的进程抢不到端口;没写 `vrf`、VRF 设备不在时,端口一刻也不放开;同一个 VRF 里不会开出两份。

官方不跑:它一直开着 SO_REUSEADDR,谁都能绑上来。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head  # noqa: E402

COVERS = ["M6-proto-vrf"]
EMPTY_OK = {
    "没写 vrf:放开几次": "默认独占,这段代码不该走到",
    "设备不在:放开几次": "设备不在就不该碰端口",
    "抢到几次": "就是要一次都抢不到",
}
PLAIN = head(1) + "protocol bfd plain { }\n"
DEF = head(1) + "protocol bfd bdef { vrf default; }\n"
RED = DEF + 'protocol bfd bred { vrf "red"; }\n'
ROUNDS = 120
# 以 nobody 的身份不停地绑:两个重用选项都开,不绑设备、绑 red、绑 red 里的接口
THIEF = r"""
import os, socket, sys, time
os.setgid(65534); os.setuid(65534)
dev, v6, out = sys.argv[1], sys.argv[2] == "6", int(sys.argv[3])
n = hit = 0
end = time.time() + float(sys.argv[4])
while time.time() < end:
    for port in (3784, 4784):
        s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_DGRAM)
        if v6:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        if dev:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode())
        n += 1
        try:
            s.bind(("::" if v6 else "0.0.0.0", port))
            hit += 1
        except OSError as e:
            assert e.errno == 98, e
        s.close()
os.write(out, f"{n} {hit}\n".encode())
"""


def run(t):
    a = t.lab.node("a")
    a.dummy("eth0", "192.0.2.1/24")
    a.ip("link add red type vrf table 1001")
    a.ip("link set red up")
    a.dummy("eth1", "198.51.100.1/24")
    a.ip("link set eth1 master red")
    d = t.dut(a, PLAIN)
    ports = lambda: sorted(re.findall(r"(\S+):(3784|4784)\s", a.sh(["ss", "-Hlnu"])))

    def traced(name, do):
        """做一件事,期间 setsockopt 各多少次。"""
        out = f"{a.dir}/trace"
        pid = a.ask(op="spawn", argv=["strace", "-f", "-q", "-e", "trace=setsockopt", "-o", out, "-p", str(d.pid())], cwd="/", output=f"{a.dir}/strace.err")["pid"]
        time.sleep(1)
        do()
        time.sleep(1)
        a.sh(["kill", "-INT", str(pid)])
        time.sleep(0.5)
        x = open(out).read()
        assert "SO_PRIORITY" in x or name == "设备不在", x[:300]
        n = len(re.findall("SO_REUSE(?:PORT|ADDR)", x))
        t.rec(name + ":放开几次", n)
        assert (n > 0) == (name == "设备在"), f"{name}:放开了 {n} 次"
        return x

    traced("没写 vrf", lambda: d("restart plain"))
    t.rec("没写 vrf:在听", len(ports()))
    d.write(DEF + 'protocol bfd gone { vrf "nodev"; }\n')
    d("configure")
    time.sleep(1)

    def flap():
        for _ in range(8):
            a.ip("link set eth0 down")
            time.sleep(0.1)
            a.ip("link set eth0 up")
            time.sleep(0.1)

    traced("设备不在", flap)

    def red():
        d.write(RED)
        d("configure")

    x = traced("设备在", red)
    assert "SO_REUSEADDR" not in x, "谁都能共用的那种"
    # 同一个 VRF 再来一个:照样报占用,不会悄悄开出第二份
    d.write(RED + 'protocol bfd again { vrf "red"; }\n')
    d("configure")
    time.sleep(1)
    now = ports()
    t.rec("同一个 VRF 两个实例:在听", "\n".join(f"{x}:{y}" for x, y in now))
    assert len(now) == len(set(now)), now
    assert "again: Socket error" in d.log(), "同一个 VRF 开重了没有报"

    d.write(DEF)
    d("configure")
    time.sleep(0.5)
    secs, procs = ROUNDS * 0.12 + 4, []
    for dev in ("", "red", "eth1"):
        for v in "46":
            f = f"{a.dir}/thief-{dev or 'any'}{v}"
            cmd = 'exec python3 -B -c "$0" "$@" 7>' + f
            procs.append((f, a.ask(op="spawn", argv=["sh", "-c", cmd, THIEF, dev, v, "7", str(secs)], cwd="/", output=f + ".err")["pid"]))
    time.sleep(1.5)
    opened = 0
    for _ in range(ROUNDS):
        d.write(RED)
        d("configure")
        time.sleep(0.05)
        opened += len(ports()) == 8
        d.write(DEF)
        d("configure")
        time.sleep(0.05)
    time.sleep(max(3, secs - ROUNDS * 0.1))
    got = [tuple(map(int, open(f).read().split())) for f, _ in procs]
    t.rec("抢到几次", sum(h for _, h in got))
    print("绑了", [n for n, _ in got], "次,抢到", [h for _, h in got], ";red 开好", opened, "轮")
    assert min(n for n, _ in got) > 1000, got
    assert not any(h for _, h in got), got
    assert opened == ROUNDS, opened
