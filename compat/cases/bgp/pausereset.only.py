"""会话正停读的时候对端复位连接:收发线程不能空转,恢复读时照常当作断开。

内存级别调到"高",外部会话限到每秒约 1 MB;对端不停地灌同一批路由,所以大半时间停着不读,数据堵在对端手里。
确认堵着以后发 RST,量收发线程在随后 0.1 秒里用掉的 CPU。限速每次停约八分之一秒,空转的话平均每回几十毫秒。
每回之后会话都要能重新建起来,最后路由一条不少。只跑 rbird:官方没有限速。
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from commitlib import need  # noqa: E402
from common import head, link  # noqa: E402

COVERS = ["OVL-042"]
N, REPS, LINE = 2000, 30, 5.0  # LINE:平均每回最多几毫秒
CONF = head(1) + """protocol bgp one { local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; passive; hold time 90;
  connect delay time 1; connect retry time 1; error wait time 1, 1; error forget time 1; ipv4 { import all; export none; }; }
"""
LIMITS = "memory-limit = 128M\nmemory-elevated = 1%\nmemory-high = 2%\nmemory-critical = 99%\n"

PEER = r'''
import fcntl, glob, json, os, select, socket, struct, sys, time
pid, N, REPS, out = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
def msg(t, b=b""): return b"\xff" * 16 + struct.pack("!HB", 19 + len(b), t) + b
OPEN = msg(1, struct.pack("!BHH", 4, 64501, 90) + socket.inet_aton("192.0.2.2") + bytes.fromhex("0e020c0104000100014104") + struct.pack("!I", 64501))
def ann(i, v):
    a = bytes.fromhex("400101004002060201") + struct.pack("!I", 64501) + bytes.fromhex("400304c0000202") + b"\xc0\x08\x04" + struct.pack("!HH", 65010, v)
    return msg(2, struct.pack("!HH", 0, len(a)) + a + b"\x18" + struct.pack("!I", (20 << 24) + (i << 8))[:3])
FULL = [b"".join(ann(i, v) for i in range(N)) for v in (1, 2)]
def cpu():
    """收发线程用掉的 CPU,毫秒。"""
    n, t = 0, 0
    for d in glob.glob(f"/proc/{pid}/task/*"):
        if open(d + "/comm").read().startswith("bgp-"):
            n += 1; t += int(open(d + "/schedstat").read().split()[0])
    assert n, "没找到收发线程"
    return t / 1e6
left = lambda s: struct.unpack("i", fcntl.ioctl(s, 0x5411, b"\0" * 4))[0]  # SIOCOUTQ
def up():
    end = time.monotonic() + 30
    while time.monotonic() < end:
        s = socket.socket(); s.settimeout(3); s.bind(("192.0.2.2", 0))
        try:
            s.connect(("192.0.2.1", 179)); s.sendall(OPEN + msg(4))
            b = b""
            while b"\x00\x13\x04" not in b:
                x = s.recv(4096)
                if not x: raise OSError
                b += x
            return s
        except OSError: s.close(); time.sleep(0.1)
    sys.exit("会话建不起来")
got = []
for k in range(REPS):
    s = up(); s.setblocking(False)
    data, pos, turn, t0, stuck = FULL[0], 0, 0, time.monotonic(), None
    while True:
        now = time.monotonic()
        if now > t0 + 20: sys.exit("一直堵不住,限速没生效")
        # 每回换一个时刻,别总赶上刚停或快恢复
        if stuck and now - stuck > 0.02 + 0.003 * (k % 10): break
        try:
            pos += s.send(data[pos:pos + 65536]); stuck = None
            if pos >= len(data): turn += 1; data, pos = FULL[turn % 2], 0
        except BlockingIOError:
            stuck = stuck or now; time.sleep(0.001)
    assert left(s) > 0
    # 有没读的也好,没有也好,这样关一定是 RST
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    a = cpu(); s.close(); time.sleep(0.1); got.append(round(cpu() - a, 2))
s = up(); s.settimeout(60); s.sendall(FULL[0])
with open(out + ".new", "w") as f: json.dump(got, f)
os.rename(out + ".new", out)
end = time.monotonic() + 60
while time.monotonic() < end:
    time.sleep(10); s.sendall(msg(4))
'''


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"], 1)
    d = t.dut(a, CONF, files={"rbird.limits": f"state-dir = {a.dir}/state\n{LIMITS}"})
    lab.wait_until("级别到位", lambda: "high" in d("show status load").text, 10)
    with open(f"{b.dir}/peer.py", "w") as f:
        f.write(PEER)
    out = f"{b.dir}/res"
    b.ask(op="spawn", argv=["python3", "-B", f"{b.dir}/peer.py", str(d.pid()), str(N), str(REPS), out], cwd="/", output=out + ".err")
    try:
        lab.wait_until("对端说完", lambda: os.path.exists(out), 240)
    except lab.Fail:
        print(open(out + ".err").read()[-1500:], flush=True)
        raise
    with open(out) as f:
        ms = json.load(f)
    lab.wait_until("路由齐了", lambda: d("show route protocol one count").text.startswith(f"{N} of "), 60)
    mean = sum(ms) / len(ms)
    print(f"复位后 0.1 秒里收发线程的 CPU:平均 {mean:.2f} 毫秒,逐回 {ms}", flush=True)
    t.rec("平均毫秒", f"{mean:.2f}")
    need(len(ms) == REPS and mean < LINE, f"停读时被复位,收发线程空转:平均 {mean:.1f} 毫秒,线是 {LINE}")
