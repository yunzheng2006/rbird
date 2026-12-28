"""双方同时互连:留下的必须是同一条,会话不能刚建好又断。断一次,对端按平滑重启留着的路由就全撤了,重连还要再等一两秒。

次序由自制对端控制,不靠碰运气。对端的路由器号大,该留它发起的那条:
  晚取  对端还没取出我们连过去的那条:在它那条上先不能发 KEEPALIVE,不然它建好之后才取出来,会当成我们重启(官方这么判)
  让    对端先在我们那条上走完 OPEN、KEEPALIVE,再在它自己那条上发 OPEN,并照规矩放弃我们那条
  剩    会话在我们那条上建好之后,对端才连上来又马上关掉(同时互连剩下的,轮到处理时晚了)
  剩着  同上,但连着不关
  暴毙  会话刚建好,对端没打招呼就没了(不发 FIN)、马上又连上来:这条会被拒,但几秒内就得重新建起来
  重启  会话建好一阵之后对端真的重新连上来:这才当作对端重启,换到新的那条
只跑 rbird:官方在前三种里都会断。
"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from commitlib import need  # noqa: E402
from common import head, link  # noqa: E402

COVERS = ["BGP-056"]
CONF = head(1) + """protocol bgp one { local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; graceful restart on; hold time 90;
  connect delay time 1; connect retry time 1; error wait time 1, 2; debug all; ipv4 { import all; export none; }; }
"""

PEER = r'''
import json, socket, struct, sys, time
mode, out = sys.argv[1:]
say = []
NAME = {0: "断开", 1: "OPEN", 3: "NOTIFICATION", 4: "KEEPALIVE", None: "没等到"}
def msg(t, b=b""): return b"\xff" * 16 + struct.pack("!HB", 19 + len(b), t) + b
CAPS = bytes.fromhex("010400010001" "4006" "0078" "00010180" "4104" "0000fbf5")
OPEN = msg(1, struct.pack("!BHH", 4, 64501, 90) + socket.inet_aton("192.0.2.2") + bytes([len(CAPS) + 2, 2, len(CAPS)]) + CAPS)
KA, CEASE = msg(4), msg(3, b"\6\7")
def get(s, wait=5):
    """收一条:(类型, 内容);断了是 (0, b""),没等到是 (None, b"")。"""
    s.settimeout(wait)
    d = b""
    try:
        while len(d) < 19 or len(d) < struct.unpack("!H", d[16:18])[0]:
            x = s.recv((19 if len(d) < 19 else struct.unpack("!H", d[16:18])[0]) - len(d))
            if not x: return 0, b""
            d += x
    except socket.timeout: return None, b""
    except OSError: return 0, b""
    return d[18], d[19:]
def dial():
    s = socket.socket(); s.bind(("192.0.2.2", 0)); s.connect(("192.0.2.1", 179)); return s
def quiet(s, secs):
    """这么久之内没有断、没有收到 NOTIFICATION。"""
    end = time.monotonic() + secs
    while (left := end - time.monotonic()) > 0:
        t, b = get(s, left)
        if t in (0, 3): return "断了" if t == 0 else f"NOTIFICATION {b[0]}.{b[1]}"
    return "一直在"
l = socket.socket(); l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); l.bind(("192.0.2.2", 179)); l.listen()
print("ready", flush=True)
if mode == "晚取":
    time.sleep(2)  # 我们那条早就连上了,在队列里
    x = dial()
    say.append(["它发起的那条收到", NAME[get(x)[0]]])
    x.sendall(OPEN)
    say.append(["还没取出我们那条时", NAME[get(x, 0.5)[0]]])
    y, _ = l.accept()
    say.append(["取出来,收到", NAME[get(y)[0]]])
    y.sendall(OPEN)
    say.append(["随后", NAME[get(x)[0]]])
    x.sendall(KA)
    say.append(["它发起的那条", quiet(x, 2)])
else:
    y, _ = l.accept()
    assert get(y)[0] == 1
if mode == "晚取":
    pass
elif mode == "让":
    x = dial()
    say.append(["它发起的那条收到", NAME[get(x)[0]]])
    y.sendall(OPEN + KA)
    time.sleep(0.5)
    x.sendall(OPEN); y.sendall(CEASE); y.close()
    say.append(["随后", NAME[get(x)[0]]])
    x.sendall(KA)
    say.append(["它发起的那条", quiet(x, 3)])
else:
    y.sendall(OPEN + KA)
    assert get(y)[0] == 4
    if mode == "重启": time.sleep(6)
    if mode != "暴毙": x = dial()
    if mode == "剩": x.close()
    if mode == "暴毙":
        quiet(y, 1)  # 等它把 End-of-RIB 发完:关掉之后再来的报文会先招来 RST
        # TCP_REPAIR 下关掉不发 FIN,之后有报文来内核回 RST
        y.setsockopt(6, 19, 1); y.close(); at = time.monotonic()
        x = dial()
        say.append(["新来的那条收到", NAME[get(x, 1)[0]]])
        l.settimeout(20); y, _ = l.accept()
        say.append(["它重新连过来,收到", NAME[get(y)[0]]])
        say.append(["隔了几秒", "不到 4 秒" if time.monotonic() - at < 4 else f"{time.monotonic() - at:.1f} 秒"])
    else: say.append(["我们那条", quiet(y, 2)])
    if mode not in ("剩", "暴毙"): say.append(["新来的那条收到", NAME[get(x, 1)[0]]])
with open(out, "w") as f: json.dump(say, f, ensure_ascii=False)
time.sleep(1)
'''
WANT = {
    "晚取": [["它发起的那条收到", "OPEN"], ["还没取出我们那条时", "没等到"], ["取出来,收到", "OPEN"], ["随后", "KEEPALIVE"], ["它发起的那条", "一直在"]],
    "让": [["它发起的那条收到", "OPEN"], ["随后", "KEEPALIVE"], ["它发起的那条", "一直在"]],
    "剩": [["我们那条", "一直在"]],
    "剩着": [["我们那条", "一直在"], ["新来的那条收到", "断开"]],
    "暴毙": [["新来的那条收到", "断开"], ["它重新连过来,收到", "OPEN"], ["隔了几秒", "不到 4 秒"]],
    "重启": [["我们那条", "断了"], ["新来的那条收到", "OPEN"]],
}


def run(t):
    import lab

    bad = []
    for k, (mode, want) in enumerate(WANT.items()):
        a, b = t.lab.node(f"a{k}"), t.lab.node(f"b{k}")
        link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"], k + 1)
        with open(f"{b.dir}/peer.py", "w") as f:
            f.write(PEER)
        b.ask(op="spawn", argv=["python3", "-B", f"{b.dir}/peer.py", mode, f"{b.dir}/say"], cwd="/", output=f"{b.dir}/out")
        lab.wait_until("对端在听", lambda: "ready" in open(f"{b.dir}/out").read())
        d = t.dut(a, CONF)
        lab.wait_until("对端说完", lambda: os.path.exists(f"{b.dir}/say") and open(f"{b.dir}/say").read().endswith("]]"), 25)
        got = json.load(open(f"{b.dir}/say"))
        t.rec(mode, got)
        if got != want:
            print(mode, got, "该是", want, "\n" + "\n".join(x for x in d.log().split("\n") if " one: " in x), flush=True)
            bad.append(mode)
        d.stop()
    need(not bad, f"会话没留住:{bad}")
