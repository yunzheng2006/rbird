"""进程没了再起,BGP 学来的路由在内核里会不会先被清掉再重学:只出数,不判。官方和 rbird 都能跑。

路由由对端灌入。死法:kill -9、被 OOM 杀、`down` 正常停、`graceful restart` 命令停;起的时候带不带 `-R`;
内核扫描间隔 10 秒、60 秒。从动手之前就开始旁听内核通知,记:死前删过多少(正常停才会有)、重启之后删过多少、
从第一条删掉到最后一次补齐隔了多久、同时最多缺多少条、停稳后还缺多少。
被测的 BGP 计时器用默认值(连接延迟 5 秒),和现网一样;对端重连很快。

  N=路由条数(默认 20000)  SCANS=10,60  HOWS=kill,oom,down,gr  FLAGS=0,1
"""
import importlib.util
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "cases"))
from common import head, link  # noqa: E402

N = int(os.environ.get("N", "20000"))
SCANS = [int(x) for x in os.environ.get("SCANS", "10,60").split(",")]
HOWS = os.environ.get("HOWS", "kill,oom,down,gr").split(",")
FLAGS = [int(x) for x in os.environ.get("FLAGS", "0,1").split(",")]
NAME = {"kill": "kill -9", "oom": "OOM", "down": "down", "gr": "graceful restart 命令"}


def conf(scan):
    return head() + f"""protocol bgp up {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; graceful restart on; ipv4 {{ import all; export none; }}; }}
protocol kernel k4 {{ kernel table 3100; metric 640; scan time {scan}; graceful restart on; ipv4 {{ export where source = RTS_BGP; }}; }}
"""


PEER = head(2) + """protocol static s { ipv4;
include "routes.inc";
}
protocol bgp d { local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; connect delay time 1; connect retry time 1; error wait time 1, 2; graceful restart on; ipv4 { import none; export all; next hop self; }; }
"""
# 自己听内核通知:`ip monitor` 的接收缓冲受系统上限限制,一次删几千条就会丢,而且不声不响。
# 每条记(时刻, 是不是删除, 前缀);标准输入关掉时一起写出来。丢过通知就写 LOST
LISTEN = r'''
import select, socket, struct, sys, time
s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
s.setsockopt(socket.SOL_SOCKET, 33, 256 << 20)
s.bind((0, 0x40))
s.setblocking(False)
print("on", flush=True)
raw, lost = [], 0
while True:
    r = select.select([s, 0], [], [], 5)[0]
    if s in r:
        try:
            while True:
                b = s.recv(1 << 18); raw.append((time.time(), b))
        except BlockingIOError: pass
        except OSError as e:
            if e.errno != 105: raise
            lost += 1
        continue
    if 0 in r: break
for at, b in raw:
    while len(b) >= 16:
        n, ty = struct.unpack_from("IH", b)
        if ty in (24, 25):
            plen, table, dst, a = b[17], b[20], "0.0.0.0", 28
            while a + 4 <= n:
                l, t = struct.unpack_from("HH", b, a)
                if l < 4: break
                if t == 1: dst = socket.inet_ntoa(b[a + 4:a + 8])
                if t == 15: table = struct.unpack_from("I", b, a + 4)[0]
                a += (l + 3) & ~3
            if table == 3100: print(f"{at:.6f} {int(ty == 25)} {dst}/{plen}")
        b = b[(n + 3) & ~3:]
if lost: print("LOST", lost)
'''
net = lambda i: f"{20 + (i >> 16)}.{i >> 8 & 255}.{i & 255}.0/24"


def one(t, oom, lock, k, how, flag, scan, out):
    import lab

    with lock:
        a, b = t.lab.node(f"a{k}"), t.lab.node(f"b{k}")
        link(a, b, "eth0", "eth0", ["192.0.2.1/24"], ["192.0.2.2/24"])
    g = oom.Group(f"rs{k}")
    try:
        d = g.start(a, lambda: t.dut(a, conf(scan)))
        p = t.peer(b, PEER, files={"routes.inc": "".join(f"route {net(i)} unreachable;\n" for i in range(N))})
        ns = ["nsenter", "-t", str(a.p.pid), "-n"]
        kern = lambda: set(re.findall(r"^(\S+/24) ", subprocess.run([*ns, "ip", "-4", "route", "show", "table", "3100"], capture_output=True, text=True).stdout, re.M))
        want = {net(i) for i in range(N)}
        lab.wait_until("写齐", lambda: len(kern()) == N, 180, 1)
        # 官方的路由刷新、内核扫描都过一轮再动手
        time.sleep(3)
        path = f"{a.dir}/mon"
        mon = subprocess.Popen([*ns, "python3", "-c", LISTEN], stdin=subprocess.PIPE, stdout=open(path, "w+"), text=True)
        lab.wait_until("听上", lambda: os.path.getsize(path) > 0, 20)
        pid = d.pid()
        t0 = time.time()
        if how == "kill":
            os.kill(pid, signal.SIGKILL)
        elif how == "oom":
            n = g.kills()
            g.put("memory.max", str(int(g.get("memory.current")) // 2))
            end = time.monotonic() + 60
            while oom.alive(pid) and time.monotonic() < end:
                try:
                    d("show route all")
                except (OSError, lab.Fail):
                    pass
            assert g.kills() > n, "没有真的被 OOM 杀掉"
        else:
            d("down" if how == "down" else "graceful restart")
        lab.wait_until("退出", lambda: not oom.alive(pid), 60)
        g.put("memory.max", "max")
        time.sleep(2)
        held = len(kern())
        d.args = ["-R"] if flag else []
        t1 = time.time()
        g.start(a, d.start)
        # 过一轮扫描,再多等一会儿;路由早就齐了也等,看之后的扫描删不删
        time.sleep(scan + 15)
        try:
            lab.wait_until("补齐", lambda: kern() >= want, 120, 1)
        except lab.Fail:
            pass
        left = len(want - kern())
        assert mon.poll() is None, "监听自己退出了"
        mon.stdin.close()
        assert mon.wait(60) == 0
        have, worst, first, last, dels, before, adds = set(want), 0, None, None, 0, 0, 0
        with open(path) as f:
            assert f.readline() == "on\n"
            for x in f:
                assert not x.startswith("LOST"), f"内核丢了通知:{x}"
                w = x.split()
                m, at = (None, None, None, None, w[1] == "1", w[2]), float(w[0])
                if m[5] not in want:
                    continue
                if at < t1:
                    before += bool(m[4])
                    (have.discard if m[4] else have.add)(m[5])
                    if at < t1 and m[4] and first is None:
                        first = at
                    continue
                if m[4]:
                    dels += 1
                    have.discard(m[5])
                    first = first or at
                else:
                    adds += 1
                    have.add(m[5])
                worst = max(worst, N - len(have))
                last = at if len(have) == N else last
        out[k] = dict(停法=NAME[how], R=bool(flag), 扫描=scan, 停的时候删=before, 启动前内核还有=held, 启动后删=dels, 启动后写=adds, 启动后最多同时缺=max(worst, N - held),
                      启动到第一条删=None if first is None or first < t1 else round(first - t1, 1),
                      第一条删到补齐=None if first is None or last is None else round(last - first, 1),
                      对得上=len(have) == N - left and N - before == held,
                      启动到补齐=None if last is None else round(last - t1, 1), 最后还缺=left)
        d.stop()
        p.stop()
    finally:
        for x in g.get("cgroup.procs").split():
            os.kill(int(x), 9)
        g.close()


def run(t):
    sp = importlib.util.spec_from_file_location("oomcase", os.path.join(HERE, "../cases/load/oom.case.py"))
    oom = importlib.util.module_from_spec(sp)
    sp.loader.exec_module(oom)
    lock, k = threading.Lock(), 0
    for scan in SCANS:
        for flag in FLAGS:
            out, err, ts = {}, [], []
            for how in HOWS:
                k += 1

                def go(k=k, how=how):
                    try:
                        one(t, oom, lock, k, how, flag, scan, out)
                    except BaseException as e:
                        err.append((NAME[how], flag, scan, repr(e)[:400]))

                ts.append(threading.Thread(target=go))
                ts[-1].start()
            [x.join() for x in ts]
            for i in sorted(out):
                print(t.impl, json.dumps(out[i], ensure_ascii=False), flush=True)
            for e in err:
                print(t.impl, "出错", e, flush=True)
