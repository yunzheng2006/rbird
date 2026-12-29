"""别的程序和被测的抢同一批标签:误动了别人几条,别人那条空了多久。官方和 rbird 用同一把尺。

  RBIRD=程序 python3 -B compat/bench/mplsrace.py bird|rbird 场景 秒数 [被测每次撤、加之后歇几毫秒]     只在实验虚拟机里跑,要有 mpls_router 模块
场景
  apart   号码错开:对方不停地改 6000–6019,被测不停地撤、加 5000–5019
  held    对方事先占着 5000–5009 里的奇数号,不再动;被测照样撤、加 5000–5019
  same    对方不停地写、删 5000–5019,被测不停地撤、加同一批
  slow    同 same,但对方像管理程序那样一条一条地写,每条之间歇 5 毫秒
数的办法:另开一个套接字听内核的标签路由通知。通知按真实次序来,带着谁发起的、删的是哪条。
误动 = 别人的路由被被测删掉或盖掉;空了多久 = 到同一个标签又有了别人写的那种路由为止(写回的,或别人自己又写的)。
"丢通知"不为 0 时各数只是大概:被测不歇的话一秒改几万条,听的一方跟不上;这时以被测自己日志里的条数为准。
输出一行 JSON。
"""
import collections
import json
import os
import select
import signal
import socket
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
OURS = range(5000, 5020)


def watch(out, foreign):
    """节点里跑:写 foreign 文件里的端口号是对方的,其余的都是被测的。"""
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
    s.setsockopt(socket.SOL_SOCKET, 33, 64 << 20)  # SO_RCVBUFFORCE
    s.bind((0, 0))
    s.setsockopt(270, 1, 27)
    s.setblocking(False)
    owner, gone = {}, {}
    r = collections.Counter()
    gaps, stop = [], []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    print("ready", flush=True)
    theirs = set()
    while True:
        if not select.select([s], [], [], 0.2)[0]:
            if stop:
                break
            continue
        try:
            d = s.recv(1 << 20)
        except OSError as e:
            r["丢通知"] += e.errno == 105
            continue
        t = time.monotonic()
        while len(d) >= 28:
            n, ty, fl, _, pid = struct.unpack_from("=IHHII", d)
            b, d = d[16:n], d[(n + 3) & ~3:]
            if len(b) < 20 or b[0] != 28:
                continue
            proto, at, label = b[5], 12, None
            while at + 4 <= len(b):
                k, y = struct.unpack_from("=HH", b, at)
                if k < 4:
                    break
                if y & 0x3FFF == 1:
                    label = struct.unpack_from("!I", b, at + 4)[0] >> 12
                at += (k + 3) & ~3
            # 写着 proto bird 的只会是被测写的;不是它写的那种路由,第一次出现时记下端口
            if ty == 24 and proto != 12 and label not in gone:
                theirs.add(pid)
            mine = pid not in theirs
            if ty == 24:
                if mine and proto == 12:
                    r["被测写"] += 1
                    if owner.get(label, 12) != 12:
                        r["误盖"] += 1
                        gone[label] = t
                elif not mine:
                    r["对方写"] += 1
                if proto != 12 and label in gone:
                    gaps.append((t - gone.pop(label)) * 1e6)
                    r["写回的" if mine else "对方自己又写的"] += 1
                owner[label] = proto
            elif ty == 25:
                if mine:
                    r["被测删"] += 1
                    if proto != 12:
                        r["误删"] += 1
                        gone[label] = t
                else:
                    r["对方删"] += 1
                    gone.pop(label, None)
                owner.pop(label, None)
    gaps.sort()
    pick = lambda q: round(gaps[min(len(gaps) - 1, int(len(gaps) * q))]) if gaps else None
    r.update({"最后还空着": len(gone)})
    with open(out, "w") as f:
        json.dump({**r, "空档微秒 中位/九成/最长": [pick(0.5), pick(0.9), pick(1)]}, f, ensure_ascii=False)


def agent(kind, secs):
    """节点里跑:对方。自己拼报文,一个套接字。"""
    import random

    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
    s.bind((0, 0))
    dev = socket.if_nametoindex("eth0")

    def msg(ty, fl, label, gw):
        b = struct.pack("=BBBBBBBBI", 28, 20, 0, 0, 254, 3, 0, 1, 0)
        b += struct.pack("=HH", 8, 1) + struct.pack("!I", label << 12 | 256)
        if ty == 24:
            b += struct.pack("=HHI", 8, 4, dev) + struct.pack("=HHH4s", 10, 18, 2, bytes([192, 0, 2, gw])) + b"\0\0"
        return struct.pack("=IHHII", 16 + len(b), ty, fl, 1, 0) + b

    def do(m):
        s.send(m)
        s.recv(4096)

    end, rnd = time.monotonic() + secs, random.Random(7)
    labels = list(OURS if kind in ("same", "slow") else range(6000, 6020))
    while time.monotonic() < end:
        x = rnd.choice(labels)
        if rnd.random() < 0.5:
            do(msg(24, 1 | 4 | 0x100 | 0x400, x, 4 + rnd.randrange(4)))  # REPLACE | CREATE
        else:
            do(msg(25, 1 | 4, x, 0))
        if kind == "slow":
            time.sleep(0.005)


def main(impl, kind, secs, rest=0.0):
    sys.path.insert(0, os.path.join(HERE, "../harness"))
    sys.path.insert(0, os.path.join(HERE, "../cases"))
    import lab
    from common import head

    conf = head() + "mpls domain d1; mpls table mt;\nprotocol static m1 { mpls { domain d1; table mt; label policy static; }; " + " ".join(f"route mpls {x} via 192.0.2.9;" for x in OURS) + " }\nprotocol kernel km { scan time 1; mpls { domain d1; table mt; export all; }; }\n"
    me = os.path.abspath(__file__)
    with lab.Lab() as l:
        a = l.node("a")
        a.sh(["sysctl", "-qw", "net.mpls.platform_labels=10000"])
        a.dummy("eth0", "192.0.2.1/24")
        a.ask(op="spawn", argv=["python3", "-B", me, "--watch", f"{a.dir}/w.json"], cwd="/", output=f"{a.dir}/w.out")
        lab.wait_until("在听", lambda: "ready" in open(f"{a.dir}/w.out").read())
        if kind == "held":
            for x in list(OURS)[1:10:2]:
                a.ip(f"-M route replace {x} via inet 192.0.2.4 dev eth0")
        d = a.daemon(impl, conf)
        time.sleep(2)
        if kind != "held":
            a.ask(op="spawn", argv=["python3", "-B", me, "--agent", kind, str(secs)], cwd="/", output=f"{a.dir}/g.out")
        end, flips = time.monotonic() + secs, 0
        while time.monotonic() < end:
            d("disable m1")
            time.sleep(rest / 1000)
            d("enable m1")
            time.sleep(rest / 1000)
            flips += 1
        time.sleep(1.5)
        a.sh(["pkill", "-f", "mplsrace.py --watch"])
        lab.wait_until("写完", lambda: os.path.exists(f"{a.dir}/w.json") and open(f"{a.dir}/w.json").read().endswith("}"), 20)
        log = d.log()
        r = json.load(open(f"{a.dir}/w.json"))
        print(json.dumps({"程序": impl, "场景": kind, "秒": secs, "歇": rest, "翻了几次": flips, **r, "日志说写回": log.count("put it back"), "日志说写不回": log.count("could not put it back")}, ensure_ascii=False))
        d.stop()


if __name__ == "__main__":
    if sys.argv[1] == "--watch":
        watch(sys.argv[2], None)
    elif sys.argv[1] == "--agent":
        agent(sys.argv[2], float(sys.argv[3]))
    else:
        main(sys.argv[1], sys.argv[2], *map(float, sys.argv[3:]))
