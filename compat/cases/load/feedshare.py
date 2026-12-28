#!/usr/bin/env python3
"""忙机上给对端发整张表时,收的那边受不受拖累(OVL-034)。

  python3 -B compat/cases/load/feedshare.py [--routes 200000] [--times 3] [--idle] [--only 一个,慢的,四个,十六个,十六堵,紧] 名字=程序 …
程序写 bird 就是官方,必须带上它作对照。每一遍里各份程序、各种情形轮着跑,同一份输入。

表先装好、写进内核。被测和四个空转的程序关进一个组,合起来一核;一路落选的对端不停地换整张表的属性。先量 3 秒没有下发的,
再让要整表的对端连进来,量到它们都收齐。情形:
  一个 四个 十六个   几个要整表的对端同时连进来
  慢的    唯一的那个每秒只收 100 KB,永远收不齐,量 8 秒:它拖不拖累换表那路
  十六堵  十六个都连上就再也不读,量 8 秒:压在里面的占多少内存,过后还不还
  紧      同"四个",组的内存上限一直跟着占用调,占用保持在上限的 78%("偏高"级)
每次都记:
  换表    那一路每秒灌进去多少 MB,没有下发时、下发途中各多少
  撤销    每 0.1 秒从一路单独的会话撤一条,每 0.5 秒在换表那一路的报文中间夹一条。从最后一个字节交给内核算起,
          到被测的内核里没有了、到另一个对端收到撤销,各多久
  内存    整组的占用比要整表的对端连进来之前多出多少:途中最高、停下那一刻(两种堵住的情形)
  会话    有没有断
只印数,判的只有:会话不断、每条撤销都到、"紧"真的到过偏高级。写内核,独占虚拟机。
"""
import argparse
import datetime
import json
import os
import re
import select
import statistics
import struct
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "../../harness"), os.path.join(HERE, "..")]
import lab  # noqa: E402
import swap  # noqa: E402
from common import head, link  # noqa: E402
from memory import CPUHOG, Boxed, Group  # noqa: E402

DUT, MARKS = "192.0.2.1", 200
CASES = {"一个": 1, "慢的": 1, "四个": 4, "十六个": 16, "十六堵": 16, "紧": 4}
STUCK = ("慢的", "十六堵")
net = lambda g, k: bytes([32, 198, 19, g, k])


def mark(g, k, local, asn):
    """宣告一条标记"""
    a = b"\x40\x01\x01\x00\x40\x02\x06\x02\x01" + struct.pack("!I", asn) + b"\x40\x03\x04" + swap.socket.inet_aton(local)
    return swap.msg(2, struct.pack("!HH", 0, len(a)) + a + net(g, k))


gone = lambda g, k: swap.msg(2, struct.pack("!H", 5) + net(g, k) + b"\0\0")


def churner(local, asn, n, state):
    """不停换表,每 0.5 秒在报文之间夹一条撤销。"""
    first = swap.table(local, asn, n, 0)
    tabs = [swap.table(local, asn, n, v) for v in (1, 2)]
    size = struct.unpack_from("!H", first, 16)[0]
    st = {"撤": {}, "量": [], "断": 0}
    s = swap.dial(local, asn, DUT)
    tx = memoryview(b"".join(mark(1, k, local, asn) for k in range(MARKS)) + first)
    total, v, at, k, say, beat, tag = 0, 0, 0, 0, 0, time.monotonic(), None
    go = False
    while True:
        r, w, _ = select.select([s], [s] if tx else [], [], 0.01)
        now = time.monotonic()
        try:
            if r and not s.recv(1 << 16):
                raise OSError
            if w:
                m = s.send(tx)
                tx, total = tx[m:], total + m
        except BlockingIOError:
            pass
        except OSError:
            st["断"] = 1
            return swap.save(state, st)
        if not tx:
            if tag is not None:
                st["撤"][tag], tag = now, None
            go = go or os.path.exists(state + ".go")
            if go and k < MARKS and now - beat >= 0.5:
                tx, tag, k, beat = memoryview(gone(1, k)), k, k + 1, now
            elif go:
                t = tabs[v % 2]
                step = size * 350
                tx = memoryview(t)[at:at + step]
                at += step
                if at >= len(t):
                    at, v = 0, v + 1
        if now > say:
            say = now + 0.1
            st["量"].append([now, total])
            st["好"] = not tx or go
            swap.save(state, st)


def marker(local, asn, state):
    """单独一路,每 0.1 秒撤一条。"""
    st, k, s = {"撤": {}, "断": 0}, 0, swap.dial(local, asn, DUT)
    s.setblocking(True)
    s.sendall(b"".join(mark(2, k, local, asn) for k in range(MARKS)))
    st["好"] = True
    swap.save(state, st)
    while True:
        time.sleep(0.1)
        if select.select([s], [], [], 0)[0] and not s.recv(1 << 16):
            st["断"] = 1
            return swap.save(state, st)
        if k < MARKS and os.path.exists(state + ".go"):
            s.sendall(gone(2, k))
            st["撤"][k] = time.monotonic()
            k += 1
            swap.save(state, st)


def reader(local, asn, state, slow):
    """只收。`slow`:1 每秒 100 KB,不看内容,2 一点不读;0就是观察者,记下每条撤销什么时候到。"""
    dial = swap.dial
    st, buf, s = {"到": {}, "断": 0}, b"", dial(local, asn, DUT)
    if slow:
        s.setsockopt(swap.socket.SOL_SOCKET, swap.socket.SO_RCVBUF, 65536)
    swap.save(state, st)
    while slow == 2:
        # 不读也看得见断没断:对方关了会带 HUP 或出错
        p = select.poll()
        p.register(s, select.POLLHUP | select.POLLERR)
        st["断"] = int(bool(p.poll(200)))
        swap.save(state, st)
    while True:
        select.select([s], [], [], 1)
        try:
            d = s.recv(10000 if slow else 1 << 18)
        except BlockingIOError:
            continue
        except OSError:
            d = b""
        now = time.monotonic()
        if not d:
            st["断"] = 1
            return swap.save(state, st)
        if slow == 1:
            time.sleep(0.1)
            continue
        buf += d
        while len(buf) >= 19 and len(buf) >= (ln := struct.unpack_from("!H", buf, 16)[0]):
            if buf[18] == 2:
                m = struct.unpack_from("!H", buf, 19)[0]
                for i in range(21, 21 + m, 5):
                    st["到"][f"{buf[i + 3]}.{buf[i + 4]}"] = now
            buf = buf[ln:]
        swap.save(state, st)


def taker(local, asn, n, state):
    dial = swap.dial

    def noted(*a):
        s = dial(*a)
        swap.save(state + ".at", time.monotonic())
        return s

    swap.dial = noted
    swap.receiver(local, asn, DUT, n, state)
    swap.save(state + ".gone", 1)


def read(path):
    return json.load(open(path)) if os.path.exists(path) else None


def once(o, impl, prog, case, g):
    os.environ["RBIRD"] = prog
    outs, r = CASES[case], {}
    with lab.Lab() as l:
        a, f = l.node("a"), l.node("f")
        ip = lambda i: f"192.0.2.{10 + i}"
        link(a, f, "f0", "f0", [DUT + "/24"], [ip(i) + "/24" for i in range(4 + outs)] + ["192.0.2.110/24", "192.0.2.111/24"], 1)
        conf = head(1) + "protocol kernel k { ipv4 { import none; export all; }; }\n"
        for i, (name, sends) in enumerate([("win", 1), ("churn", 1), ("mark", 1), ("watch", 0)] + [(f"out{i}", 0) for i in range(outs)]):
            if sends:
                x = "import all; export none;"
            elif name == "watch":
                x = "import none; export where net ~ 198.19.0.0/16;"
            else:
                x = 'import none; export where proto = "win";'
            conf += f"protocol bgp {name} {{ local {DUT} as 64500; neighbor {ip(i)} as {64510 + i}; passive; hold time 240; ipv4 {{ {x} }}; }}\n"
        d = a.daemon(impl, conf, start=False)
        d.__class__ = Boxed
        d.inside(g)
        d.start()
        me, st = os.path.abspath(__file__), lambda n: f"{f.dir}/{n}"
        role = lambda n, *x: f.ask(op="spawn", argv=["python3", "-B", me, "角色", *map(str, x), st(n)], cwd="/", output=st(n) + ".err")

        def wait(what, fn, most):
            end = time.monotonic() + most
            while not fn():
                if time.monotonic() > end:
                    errs = "".join(open(f"{f.dir}/{x}").read()[-300:] for x in os.listdir(f.dir) if x.endswith(".err"))
                    raise lab.Fail(f"{most} 秒还没{what} {errs}")
                time.sleep(0.02)

        role("watch", "reader", ip(3), 64513, 0)
        f.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "swap.py"), "sender", ip(0), "64510", DUT, str(o.routes), st("win")], cwd="/", output=st("win.err"))
        role("mark", "marker", ip(2), 64512)
        role("churn", "churner", ip(1), 64511, o.routes)
        wait("起来", lambda: (read(st("win")) or {}).get("ready") and (read(st("mark")) or {}).get("好") and (read(st("churn")) or {}).get("好"), 120)
        fib = lambda: int(re.search(r"^Main:.*?Prefixes:\s+(\d+)", a.sh(["cat", "/proc/net/fib_triestat"]), re.S | re.M)[1])
        wait("写齐", lambda: fib() >= o.routes + 2 * MARKS, 120)
        time.sleep(2)
        shift, mon = time.time() - time.monotonic(), f"{a.dir}/mon"
        a.ask(op="spawn", argv=["env", "TZ=UTC", "ip", "-o", "-ts", "monitor", "route"], cwd="/", output=mon)

        def heard():
            # 订阅上之前的变更看不见:自己加一条再删,见到了才开始
            a.sh(["ip", "route", "add", "blackhole", "198.19.255.1/32"])
            a.sh(["ip", "route", "del", "blackhole", "198.19.255.1/32"])
            time.sleep(0.05)
            return "198.19.255.1" in open(mon).read()

        wait("监听就位", heard, 20)
        for _ in range(0 if o.idle else 4):
            g.set("cgroup.procs", a.ask(op="spawn", argv=["python3", "-c", CPUHOG], cwd="/", output="/dev/null")["pid"])
        o.idle or g.set("cpu.max", "100000 100000")
        for x in ("mark", "churn"):
            open(st(x) + ".go", "w").close()
        time.sleep(2)
        t = [time.monotonic()]
        over, now = threading.Event(), lambda: int(g.get("memory.current"))

        def squeeze():
            while not over.wait(0.05):
                g.set("memory.max", int(now() / 0.78))

        if case == "紧":
            g.set("memory.swap.max", 0)
            threading.Thread(target=squeeze, daemon=True).start()
        time.sleep(3)
        base, top = now(), [0]

        def peak():
            while not over.wait(0.02):
                top[0] = max(top[0], now())

        threading.Thread(target=peak, daemon=True).start()
        for i in range(outs):
            role(f"out{i}", *(("reader", ip(4 + i), 64514 + i, 1 + (case == "十六堵")) if case in STUCK else ("taker", ip(4 + i), 64514 + i, o.routes)))
        if case in STUCK:
            wait("连上", lambda: all(read(st(f"out{i}")) for i in range(outs)), 60)
            t.append(time.monotonic())
            time.sleep(8)
            t.append(time.monotonic())
            r["停下多占 MB"] = round((now() - base) / 1e6, 1)
        else:
            wait("都连上", lambda: all(read(st(f"out{i}.at")) for i in range(outs)), 60)
            t.append(min(read(st(f"out{i}.at")) for i in range(outs)))
            wait("都收齐", lambda: all((read(st(f"out{i}")) or {}).get("0") for i in range(outs)), o.most)
            done = sorted(read(st(f"out{i}"))["0"] - read(st(f"out{i}.at")) for i in range(outs))
            t.append(max(read(st(f"out{i}"))["0"] for i in range(outs)))
            r["收齐 [最快,最慢]"] = [round(done[0], 2), round(done[-1], 2)]
            r["全部收齐"] = round(t[2] - t[1], 2)
        over.set()
        time.sleep(0.3)
        r["途中最多多占 MB"] = round((top[0] - base) / 1e6, 1)
        g.set("memory.max", "max")
        if case == "紧" and impl == "rbird":
            r["级别"] = sorted({x for x in re.findall(r"Load level \S+ memory (\w+)", d.log())})
        sent = {f"{n}.{k}": v for n, x in ((1, "churn"), (2, "mark")) for k, v in read(st(x))["撤"].items() if v <= t[2]}
        g.set("cpu.max", "max 100000")

        def deleted():
            out = {}
            for x in open(mon):
                if m := re.match(r"\[(\S+?)\] Deleted 198\.19\.(\d+\.\d+) ", x):
                    out[m[2]] = datetime.datetime.fromisoformat(m[1]).replace(tzinfo=datetime.timezone.utc).timestamp() - shift
            return out

        lost = lambda: [sorted(set(sent) - set(x)) for x in (deleted(), read(st("watch"))["到"])]
        try:
            wait("撤销都到", lambda: not any(lost()), 20)
        except lab.Fail:
            # 分得清是真没撤,还是撤了没看见
            left = re.findall(r"^198\.19\.(\d+\.\d+) ", a.sh(["ip", "route", "show", "root", "198.19.0.0/16"]), re.M)
            here = re.findall(r"^198\.19\.(\d+\.\d+)/32", d("show route where net ~ 198.19.0.0/16").text, re.M)
            no = lost()
            raise lab.Fail(f"撤销没都到:内核通知没见到 {no[0][:5]},对端没收到 {no[1][:5]};其中内核里还在 {sorted(set(sent) & set(left))[:5]},路由表里还在 {sorted(set(sent) & set(here))[:5]}")
        kern, far, amount = deleted(), read(st("watch"))["到"], read(st("churn"))["量"]

        def late(way, got, lo, hi):
            v = sorted(got[k] - x for k, x in sent.items() if k[0] == way and lo <= x <= hi)
            return [len(v), round(statistics.median(v) * 1000, 1), round(v[-1] * 1000, 1)] if v else [0]

        for name, lo, hi in (("没下发", t[0], t[1] - 0.1), ("下发中", t[1], t[2])):
            x, y = (min(amount, key=lambda v: abs(v[0] - q)) for q in (lo, hi))
            r[name] = {
                "换表 MB/秒": round((y[1] - x[1]) / 1e6 / max(y[0] - x[0], 0.1), 2),
                **{f"撤销毫秒 [条,中位,最长] {w},{dst}": late(c, got, lo, hi) for c, w in (("1", "夹在换表里"), ("2", "单独一路")) for dst, got in (("到内核", kern), ("到对端", far))},
            }
        r["断过"] = [x for x in ("mark", "churn", "watch") if read(st(x))["断"]] + [f"out{i}" for i in range(outs) if os.path.exists(st(f"out{i}") + ".gone") or case in STUCK and read(st(f"out{i}"))["断"]] + ["win"] * read(st("win"))["drops"]
        d.stop(timeout=120)
    return r


def main():
    if sys.argv[1:2] == ["角色"]:
        x = sys.argv[2:]
        return {"churner": lambda: churner(x[1], int(x[2]), int(x[3]), x[4]), "marker": lambda: marker(x[1], int(x[2]), x[3]), "reader": lambda: reader(x[1], int(x[2]), x[4], int(x[3])), "taker": lambda: taker(x[1], int(x[2]), int(x[3]), x[4])}[x[0]]()
    ap = argparse.ArgumentParser()
    ap.add_argument("--routes", type=int, default=200000)
    ap.add_argument("--times", type=int, default=3)
    ap.add_argument("--most", type=int, default=180)
    ap.add_argument("--idle", action="store_true", help="不抢核,也不限一核")
    ap.add_argument("--only", default=",".join(CASES))
    ap.add_argument("progs", nargs="+")
    o = ap.parse_args()
    progs = [("bird", "bird") if x == "bird" else tuple(x.split("=", 1)) for x in o.progs]
    bad = 0
    for t in range(o.times):
        for c in o.only.split(","):
            for n, prog in progs[::-1] if t % 2 else progs:
                g = Group(f"share{os.getpid()}-{t}-{c}-{n}")
                try:
                    r = once(o, "bird" if prog == "bird" else "rbird", prog, c, g)
                    bad |= n != "bird" and (bool(r["断过"]) or c == "紧" and not {"elevated", "high", "critical"} & set(r["级别"]))
                except lab.Fail as e:
                    r = {"失败": str(e)[:600]}
                    bad |= n != "bird"
                for _ in range(100):
                    try:
                        os.rmdir(g.path)
                        break
                    except OSError:
                        time.sleep(0.1)
                print(f"第 {t + 1} 遍 {c} {n}", json.dumps(r, ensure_ascii=False), flush=True)
    sys.exit(bad)


if __name__ == "__main__":
    main()
