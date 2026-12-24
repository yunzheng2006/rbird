#!/usr/bin/env python3
"""写内核、全表时控制组要留多少内存:内核里的路由也记在写它的那个组的账上。

  python3 -B compat/cases/load/kernmem.py [--sizes 1000000:220000,…] [--steps …] [--json 文件] 名字=程序 …    不限内存,量
  python3 -B compat/cases/load/kernmem.py --cap MB [--times 3] …                                                限到这么多,判
每个规模是 v4 条数:v6 条数。--peers 路上游各发一整份,全部写进内核。名字写 bird 就是官方;写 bird>x=程序 是先起官方、
灌满后停掉,由 x 接手(换装)。--cap 只加在 rbird 上。步骤依次做:
  load   灌表,写完内核
  swap   每条路由换属性、换下一跳,内核全部重写一遍
  drop   全部会话同时断开重连
  again  kill -9 之后在新的组里再起(带 -R),期间对端换了一版:内核里还留着上一轮的路由,要逐条改写
  calm   静置 --calm 秒
每一步记组的账(memory.current)和分项的最高值与收尾值:anon 是进程自己的,slab 里绝大部分是内核路由,sock 是套接字。
--lose v4:v6 另加两路 iBGP,各送来这么多落选的(进表,不进内核);--dead N 另有 N 条会话一直连不上。边缘节点就是这个形状。
有会话连不上时,again 那步内核协议要等平滑重启的时限到了才放开,这里把时限定成 30 秒。
峰值一律看 memory.peak。旧进程留在内核里的路由记在旧组上,新组和两组之和分开给。
官方启动时自己关掉透明大页,rbird 照系统设置;每遍都记下,比的时候要看清。
最后核对内核里的路由与该有的逐条相同(前缀、下一跳),一条不多一条不少。
给了不止两个规模时另算换算式:固定 + 每条 v4 多少字节 + 每条 v6 多少字节。
判据(--cap):没被杀;碰到上限 0 次;会话没多断;内核逐条相同;峰值离上限至少 10%。
"""
import argparse
import hashlib
import ipaddress
import json
import os
import re
import select
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "../../harness"), os.path.join(HERE, "..")]
from swap import hop, hop6, msg, nets, nets6, save, table, written as last_write  # noqa: E402

MB = 1e6


def hops(k, v):
    """第 k 路第 v 版的下一跳:单数版换成同网段的另一个。"""
    x = f"192.0.2.{10 + k}"
    return hop(x, v), str(hop6(x, v))


def sender(k, n4, n6, state):
    """一路上游。命令文件里写第几版就换到第几版;断了马上重连,从头发当时该是的那一版。"""
    st = {"sent": {}, "ups": 0, "drops": 0}
    want = lambda: int((open(state + ".cmd").read().split() or ["0"])[0]) if os.path.exists(state + ".cmd") else 0
    asn = 64510 + k
    make = lambda v: table(hops(k, 0)[0], asn, n4, v, n6=n6)
    v, tab = 0, make(0)
    st["ready"] = 0
    save(state, st)
    me, caps = hops(k, 0)[0], b"\x01\x04\x00\x01\x00\x01\x01\x04\x00\x02\x00\x01\x41\x04" + struct.pack("!I", asn)
    caps += b"\x40\x0a\x00\x78\x00\x01\x01\x80\x00\x02\x01\x80"
    while True:
        try:
            s = socket.socket()
            s.bind((me, 0))
            s.settimeout(20)
            s.connect(("192.0.2.1", 179))
            s.sendall(msg(1, struct.pack("!BHH", 4, 23456, 240) + socket.inet_aton(me) + bytes([len(caps) + 2, 2, len(caps)]) + caps) + msg(4))
            for _ in range(2):
                hdr = b""
                while len(hdr) < 19:
                    d = s.recv(19 - len(hdr))
                    if not d:
                        raise OSError("closed")
                    hdr += d
                need = struct.unpack_from("!H", hdr, 16)[0]
                while len(hdr) < need:
                    d = s.recv(need - len(hdr))
                    if not d:
                        raise OSError("closed")
                    hdr += d
        except OSError:
            time.sleep(0.02)
            continue
        s.setblocking(False)
        if want() != v:
            v, tab = want(), make(want())
        st["ups"] += 1
        tx, ka, told = memoryview(tab), time.monotonic(), False
        save(state, st)
        try:
            while True:
                r, w, _ = select.select([s], [s] if tx else [], [], 0.02)
                if r and not s.recv(1 << 16):
                    raise OSError("closed")
                if w:
                    tx = tx[s.send(tx[:1 << 18]):]
                if not tx and not told:
                    st["sent"][f"{st['ups']}.{v}"] = time.monotonic()
                    save(state, st)
                    told = True
                if not tx and time.monotonic() - ka > 40:
                    tx, ka = memoryview(msg(4)), time.monotonic()
                if not tx and told and want() != v:
                    v = want()
                    tab = make(v)
                    tx, told = memoryview(tab), False
        except OSError:
            st["drops"] += 1
            save(state, st)
            s.close()


def fold(rows):
    """与先后无关的摘要。"""
    n, total = 0, 0
    for x in rows:
        n, total = n + 1, (total + int.from_bytes(hashlib.blake2b(x.encode(), digest_size=16).digest(), "big")) % (1 << 128)
    return n, f"{total:032x}"


def inkernel():
    """这个网络命名空间里 proto bird 的全部路由:前缀和下一跳。"""
    out = []
    for f in "46":
        p = subprocess.Popen(["ip", f"-{f}", "-o", "route", "show", "proto", "bird"], stdout=subprocess.PIPE, text=True)
        out.append(fold(" ".join(x.split()[:3]) for x in p.stdout))
        p.wait()
    print(json.dumps(out))


def expected(n4, n6, v):
    g4, g6 = hops(0, v)
    return [list(fold(f"{x[1]}.{x[2]}.{x[3]}.0/24 via {g4}" for x in nets(n4))), list(fold(f"{ipaddress.IPv6Address(x[1:] + bytes(10))}/48 via {g6}" for x in nets6(n6)))]


class Watch:
    """每 0.1 秒看一次各组的账,按步骤留最高值。"""

    def __init__(self):
        self.groups, self.top, self.over = [], {}, threading.Event()
        threading.Thread(target=self.run, daemon=True).start()

    def now(self, groups=None):
        t = {}
        for g in groups or self.groups:
            try:
                s = {k: int(v) for k, v in (y.split() for y in g.get("memory.stat").splitlines())}
                for k, v in {"组占用": int(g.get("memory.current")), "进程 anon": s["anon"], "内核 slab": s["slab"], "内核全部": s["kernel"], "套接字": s["sock"], "文件": s["file"]}.items():
                    t[k] = t.get(k, 0) + v
            except (OSError, ValueError):
                pass
        return t

    def run(self):
        while not self.over.wait(0.1):
            for k, v in self.now().items():
                self.top[k] = max(self.top.get(k, 0), v)

    def step(self):
        """上一步的 {项: [最高, 收尾]},单位 MB。"""
        t, n = self.top, self.now()
        self.top = {}
        return {k: [round(max(t.get(k, 0), v) / MB, 1), round(v / MB, 1)] for k, v in n.items()}


def once(o, name, prog, n4, n6, cap):
    import lab
    from common import head, link
    from memory import Boxed, Group

    first, _, then = name.partition(">")
    impl = lambda x: "bird" if x == "bird" else "rbird"
    if prog != "bird":
        os.environ["RBIRD"] = prog
    info = {"v4": n4, "v6": n6, "上限 MB": cap, "步骤": []}
    made = []

    def group():
        g = Group(f"km{len(made)}")
        made.append(g)
        g.set("memory.swap.max", 0)
        if cap:
            g.set("memory.max", int(cap * MB))
        return g

    with lab.Lab() as l:
        a, f = l.node("a"), l.node("f")
        ips = [hops(k, 0) for k in range(o.peers)]
        link(a, f, "f0", "f0", ["192.0.2.1/24", "2001:db8::1/64"], [y for x in ips for y in (x[0] + "/24", x[1] + "/64")], 1)
        conf = head(1) + "protocol kernel k4 { graceful restart yes; ipv4 { import none; export all; }; }\nprotocol kernel k6 { graceful restart yes; ipv6 { import none; export all; }; }\n"
        conf += "".join(f"protocol bgp s{k} {{ local 192.0.2.1 as 64500; neighbor {ips[k][0]} as {64510 + k}; hold time 240; graceful restart yes; error wait time 1, 2; connect retry time 1; connect delay time 1; ipv4 {{ import all; export none; }}; ipv6 {{ import all; export none; }}; }}\n" for k in range(o.peers))
        if o.dead:
            conf += "graceful restart wait 30;\n"
        for p, addr in [(f"r{k}", 210 + k) for k in (1, 2) if o.lose] + [(f"off{k}", 230 + k) for k in range(o.dead)]:
            conf += f"protocol bgp {p} {{ local 192.0.2.1 as 64500; neighbor 192.0.2.{addr} as 64500; direct; hold time 240; graceful restart yes; error wait time 1, 2; connect retry time 1; connect delay time 1; " + " ".join(f"ipv{x} {{ gateway direct; import filter {{ if net ~ [ {own} ] then reject; accept; }}; export none; }};" for x, own in ((4, "198.19.0.0/16+"), (6, "3ffe::/16+"))) + " }\n"
        far = {f"r{k}": f"{f.dir}/r{k}" for k in (1, 2)} if o.lose else {}
        for k, p in enumerate(far, 1):
            f.ip(f"addr add 192.0.2.{210 + k}/24 dev f0")
            f.ip(f"addr add 2001:db8::{210 + k}/64 dev f0 nodad")
            f.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "edge.py"), "feeder", f"192.0.2.{210 + k}", "64500", *map(str, o.lose), str(k), far[p]], cwd="/", output=f"{f.dir}/err{p}")
        states = [f"{f.dir}/s{k}" for k in range(o.peers)]
        load = lambda k: json.load(open(states[k])) if os.path.exists(states[k]) else {"sent": {}, "ups": 0, "drops": 0}
        for k, s in enumerate(states):
            f.ask(op="spawn", argv=["python3", "-B", os.path.abspath(__file__), "sender", str(k), str(n4), str(n6), s], cwd="/", output=f"{f.dir}/err{k}")
        lab.wait_until("上游备好", lambda: all("ready" in load(k) for k in range(o.peers)), 120)
        a.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "swap.py"), "fibwatch", f"{a.dir}/fib"], cwd="/", output=f"{a.dir}/errfib")
        d = a.daemon(impl(first), conf, start=False)
        d.write(f"state-dir = {d.dir}/state\n", "rbird.limits")
        d.__class__ = Boxed
        w, g = Watch(), group()
        d.inside(g)
        w.groups = [g]
        gone = lambda: d.pid() is None

        def written(v):
            """内核里两族都整张是第 v 版了。"""
            n = [int(x) for x in a.sh(["python3", "-B", os.path.join(HERE, "swap.py"), "fibcount", *hops(0, v)], timeout=60).split()]
            return [n[0], n[2]] == [n4, n6] and all(t in (-1, k) for t, k in ((n[1], n4), (n[3], n6)))

        def wait(what, fn, most=400, every=0.5):
            t = time.monotonic()
            while not fn():
                if gone():
                    raise lab.Fail("进程没了")
                if time.monotonic() - t > most:
                    raise lab.Fail(f"{most} 秒还没{what}")
                time.sleep(every)

        def settle(v, ups, since=0.0):
            begun = time.monotonic()
            if since:
                wait("落选的也发完", lambda: all(os.path.exists(x) and json.load(open(x))["发完于"] > since for x in far.values()), every=0.5)
            wait("发完", lambda: all(load(k)["ups"] > ups[k] - 1 and f"{load(k)['ups']}.{v}" in load(k)["sent"] for k in range(o.peers)), every=0.1)
            # 旁听通知,静下来才整表核对:紧着倒整张表会把写内核拖慢
            wait("写完内核", lambda: last_write(f"{a.dir}/fib", [g for g, n in zip(hops(0, v), (n4, n6)) if n], begun, lambda: written(v)) is not None, every=0.2)
            time.sleep(3)

        v, asked = 0, 0
        cmd = lambda: [open(s + ".cmd.new", "w").write(str(v)) and os.rename(s + ".cmd.new", s + ".cmd") for s in states]
        try:
            for step in o.steps.split(","):
                t0, extra = time.monotonic(), {}
                w.top = {}
                ups = [load(k)["ups"] for k in range(o.peers)]
                if step == "load":
                    d.start()
                    settle(v, [1] * o.peers, t0)
                elif step == "swap":
                    v += 1
                    cmd()
                    settle(v, ups)
                elif step == "drop":
                    for k in range(o.peers):
                        d(f"restart s{k}")
                    for p in far:
                        d(f"restart {p}")
                    asked += o.peers
                    settle(v, [x + 1 for x in ups], t0)
                elif step == "again":
                    os.kill(d.pid(), signal.SIGKILL)
                    lab.wait_until("停掉", gone, 60)
                    v += 1
                    cmd()
                    old, g = g, group()
                    if then:
                        d.impl = impl(then)
                    d.args = ["-R"]
                    d.inside(g)
                    w.groups = [old, g]
                    time.sleep(1)
                    extra["停掉后旧组还剩"] = {k: round(x / MB, 1) for k, x in w.now([old]).items()}
                    d.start()
                    asked += o.peers
                    settle(v, [x + 1 for x in ups], t0)
                    extra["收尾时旧组"] = {k: round(x / MB, 1) for k, x in w.now([old]).items()}
                    extra["收尾时新组"] = {k: round(x / MB, 1) for k, x in w.now([g]).items()}
                    extra["新组峰值"] = round(int(g.get("memory.peak")) / MB, 1)
                elif step == "calm":
                    time.sleep(o.calm)
                info["步骤"].append({"步": step, "秒": round(time.monotonic() - t0 - (3 if step != "calm" else 0), 1), "MB [最高, 收尾]": w.step(), **extra})
            real = json.loads(a.sh(["python3", "-B", os.path.abspath(__file__), "inkernel"], timeout=300))
            info["内核条数"], same = [x[0] for x in real], real == expected(n4, n6, v)
        except (lab.Fail, OSError) as e:
            info["停在"], same = str(e)[:300], False
            info["步骤"].append({"步": "没做完", "MB [最高, 收尾]": w.step()})
        w.over.set()
        info["峰值 MB"] = [round(int(x.get("memory.peak")) / MB, 1) for x in made]
        info["碰到上限"], info["被杀"] = [x.events()["max"] for x in made], [x.events()["oom_kill"] for x in made]
        info["会话多断了"] = sum(load(k)["drops"] for k in range(o.peers)) - asked
        info["内核逐条相同"] = same
        log = d.log() if os.path.exists(d.log_path) else ""
        info["级别"] = sorted(set(re.findall(r"Load level \w+: memory (\w+)", log)))
        # 正常时必须一行都没有;原文留前几行,好看清是缺内存还是别的
        odd = [x[20:200] for x in log.split("\n") if re.search(r"<(ERR|BUG|FATAL|WARN)>", x) and "Load level" not in x]
        info["日志里的出错行"] = [len(odd), odd[:6]]
        if d.pid():
            info["THP_enabled"] = re.search(r"THP_enabled:\s+(\d)", open(f"/proc/{d.pid()}/status").read())[1]
            d.stop(timeout=120)
    for g in made:
        # 路由随网络命名空间一起删,内核要过一会儿才还完
        for _ in range(100):
            try:
                os.rmdir(g.path)
                break
            except OSError:
                time.sleep(0.2)
    return info


def fit(rows):
    """最小二乘:固定 + 每条 v4 + 每条 v6。rows 是 [(v4, v6, 字节)]。"""
    use = [0] + [i for i in (1, 2) if len({r[i - 1] for r in rows}) > 1]
    x = [[1, r[0], r[1]] for r in rows]
    m = [[sum(p[i] * p[j] for p in x) for j in use] + [sum(p[i] * r[2] for p, r in zip(x, rows))] for i in use]
    for i in range(len(m)):
        p = max(range(i, len(m)), key=lambda q: abs(m[q][i]))
        m[i], m[p] = m[p], m[i]
        m[i] = [y / m[i][i] for y in m[i]]
        for q in range(len(m)):
            if q != i:
                m[q] = [y - m[q][i] * z for y, z in zip(m[q], m[i])]
    k = dict(zip(use, (r[-1] for r in m)))
    out = {"固定 MB": round(k[0] / MB, 1), "每条 v4 字节": round(k[1]) if 1 in k else None, "每条 v6 字节": round(k[2]) if 2 in k else None}
    out["最大误差 MB"] = round(max(abs(sum(k.get(i, 0) * p[i] for i in range(3)) - r[2]) for p, r in zip(x, rows)) / MB, 1)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sizes", default="1000000:220000")
    ap.add_argument("--peers", type=int, default=2)
    ap.add_argument("--lose", type=lambda x: tuple(map(int, x.split(":"))))
    ap.add_argument("--dead", type=int, default=0)
    ap.add_argument("--steps", default="load,swap,swap,drop,again,calm")
    ap.add_argument("--calm", type=int, default=30)
    ap.add_argument("--cap", type=float)
    ap.add_argument("--times", type=int, default=1)
    ap.add_argument("--json", help="接着写,一场不够下一场接着跑")
    ap.add_argument("progs", nargs="+")
    o = ap.parse_args()
    got = json.load(open(o.json)) if o.json and os.path.exists(o.json) else {}
    bad = 0
    for t in range(o.times):
        for size in o.sizes.split(","):
            n4, n6 = map(int, size.split(":"))
            for x in o.progs:
                name, _, prog = x.partition("=")
                i = once(o, name, prog or "bird", n4, n6, o.cap if name != "bird" else None)
                got.setdefault(name + (f"@{o.cap}" if o.cap else ""), []).append(i)
                print(f"{name} {size} 第 {t + 1} 遍", json.dumps(i, ensure_ascii=False), flush=True)
                if o.json:
                    json.dump(got, open(o.json, "w"), ensure_ascii=False)
                if o.cap and name != "bird":
                    for ok, what in ((not any(i["被杀"]) and "停在" not in i, "没被杀、做完了"), (not any(i["碰到上限"]), "碰到上限 0 次"), (i["会话多断了"] == 0, "会话没多断"), (i["内核逐条相同"], "内核逐条相同"), (max(i["峰值 MB"]) <= o.cap * 0.9, "峰值离上限至少 10%")):
                        print("  达标" if ok else "  不达标", what)
                        bad += not ok
                else:
                    bad += not i["内核逐条相同"] or i["会话多断了"] != 0
    for name, v in got.items():
        v = [i for i in v if "停在" not in i]
        if len({(i["v4"], i["v6"]) for i in v}) > 2 and "@" not in name:
            print(f"== {name} 换算式({o.peers} 路上游)")
            pick = lambda fn: [(i["v4"], i["v6"], fn(i) * MB) for i in v]
            most = lambda i, k: max(s["MB [最高, 收尾]"][k][0] for s in i["步骤"])
            for what, fn in (("组峰值 memory.peak", lambda i: max(i["峰值 MB"])), ("最高:进程自己(anon)", lambda i: most(i, "进程 anon")), ("最高:内核全部", lambda i: most(i, "内核全部")), ("静置后:组占用", lambda i: i["步骤"][-1]["MB [最高, 收尾]"]["组占用"][1]), ("静置后:内核全部", lambda i: i["步骤"][-1]["MB [最高, 收尾]"]["内核全部"][1])):
                print(f"  {what}", json.dumps(fit(pick(fn)), ensure_ascii=False))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    if sys.argv[1:2] == ["sender"]:
        sender(int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), sys.argv[5])
    elif sys.argv[1:2] == ["inkernel"]:
        inkernel()
    else:
        main()
