#!/usr/bin/env python3
"""替换一台之前的整机对照:用那一台的真实配置加全量公开路由表,逐条比官方与 rbird。

  nodediff.py run  <配置目录> <mrt_feed> <数据目录> <程序> <结果目录> [选项]    跑一种程序,存下每一步的全部内容
  nodediff.py diff <结果目录一> <结果目录二> [--show 条数]                      逐条比,列每一类的条数和差异;有差异返回 1

配置目录与 shape.json 的写法见 shape.py;`UPLINK=` 指定上联接口名。结果目录里有真实配置的内容,不得进仓库。

  nodediff.py swap <配置目录> <mrt_feed> <数据目录> <现用程序> <换上的程序> <结果目录> [--max N] [--how down|kill|gr] [--back] [--no-gr 会话] [--want 会话:JSON] [--cpus 0] [--avail MB --swap MB]
     全表下换程序:先跑现用的,灌完停稳,停掉它、起另一个;每 0.2 秒记内核路由条数、可用内存,列出各步用时、
     空档多长、各对端何时断开与重新建立。--how gr:给内核协议加上 graceful restart,用 `graceful restart` 停、带 -R 起,看能不能认领旧程序留下的路由;
     另报每个对端从断开到收回换之前全部前缀、收到 End-of-RIB 各多久。--want 覆盖某个会话喂的内容(写法同 shape.json 的一项)。
     --cpus 0:被测只用这些核。--avail MB:旧程序稳定后,只再给这么多内存(--swap MB 是另可换出多少,机器要有 swap;--limit MB 是告诉 rbird 的上限,照真机算:物理内存的八成),看新程序的峰值与收齐时间。
     --churn 秒:换上的程序停稳后,让喂全表的对端合计每秒改 --churn-rate 条的属性(五分之一先撤再宣告),记这段的峰值与出现时刻、换页、有没有被杀,停手后再等同样久看回落多少;--churn-rate 可给几档,逗号分开;档写 reset / cease 是喂全表的 eBGP 对端断开(直接断、或先发通知)再连上,整表换成新属性重灌;--back 换回来之后同样来一遍。
     --flow:换的时候真的发包穿过被测,看断没断、断多久,并列出骨干邻居何时掉、何时回来。--hog 30:同一个核上另有一个进程占三成 CPU。
     --why:查为什么慢、为什么掉:官方主循环里耗时长的事、perf 采样、OSPF hello 与 BFD 实际发出的间隔、换前换后内核路由的写法差在哪、邻居的日志。
     --only:只跑现用的那个,报完条数与内存就停,用来核对数据集。
     --no-gr 指定的会话装作不支持平滑重启。--back 再换回来。结束时存一份,可与 run 的 steady 用 diff 比

`run` 的选项:
  --flap 会话        断开再重连这个对端
  --edit 文件:正则:替换   重配置那一步改哪里(可多次)
  --max N           每个会话最多喂几条(试跑用)
  --filtered        给每个 BGP 通道加 import keep filtered,连被过滤器拒掉的也比
  --tamper          灌完后多发一条路由。用来证明比较能报警:这一份和另一份比必须有差异

依次停在四处存结果:稳态 steady、对端断开 down、重连 back、改配置重载 reconf。每处存:
  routes   全部表的全部路由(含落选、写内核失败的标记)和全部属性
  kernel   内核全部表里由被测写的路由
  to-*     每个会话的对端此刻实际收着的路由
  cli      用官方 birdc 执行的查询命令的输出
"""
import argparse
import collections
import ctypes
import difflib
import heapq
import ipaddress
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import time
from hashlib import blake2b

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "../harness")]
import norm  # noqa: E402

STEPS = ("steady", "down", "back", "reconf")
H = lambda b: blake2b(b, digest_size=8).hexdigest()
ROA = re.compile(rb"AS\d+ ")
STAMP = re.compile(rb"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(\.\d+)?")


def say(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


# ---------- 整理成可以归并比较的索引 ----------

def sort(path):
    subprocess.run(["sort", "-S", "400M", "-T", os.path.dirname(path), "-o", path, path], check=True, env={**os.environ, "LC_ALL": "C"})


def index_routes(raw, idx):
    """raw:`show route table all all` 去掉应答编号的原文。

    每个前缀一行:表|前缀、最优路由的摘要、全部路由按原次序的摘要、不计次序的摘要、条数、在原文里的位置。"""
    n = 0
    with open(raw, "rb") as f, open(idx, "wb") as w:
        table, key, start, pos, parts = b"?", None, 0, 0, []

        def flush():
            best = H(parts[0]) if parts and b"] *" in parts[0].split(b"\n", 1)[0] else "-"
            ds = [H(p) for p in parts]
            w.write(b"%s|%s\t%s\t%s\t%s\t%d\t%d\t%d\n" % (table, key, best.encode(), H("".join(ds).encode()).encode(), H("".join(sorted(ds)).encode()).encode(), len(parts), start, pos - start))

        for ln in f:
            c = ln[:1]
            if c == b"\t":
                parts[-1] += ln
            elif c == b" ":
                parts.append(STAMP.sub(b"<t>", ln.strip()) + b"\n")
                n += 1
            else:
                if key:
                    flush()
                key = None
                if ln.startswith(b"Table "):
                    table = ln.split()[1].rstrip(b":")
                elif ln.strip():
                    key, _, rest = ln.partition(b" ")
                    if ROA.match(rest):  # 同一前缀可以有好几个起源,各算各的
                        origin, _, rest = rest.partition(b" ")
                        key += b" " + origin
                    start, parts = pos, [STAMP.sub(b"<t>", rest.strip()) + b"\n"]
                    n += 1
            pos += len(ln)
        if key:
            flush()
    sort(idx)
    return n


def index_lines(raw, idx, key):
    n = 0
    with open(raw, "rb") as f, open(idx, "wb") as w:
        for ln in f:
            ln = ln.rstrip(b"\n")
            w.write(key(ln) + b"\t" + ln + b"\n")
            n += 1
    sort(idx)
    return n


def kernel_key(ln):
    """表、前缀、优先级。"""
    w = ln.split()
    k = 1 if w[0] in (b"unicast", b"unreachable", b"blackhole", b"prohibit") else 0
    get = lambda x: w[w.index(x) + 1] if x in w else b"-"
    v = b"6" if b":" in w[k] or b" via fe80" in ln or b"pref " in ln else b"4"
    return b"%s|%s|%s %s" % (v, get(b"table"), w[k], get(b"metric"))


# ---------- 跑 ----------

def query_raw(sock, cmd, path):
    """一条命令的应答去掉编号后写进文件,返回应答码。"""
    import socket

    s = socket.socket(socket.AF_UNIX)
    s.settimeout(300)
    s.connect(sock)
    f = s.makefile("rb", buffering=1 << 20)
    f.readline()
    for c in ("restrict", cmd):
        s.sendall(c.encode() + b"\n")
        with open(path, "wb", buffering=1 << 20) as w:
            while True:
                ln = f.readline()
                if not ln:
                    raise SystemExit("控制口断开,应答不完整")
                if ln[:1] in b" +":
                    w.write(ln[1:])
                elif ln[4:5] == b"-":
                    w.write(ln[5:])
                else:
                    code = int(ln[:4])
                    break
    s.close()
    if code >= 8002:
        raise SystemExit(f"{cmd}:{ln!r}")
    return code


def commands(c, text, probe):
    """平台和现场代理用到的查询命令。"""
    tables = [f"{m[1]}" for m in re.finditer(r"^ipv[46] table (\w+);", text, re.M)]
    out = ["show status", "show protocols", "show protocols all", "show interfaces", "show interfaces summary", "show bfd sessions",
           "show ospf neighbors", "show ospf interface", "show ospf topology", "show ospf state", "show ospf lsadb",
           "show route count", "show route table all count", "show route table all primary count", "show memory", "configure status"]
    ospf = re.findall(r"^protocol ospf v\d (\w+)", text, re.M)
    out += [f"show ospf {x} {p}" for p in ospf for x in ("neighbors", "interface", "topology", "state", "lsadb")]
    out += [f"show route table {t} count" for t in tables]
    for k in c.bgp:
        out += [f"show protocols {k}", f"show route protocol {k} count", f"show route primary protocol {k} count", f"show route export {k} count", f"show route noexport {k} count"]
    out += [f"show route where ({c.asn}, 8, {k}) ~ bgp_large_community count" for k in (1, 2, 3)]
    for t in tables:
        v = "4" if re.search(rf"^ipv4 table {t};", text, re.M) else "6"
        for a in probe[v]:
            out += [f"show route for {a} table {t}", f"show route for {a} table {t} all", f"show route for {a} table {t} primary"]
    for p in ospf:
        out.append(f"show route protocol {p} all")
    return list(dict.fromkeys(out))


class Flow:
    """换程序期间真的发包穿过被测,看断没断。out:从一个骨干口进、按全表从上联口出;back:从上联口进、去骨干邻居后面。"""

    def __init__(self, shape, net, uplink):
        import socket
        import threading

        d = net.d
        # 后面有 v4 环回地址的骨干口;都没有就用互联地址
        homes = {i: [str(a) for a, n in net.home.items() if n is net.near[i][0] and a.version == 4] for i in sorted(net.near)}
        port = next((i for i in homes if homes[i]), sorted(net.near)[0])
        homes6 = [str(a) for a, n in net.home.items() if n is net.near[port][0] and a.version == 6 and not a.is_link_local]
        near = net.near[port][0]
        # 骨干口和上联口进来的都查平台那张表,与真机的策略路由一样
        d.sh("true" + "".join(f"; ip -{v} rule add iif {i} lookup 1000 pref 91" for i in (port, uplink) for v in "46"))
        ways = []
        for v in "46":
            by, inner = {}, {}  # 按下一跳分,一个上游一组;走骨干口的按口分
            for x in d.sh(f"ip -{v} route show table 1000").splitlines():
                w = x.split()
                if f"dev {uplink}" in x and "via" in w and "/" in w[0]:
                    by.setdefault(w[w.index("via") + 1], []).append(w[0])
                elif "via" in w and "/" in w[0] and w[w.index("dev") + 1] in net.near:
                    inner.setdefault(w[w.index("dev") + 1], []).append(w[0])
            for i, far in sorted(inner.items()):
                far = [str(ipaddress.ip_network(x)[1]) for x in far[:: max(1, len(far) // 40)]][:40]
                ways.append((f"v{v} 上游进、骨干 {i} 出(全表目的地)", net.up, uplink, net.near[i][0], far))
            for k, (via, far) in enumerate(sorted(by.items(), key=lambda x: -len(x[1]))[:6]):
                far = [str(ipaddress.ip_network(x)[1]) for x in far[:: max(1, len(far) // 40)]][:40]
                ways.append((f"v{v} 骨干进、上游{k + 1}出", near, port, net.up, far))
            behind = homes[port] if v == "4" else homes6
            behind = behind or re.findall(r"inet6? ([\d.a-f:]+)/\d+ (?:brd \S+ )?scope global", near.sh(f"ip -{v} -o addr show dev e0"))
            assert by, f"v{v} 没有可用的目的地"
            if behind:
                ways.append((f"v{v} 上游进、骨干出", net.up, uplink, near, behind))
            else:
                say(f"v{v} 上游进、骨干出:骨干后面没有地址可发,这个方向没测")
        self.go, self.sent, self.got = True, {}, {}
        for name, a, i, b, to in ways:
            six = ":" in to[0]
            mac = lambda n, x: bytes.fromhex(re.search(r"link/ether (\S+)", n.sh(f"ip -o link show {x}"))[1].replace(":", ""))
            tx, rx = a.socket(socket.AF_PACKET, socket.SOCK_RAW, 0), b.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x86DD if six else 0x800))
            # 只要 UDP 目的端口 4009:灌表时这个口上流量很大
            prog = [(0x30, 0, 0, 9), (0x15, 0, 4, 17), (0xB1, 0, 0, 0), (0x48, 0, 0, 2), (0x15, 0, 1, 4009), (6, 0, 0, 200), (6, 0, 0, 0)]
            if six:
                prog = [(0x30, 0, 0, 6), (0x15, 0, 3, 17), (0x28, 0, 0, 42), (0x15, 0, 1, 4009), (6, 0, 0, 200), (6, 0, 0, 0)]
            self.keep = getattr(self, "keep", []) + [ctypes.create_string_buffer(b"".join(struct.pack("HBBI", *x) for x in prog))]
            rx.setsockopt(socket.SOL_SOCKET, 26, struct.pack("HL", len(prog), ctypes.addressof(self.keep[-1])))
            rx.bind(("e0", 0x86DD if six else 0x800))
            rx.settimeout(0.5)
            tx.bind(("e0", 0))
            head = mac(d, i) + mac(a, "e0") + (b"\x86\xdd" if six else b"\x08\x00")
            self.sent[name], self.got[name] = [], set()
            threading.Thread(target=self.send, args=(name, tx, head, to), daemon=True).start()
            threading.Thread(target=self.recv, args=(name, rx, 48 if six else 28), daemon=True).start()

    def send(self, name, tx, head, to):
        k = 0
        while self.go:
            for n, x in enumerate(to):
                if ":" in x:
                    ip = struct.pack("!IHBB16s16s", 6 << 28, 16, 17, 60, ipaddress.ip_address("2001:db8:9::9").packed, ipaddress.ip_address(x).packed)
                    self.sent[name].append((time.monotonic(), n, k))
                    tx.send(head + ip + struct.pack("!HHHHII", 4009, 4009, 16, 0, k, n))
                    k += 1
                    continue
                ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 36, k & 0xFFFF, 0, 60, 17, 0, bytes([198, 51, 100, 9]), ipaddress.ip_address(x).packed)
                c = sum(struct.unpack("!10H", ip))
                c = (c & 0xFFFF) + (c >> 16)
                ip = ip[:10] + struct.pack("!H", ~(c + (c >> 16)) & 0xFFFF) + ip[12:]
                self.sent[name].append((time.monotonic(), n, k))
                tx.send(head + ip + struct.pack("!HHHHII", 4009, 4009, 16, 0, k, n))
                k += 1
            time.sleep(0.1)

    def recv(self, name, rx, at):
        while self.go:
            try:
                p = rx.recv(200)
                self.got[name].add(struct.unpack("!I", p[at : at + 4])[0])
            except OSError:
                pass

    def take(self, since):
        """每个方向:发了多少、丢了多少、第几秒丢的、单个目的地最长断多久。"""
        time.sleep(1)
        out = []
        for name, all_ in self.sent.items():
            # 换之前就一个包都没通过的目的地不算进丢包,另外列出条数
            had = {x[1] for x in list(all_) if x[0] < since and x[2] in self.got[name]}
            dead = {x[1] for x in list(all_)} - had
            w = [x for x in list(all_) if since <= x[0] < time.monotonic() - 0.8 and x[1] in had]
            bad = [x for x in w if x[2] not in self.got[name]]
            worst, was = 0, {}
            for t, n, k in w:
                if k in self.got[name]:
                    was[n] = t
                worst = max(worst, t - was.get(n, since))
            out.append(f"{name}:{len({x[1] for x in w})} 个目的地,发 {len(w)} 丢 {len(bad)}" + (f"(第 {bad[0][0] - since:.1f} 到 {bad[-1][0] - since:.1f} 秒)" if bad else "") + f",单个目的地最长断 {worst if bad else 0:.1f} 秒" + (f";另有 {len(dead)} 个换之前就不通,没算" if dead else ""))
        return out


def swap(a):
    """换程序的空档。对端一连上就重新宣告,和真的邻居一样。"""
    import threading

    import shape

    os.makedirs(a.out)
    tmp = tempfile.mkdtemp(prefix="nd-")
    feeds, dut, stop, seen = {}, None, threading.Event(), {}
    had, told, top, trace, lost, level = {}, {}, {}, [], [], []
    perf = calls = None
    cg, box = f"/sys/fs/cgroup/nodediff-{os.getpid()}", []
    if a.cpus or a.avail:
        with open("/sys/fs/cgroup/cgroup.subtree_control", "w") as f:
            f.write("+memory +cpu" if a.weight else "+memory")
        os.mkdir(cg)
        if a.weight:
            with open(cg + "/cpu.weight", "w") as f:
                f.write(str(a.weight))
        # 限额只由内核执行,不让被测看见:rbird 会沿控制组往上读 memory.max 来定档,而真机上没有这层上限
        box = ["unshare", "-m", "sh", "-c", f'echo $$ > {cg}/cgroup.procs; mount -t tmpfs none /sys/fs/cgroup; exec "$@"', "sh", *(["taskset", "-c", a.cpus] if a.cpus else [])]

    def mem(k):
        with open(f"{cg}/{k}") as f:
            return f.read().split()

    use = lambda k: int(mem(k)[0]) / (1 << 20)

    def paged(k):  # 控制组里要更新的内核才有这两项,读整机的
        with open("/proc/vmstat") as f:
            return int(re.search(rf"^{k} (\d+)", f.read(), re.M)[1])

    def stat(k):
        x = mem("memory.stat")
        return int(x[x.index(k) + 1])

    def cap():
        """像小内存机器:旧程序稳定之后,上限 = 它与内核已经占着的 + 还可用的。之后两个程序都在这里面跑。"""
        now = int(mem("memory.current")[0]) - stat("file")
        for k, v in (("memory.swap.max", a.swap << 20), ("memory.max", now + (a.avail << 20))):
            with open(f"{cg}/{k}", "w") as f:
                f.write(str(v))
        say(f"此刻占用 {now >> 20} MB(其中内核 {stat('kernel') >> 20}),上限定为 {(now >> 20) + a.avail} MB,可换出 {a.swap} MB")
    try:
        with open(a.conf + "/shape.json") as f:
            want = json.load(f)
        for x in a.want:  # 会话:JSON,覆盖 shape.json 里喂的内容
            k, v = x.split(":", 1)
            want[k] = json.loads(v)
        src = a.conf
        if a.dead:  # 两端一起改:邻居的写法照这份配置来
            src = tmp + "/src"
            __import__("shutil").copytree(a.conf, src)
            with open(src + "/protocols/ospf.conf") as f:
                s = f.read()
            s, n = re.subn(r"(type ptp; cost \d+;)", rf"\1 dead {a.dead};", s)
            assert n, "没有改到 OSPF 接口"
            with open(src + "/protocols/ospf.conf", "w") as f:
                f.write(s)
        c = shape.Conf(src, tmp + "/conf")
        if a.how == "gr":
            added = 0
            for p in __import__("glob").glob(tmp + "/conf/**/*.conf", recursive=True):
                with open(p) as f:
                    s = f.read()
                s, n = re.subn(r"^(protocol kernel \w+ \{)", r"\1 graceful restart yes;", s, flags=re.M)
                added += n
                with open(p, "w") as f:
                    f.write(s)
            # 不说出来的话,原配置缺这一行也测不出来,真换装时内核路由会被清掉
            print(f"注意:{added} 个内核协议的 graceful restart 是这里加上的,不代表原配置里有;原配置要另外查", file=sys.stderr, flush=True)
        net = shape.Net(c, tmp)
        roa = shape.Feed(net.d, a.feed, "rtr", "127.0.0.1:3323", a.data + "/vrp") if "protocol rpki" in c.text else None
        top_up = [k for k in c.bgp if want.get(k, {}).get("file") and not k.startswith("ibgp")]
        for k, s in c.bgp.items():
            o = {x: y for x, y in want.get(k, {}).items() if x != "share"}
            if a.max:
                o["max"] = min(a.max, o.get("max", a.max))
            at = f"[{s['ip']}]:{s['port']}" if s["ip"].version == 6 else f"{s['ip']}:{s['port']}"
            nh = [s["ip"] if s["ip"].version == 4 else "192.0.2.1", s["ip"] if s["ip"].version == 6 else "2001:db8::1"]
            feeds[k] = shape.Feed(net.home[s["ip"]], a.feed, "peer", at, s["asn"], s["af"], *nh, "keep=1", *([] if k in a.no_gr else ["gr=120" if a.churn and k in top_up else "gr=1"]), *[f"{x}={a.data + '/' if x == 'file' else ''}{y}" for x, y in o.items()])
        t0, log = time.monotonic(), []
        note = lambda what: log.append((round(time.monotonic() - t0, 2), what))

        def attend(k, f):
            done = 0
            while not stop.is_set():
                with f.cv:
                    f.cv.wait(0.5)
                    new, done = [x for x in f.lines[done:] if x], len(f.lines)
                for x in new:
                    if x[0] == "marked":  # 不能用 want:它会抽走行,这里的下标就错了
                        had[k] = int(x[1])
                    if x[0] == "churn" and len(x) == 3:
                        told[k] = int(x[2])
                    if x[0] == "renewed":
                        told[k] = 0
                    if x[0] == "closed" and "起" in top:
                        lost.append(k)
                    if x[0] in ("connected", "closed", "back", "eor"):
                        now = time.monotonic() - t0
                        what = x[0] if x[0] != "eor" else "eor" + x[1]
                        seen.setdefault(k, {}).setdefault(what, (now, x[-1]))
                        note(f"{k} " + {"connected": "连上", "closed": "断开", "back": f"收回换之前的全部前缀,手上 {x[-1]} 条", "eor": f"收到 End-of-RIB(v{x[1 % len(x)]}),还差 {x[-1]} 条"}[x[0]])
                    if x[0] == "connected":
                        f.cmd("announce")

        for k, f in feeds.items():
            threading.Thread(target=attend, args=(k, f), daemon=True).start()
        size, need = [], sum(len(o) for o in c.ospf.values())
        used = []  # 控制组里的 (时刻, 用量不算文件缓存, 进程自己的),MB

        def watch():
            while not stop.wait(0.2):
                n = shape.kernel(net.d.p.pid)
                with open("/proc/meminfo") as f:
                    mem = int(re.search(r"MemAvailable:\s+(\d+)", f.read())[1]) // 1024
                size.append((round(time.monotonic() - t0, 2), sum(n.values()), mem))
                if box:
                    try:
                        used.append((size[-1][0], use("memory.current") - stat("file") / (1 << 20), stat("anon") / (1 << 20)))
                    except (OSError, ValueError):  # 刚好收尾
                        pass
                if "起" in top:
                    try:
                        cur = {"常驻": shape.rss(dut.pid)["VmRSS"], "换出": use("memory.swap.current"), "用量": use("memory.current") - stat("file") / (1 << 20)}
                        cur["常驻加换出"] = cur["常驻"] + cur["换出"]
                        for x, y in cur.items():
                            if y > top.get(x, (0, 0))[0]:
                                top[x] = y, round(time.monotonic() - top["起"])
                        trace.append((time.monotonic(), *cur.values()))
                    except (OSError, TypeError, KeyError):  # 进程没了,或刚好收尾
                        pass

        threading.Thread(target=watch, daemon=True).start()
        sock = tmp + "/dut.ctl"
        with open(tmp + "/conf/bird.conf") as f:
            plain = f.read()
        short = []

        def refuse():  # 只有 rbird 有这条命令;官方报语法错,不算
            while not stop.wait(2):
                try:
                    out = shape.ctl(sock, "show status load")
                    if re.search("No new routes:|Routes dropped:|Incomplete:", out):
                        short.append(round(time.monotonic() - t0, 1))
                    if "起" in top:
                        level.extend(x for x in re.findall(r"^Memory level:\s+(\S+)", out, re.M) if x not in level)
                        n = sum(len(re.findall(r"\bFull/", shape.ctl(sock, f"show ospf neighbors {p}"))) for p in re.findall(r"^protocol ospf v\d (\w+)", c.text, re.M))
                        if n != need:
                            lost.append(f"OSPF 只剩 {n}/{need}")
                except OSError:
                    pass

        threading.Thread(target=refuse, daemon=True).start()

        def up(exe, tag, recover=False):
            note(f"{tag} 起动")
            if a.why:  # 官方:主循环里每件超过 0.2 秒的事都记下来(带函数地址,用 addr2line 查)
                more = "debug protocols { states, events };\n" + ("" if "rbird" in os.path.basename(exe) else "debug latency on;\ndebug latency limit 200 ms;\nwatchdog warning 1 s;\n")
                with open(tmp + "/conf/bird.conf", "w") as f:
                    f.write(more + plain)
            with open(tmp + "/limits", "w") as f:
                f.write(f"state-dir = {tmp}/state\n" + (f"memory-limit = {a.limit}M\n" if a.limit else ""))
            extra = ["--limits", tmp + "/limits"] if "rbird" in os.path.basename(exe) else []
            d = shape.spawn([*box, *net.d.pre, exe, "-f", "-c", tmp + "/conf/bird.conf", "-s", sock, "-P", tmp + "/dut.pid", *extra, *(["-R"] if recover else [])], stdout=open(f"{a.out}/{tag}.log", "w"), stderr=subprocess.STDOUT)
            ask = lambda q: shape.ctl(sock, q)
            if a.why:
                nonlocal perf, calls
                perf = shape.spawn(["perf", "record", "-q", "-e", "cpu-clock", "-F", "99", "-g", "-p", str(d.pid), "-o", f"{a.out}/{tag}.perf"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                # 每秒往内核写了几次。旁听看不全:v4 写一条完全相同的,内核不发通知
                calls = shape.spawn(["perf", "stat", "-x", ",", "-I", "1000", "-e", "syscalls:sys_enter_sendto,syscalls:sys_enter_sendmsg", "-p", str(d.pid), "-o", f"{a.out}/{tag}.calls"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            def ready():
                if d.poll() is not None:
                    raise SystemExit(f"{tag} 退出 {d.returncode}\n" + open(f"{a.out}/{tag}.log").read()[-2000:])
                try:
                    ask("show status")
                    return True
                except OSError:
                    return False

            shape.until("控制口", ready, 60)
            note(f"{tag} 控制口可用")
            shape.until("OSPF", lambda: sum(len(re.findall(r"\bFull/", ask(f"show ospf neighbors {p}"))) for p in re.findall(r"^protocol ospf v\d (\w+)", c.text, re.M)) == need, 120)
            note(f"{tag} OSPF 全部 Full")
            try:
                shape.until("BGP", lambda: all(re.search(rf"^{k} .*Established", ask("show protocols"), re.M) for k in c.bgp), 300)
            except SystemExit:
                print("\n".join(x for x in ask("show protocols").splitlines() if " BGP " in x and "Established" not in x), flush=True)
                raise
            note(f"{tag} BGP 全部建立")
            if recover:  # 有会话一直连不上时要等满时限,这之前内核里还是旧路由,不能算停稳
                shape.until("平滑重启的恢复期结束", lambda: "recovery in progress" not in ask("show status"), 330)
                note(f"{tag} 恢复期结束")
            shape.quiet(d.pid, 8)
            note(f"{tag} 停稳(含判定用的 8 秒)")
            for t in re.findall(r"^\s*(?:roa[46]|ipv[46]) table (\w+)", c.text, re.M) + ["master4", "master6"]:
                n = re.search(r"of (\d+) routes for (\d+) networks", ask(f"show route table {t} count"))
                say(f"{tag}:表 {t} 有 " + (f"{n[1]} 条、{n[2]} 个前缀" if n else "?"))
            for x in ask("show memory").splitlines()[1:]:
                if x.strip():
                    say(f"{tag}:{' '.join(x.split())}")
            say(f"{tag}:RPKI 会话 " + "、".join(" ".join(x.split()[:1] + x.split()[3:4] + x.split()[5:]) for x in ask("show protocols").splitlines() if " RPKI " in x))
            if box:
                lim = a.limit or 1
                rss, all_ = shape.rss(d.pid)["VmRSS"], int(mem("memory.current")[0]) / (1 << 20)
                say(f"{tag}:稳定后常驻 {rss} MB,控制组用量 {all_:.0f} MB(内核 {stat('kernel') >> 20},文件缓存 {stat('file') >> 20});占上限 {lim} MB 的 {rss / lim:.0%} / {all_ / lim:.0%}", "" if "rbird" not in exe else " | ".join(x.strip() for x in ask("show status load").splitlines()[1:4]))
            return d

        def fib():
            """内核里由被测写的全部路由,一条一行,连标志一起。"""
            return {x for v in "46" for x in subprocess.run([*net.d.pre, "ip", f"-{v}", "-d", "-o", "route", "show", "table", "all", "proto", "bird"], stdout=subprocess.PIPE, check=True).stdout.decode().splitlines()}

        def pace(tag, wall):
            """被测实际发出 OSPF hello、BFD 的间隔:隔得久的,列出从第几秒起、隔了多久。"""
            was, slow = {}, {}
            with open(f"{a.out}/{tag}.cap") as f:
                for ln in f:
                    x = ln.split()
                    if len(x) < 5 or x[2] != "Out" or not ("Hello" in ln or ".3784:" in ln):
                        continue
                    k, t = (x[1], "BFD" if ".3784:" in ln else "OSPF" + ("v3" if x[3] == "IP6" else "v2"), x[4] if ".3784:" in ln else ""), float(x[0]) - wall
                    if k in was and t - was[k] > (2 if k[1] == "BFD" else 12):
                        slow.setdefault(k[:2], []).append(f"{was[k]:.1f} 起 {t - was[k]:.1f}")
                    was[k] = t
            say(f"{tag}:发包隔得久的(秒):" + (";".join(f"{i} {k} " + "、".join(v) for (i, k), v in sorted(slow.items())) or "没有") + f";共看了 {len(was)} 路")

        def down(d, tag):
            note(f"{tag} 开始停({a.how})")
            if a.how == "kill":
                d.kill()
            else:
                try:
                    shape.ctl(sock, "graceful restart" if a.how == "gr" else "down")
                except OSError:
                    pass
            d.wait()
            note(f"{tag} 进程已退出")

        def fell():
            """邻居那头记下的掉线次数。被测自己的日志不能用:真实配置没开 debug events,掉了也不写。"""
            n = {"OSPF": 0, "BFD": 0}
            for i in net.near:
                with open(f"{tmp}/{i}.log") as f:
                    for m in re.finditer(r"changed state from (Full|Up) to", f.read()):
                        n["OSPF" if m[1] == "Full" else "BFD"] += 1
            return n

        def churn(tag, rate):
            """真机上灌完不等于停下:上游一直在改。新旧两份属性会同时在,峰值可能高过灌表。"""
            again = rate in ("reset", "cease")
            who = top_up if again else [k for k in feeds if want.get(k, {}).get("file")]
            ev = lambda: dict(zip(mem("memory.events")[::2], map(int, mem("memory.events")[1::2])))
            sums = lambda: shape.rss(dut.pid)["VmRSS"] + use("memory.swap.current")
            alive = lambda: dut.poll() is None

            def rest(sec):
                end = time.monotonic() + sec
                while time.monotonic() < end and alive():
                    time.sleep(0.5)

            told.clear()
            if again:
                for k in who:
                    feeds[k].cmd("renew")
                shape.until("新属性备好", lambda: len(told) == len(who), 120)
            e0, o0, i0, was, room = ev(), paged("pswpout"), paged("pswpin"), sums(), int(mem("memory.max")[0]) / (1 << 20) if a.avail else 0
            f0 = fell()
            lost.clear()
            level.clear()
            trace.clear()
            top["起"] = begin = time.monotonic()
            note(f"{tag} 开始改动:{rate}")
            for k in who:
                feeds[k].cmd(rate if again else f"churn {max(1, int(rate) // len(who))}")
            if again:
                time.sleep(3)
                shape.until("重新连上", lambda: not alive() or all(re.search(rf"^{k} .*Established", shape.ctl(sock, "show protocols"), re.M) for k in who), 300)
                if alive():
                    shape.quiet(dut.pid, 5)
                done = time.monotonic() - begin - 5
            else:
                rest(a.churn)
                done = time.monotonic() - begin
                told.clear()
                for k in who:
                    feeds[k].cmd("churn 0")
                shape.until("改动停下", lambda: len(told) == len(who), 60)
            rest(a.churn)
            top.pop("起")
            got = list(trace)
            best = "、".join(f"{x} {y[0]:.0f}(第 {y[1]} 秒)" for x, y in list(top.items()))
            top.clear()
            peak = max(range(len(got)), key=lambda i: got[i][4], default=0)
            back = next((x[0] - begin for x in got[peak:] if x[4] <= was * 1.05), None)
            with open(f"{a.out}/{tag}-{rate}.tsv", "w") as f:
                f.writelines(f"{x[0] - begin:.1f}\t" + "\t".join(f"{y:.1f}" for y in x[1:]) + "\n" for x in got)
            gone = [x for x in lost if not (again and x in who)] + [f"{k} 掉 {v - f0[k]} 次" for k, v in fell().items() if v != f0[k]]
            e1 = ev()
            say(f"{tag} [{rate}]:" + ("整表重灌" if again else f"实际共改 {sum(told.values())} 条") + f",{len(who)} 个对端,用 {done:.0f} 秒;" + ("进程还在" if alive() else f"进程没了,退出码 {dut.returncode}") + f";改之前常驻加换出 {was:.0f} MB;最高 {best} MB;" + (f"最少余量 {room - max((x[3] for x in got), default=0):.0f} MB;" if room else "") + (f"第 {back:.0f} 秒落回(改之前的 105% 以内)" if back is not None else "没落回") + (f",最后 {sums():.0f} MB" if alive() else "") + f";掉的邻居 {gone or '无'};自报级别 {level or '-'};整机换出 {paged('pswpout') - o0} 页、换入 {paged('pswpin') - i0} 页;限额事件", {k: v - e0[k] for k, v in e1.items() if v != e0[k]})

        p0 = paged("pswpout"), paged("pswpin")
        if a.hog:  # 真机上同一个核上还有别的进程
            box_ = f"import time\nwhile 1:\n t=time.monotonic()+{a.hog / 1000}\n while time.monotonic()<t: pass\n time.sleep({(100 - a.hog) / 1000})"
            shape.spawn([*(["taskset", "-c", a.cpus] if a.cpus else []), sys.executable, "-c", box_])
        if a.flow and not a.late_forward:  # 真机一直开着转发;中途才开会多出一个变量
            net.d.sh("sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1")
        dut = up(a.dut, "1-旧")
        if a.flow:
            net.d.sh("sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1")
        if a.only:
            return
        flow = Flow(shape, net, os.environ["UPLINK"]) if a.flow else None
        if a.avail:
            cap()
        for tag, exe in [("2-新", a.new)] + ([("3-换回", a.dut)] if a.back else []):
            base, at = size[-1][1], time.monotonic() - t0
            mon = open(f"{a.out}/{tag}.mon", "wb")
            m = shape.spawn([*net.d.pre, "ip", "-rcvbuf", "268435456", "-ts", "-o", "monitor", "route"], stdout=mon, stderr=open(f"{a.out}/{tag}.mon.err", "w"))
            probe = lambda k: [net.d.sh(f"ip route {x} blackhole 192.0.2.{k}/32 table 4242") for x in ("add", "del")]
            if a.why:
                old = fib()
                cap_ = shape.spawn([*net.d.pre, "tcpdump", "-i", "any", "-n", "-tt", "-l", "ip proto 89 or ip6 proto 89 or udp port 3784"], stdout=open(f"{a.out}/{tag}.cap", "w"), stderr=subprocess.DEVNULL)
            time.sleep(1)
            probe(77)
            had.clear()
            for f in feeds.values():
                f.cmd("mark")
            shape.until("各对端记下手上的前缀", lambda: len(had) == len(feeds), 60)
            seen.clear()
            half = a.split and exe == a.dut  # 旧进程不重读配置,只影响接着起的官方
            if half:
                with open(tmp + "/conf/protocols/kernel.conf") as f:
                    s, n = re.subn(r"^(protocol kernel kernel6 \{)", r"\1 disabled yes;", f.read(), flags=re.M)
                assert n == 1, "没有找到主表的 v6 内核协议"
                with open(tmp + "/conf/protocols/kernel.conf", "w") as f:
                    f.write(s)
            cut, wall = time.monotonic(), time.time()
            down(dut, tag.split("-")[0] + " 之前的")
            start = time.monotonic() - t0
            dut = up(exe, tag, a.how == "gr")
            if box:
                u = [x for x in used if x[0] >= start]
                i, j = (max(u, key=lambda x: x[k]) for k in (1, 2))
                again = {k: n - 1 for k in feeds if (n := sum(x[1] == f"{k} 断开" for x in log if x[0] >= at)) > 1}  # 停旧程序时的那次不算
                say(f"{tag}:从起动到停稳 用量最高 {i[1]:.0f} MB(第 {i[0] - start:.0f} 秒),进程自己的最高 {j[2]:.0f} MB(第 {j[0] - start:.0f} 秒),停稳后 {u[-1][1]:.0f} / {u[-1][2]:.0f} MB;起动之后又断开的会话 {again or '无'}")
            if half:
                note(f"{tag} 打开 v6 内核协议")
                shape.ctl(sock, "enable kernel6")
                shape.until("v6 内核协议起来", lambda: re.search(r"^kernel6 .* up ", shape.ctl(sock, "show protocols"), re.M), 120)
                shape.quiet(dut.pid, 8)
                note(f"{tag} v6 也停稳")
            time.sleep(1)
            if a.why:
                cap_.terminate()
                cap_.wait()
                for x in (perf, calls):
                    x.send_signal(2)
                    x.wait()
                n = collections.Counter()
                with open(f"{a.out}/{tag}.calls") as f:
                    for ln in f:
                        x = ln.strip().split(",")
                        if len(x) > 3 and x[1].isdigit():
                            n[x[3].split("_")[-1]] += int(x[1])
                say(f"{tag}:系统调用次数 {dict(n)}")
                pace(tag, wall)
                new = fib()
                far_ = collections.Counter()
                a_, b_ = {x.split(" metric")[0].split(" via")[0]: x for x in old - new}, {x.split(" metric")[0].split(" via")[0]: x for x in new - old}
                for k in a_.keys() & b_.keys():
                    far_[" ".join(sorted({"-" + y for y in set(a_[k].split()) - set(b_[k].split())} | {"+" + y for y in set(b_[k].split()) - set(a_[k].split())}))] += 1
                say(f"{tag}:内核路由换前 {len(old)} 条、换后 {len(new)} 条,写法不同 {len(old - new)}/{len(new - old)};差在哪:{far_.most_common(5)}")
            probe(78)  # 头尾各改一条不相干的路由,旁听必须都听到,否则"没有通知"不可信
            time.sleep(1)
            m.terminate()
            m.wait()
            mon.close()
            with open(f"{a.out}/{tag}.mon", "rb") as f:
                heard = collections.Counter(k.decode() for ln in f for k in (b"192.0.2.77", b"192.0.2.78") if k in ln)
            with open(f"{a.out}/{tag}.mon.err") as f:
                err = f.read().strip()
            say(f"{tag}:旁听内核通知" + ("有效" if list(heard.values()) == [2, 2] and not err else f"无效,下面的通知条数不可信:{dict(heard)} {err[:200]}"))
            worst = 0
            for k in feeds:
                z = {x: v[0] for x, v in seen.get(k, {}).items()}
                if "closed" not in z:
                    say(f"  {k} 没有断开")
                    continue
                end = max([z.get("connected", 1e9), *([z.get("back", 1e9)] if had[k] else []), *(v for x, v in z.items() if x.startswith("eor"))]) - z["closed"]
                worst = max(worst, end)
                g = lambda x: f"{z[x] - z['closed']:.1f}" if x in z else "没有"
                say(f"  {k}:断开后 {g('connected')} 秒连上;换之前收着 {had[k]} 条,{g('back') if had[k] else '-'} 秒收齐;End-of-RIB v4 {g('eor4')} v6 {g('eor6')} 秒")
            say(f"{tag}:从断开到最后一个对端收齐 {worst:.1f} 秒" if worst < 1e8 else f"{tag}:有对端没收齐")
            if a.avail:
                say(f"{tag}:限额内 上限触发与被杀 {dict(zip(mem('memory.events')[::2], mem('memory.events')[1::2]))};累计换出 {paged('pswpout') - p0[0]} 页、换入 {paged('pswpin') - p0[1]} 页;现在换出 {int(mem('memory.swap.current')[0]) >> 20} MB")
            for x in flow.take(cut) if flow else []:
                say(f"{tag}:{x}")
            for i in sorted(net.near):
                ev = []
                with open(f"{tmp}/{i}.log") as f:
                    for ln in f:
                        z = re.match(r"(\S+ \S+) <\w+> (\w+): Neighbor .* changed state from (\w+) to (\w+)", ln)
                        if z and "Full" in z.groups()[2:]:
                            t = __import__("datetime").datetime.fromisoformat(z[1]).timestamp() - wall
                            if t > -1:
                                ev.append(f"{z[2]} {'恢复' if z[4] == 'Full' else '掉'} {t:.1f}")
                say(f"{tag}:骨干邻居 {i} 看到的(秒):" + ("、".join(ev) or "没掉"))
            no = [x for x in short if x >= at]
            say(f"{tag}:控制口显示拒收、丢弃或不全 {len(no)} 次" + (f",第 {no[0]} 到 {no[-1]} 秒" if no else ""))
            gone, late, n_del, vias = {}, [], 0, {}
            key = lambda w: (b":" in b" ".join(w[:6]), w[1] if w[0] in (b"unreachable", b"blackhole", b"prohibit") else w[0], w[w.index(b"table") + 1])
            when = lambda x: __import__("datetime").datetime.fromisoformat(x[1:-1].decode()).timestamp()
            with open(f"{a.out}/{tag}.mon", "rb") as f:
                for ln in f:  # [时刻] [Deleted] 路由
                    if b"table 100" not in ln:
                        continue
                    x = ln.split()
                    if x[1] == b"Deleted":
                        gone[key(x[2:])] = when(x[0])
                        n_del += 1
                    else:
                        w = x[1:]
                        vias.setdefault(key(w), []).append((when(x[0]), b" ".join(w[w.index(b"via") : w.index(b"via") + 4]) if b"via" in w else w[0]))
                    if x[1] != b"Deleted" and gone and key(x[1:]) in gone:
                        late.append(when(x[0]) - gone.pop(key(x[1:])))
            two = [v for v in vias.values() if len({y for _, y in v}) > 1]
            away = [v[-1][0] - next(t for t, y in v if y != v[-1][1]) for v in two]
            say(f"{tag}:听到写入 {len(vias)} 个前缀,其中 {len(two)} 个先后写了不同的去向" + (f",隔 {min(away) * 1000:.0f} 到 {max(away) * 1000:.0f} 毫秒" if two else ""))
            w = [x for x in size if x[0] >= at]
            low = [x for x in w if x[1] < base * 0.99]
            say(f"{tag}:内核原有 {base} 条,最少剩 {min(x[1] for x in w)} 条;少于 99% 的时间 {low[-1][0] - low[0][0] if low else 0:.1f} 秒;现在 {w[-1][1]} 条;可用内存最少 {min(x[2] for x in w)} MB;内核删除通知 {n_del} 次,其中 {len(late)} 次随后补回、最久隔 {max(late, default=0) * 1000:.2f} 毫秒,{len(gone)} 条没有补回", shape.rss(dut.pid))
            for rate in a.churn_rate.split(",") if a.churn else []:
                if dut.poll() is None:
                    churn(tag, rate)
        d = f"{a.out}/steady"
        os.makedirs(d)
        if dut.poll() is None:
            query_raw(sock, "show route table all all", d + "/routes")
            with open(d + "/kernel", "wb") as f:
                for v in "46":
                    subprocess.run([*net.d.pre, "ip", f"-{v}", "-d", "-o", "route", "show", "table", "all", "proto", "bird"], stdout=f, check=True)
        if a.churn or a.flow:  # 同一条规则必须数得到一次真的断开,否则前面的"没掉"不可信
            f0, n0 = fell(), sum(x[0] == "closed" for f in feeds.values() for x in f.lines)
            dut.kill()  # 不能用 down:OSPF 先告别,邻居直接撤掉 BFD 会话,不写"从 Up 变 Down"
            dut.wait()
            bgp = lambda: sum(x[0] == "closed" for f in feeds.values() for x in f.lines) - n0
            shape.until("收尾真断一次,OSPF、BFD、BGP 都数得到(前面的\"没掉\"不可信)", lambda: all(v > f0[k] for k, v in fell().items()) and bgp() >= len(feeds), 60)
            say(f"收尾真断一次,数到 {({k: v - f0[k] for k, v in fell().items()})}、BGP {bgp()}")
        for x in log:
            print(f"    {x[0]:8.2f} {x[1]}")
        with open(a.out + "/size.tsv", "w") as f:
            f.writelines(f"{x[0]}\t{x[1]}\t{x[2]}\n" for x in size)
    finally:
        stop.set()
        if dut:
            dut.kill()
            dut.wait()
        for x in (perf, calls):
            if x and x.poll() is None:
                x.kill()
        for x in __import__("glob").glob(tmp + "/wg*.log"):  # 邻居自己的日志:掉线的原因写在里面
            __import__("shutil").copy(x, a.out)
        for f in feeds.values():
            f.p.kill()
        if box:
            for _ in range(50):
                try:
                    os.rmdir(cg)
                    break
                except OSError:  # 进程刚死,还没从里面出来
                    time.sleep(0.2)
        __import__("shutil").rmtree(tmp, ignore_errors=True)


def run(a):
    import shape

    os.makedirs(a.out)
    tmp = tempfile.mkdtemp(prefix="nd-")
    feeds, dut = {}, None
    try:
        with open(a.conf + "/shape.json") as f:
            want = json.load(f)
        c = shape.Conf(a.conf, tmp + "/conf")
        if set(want) - set(c.bgp) - c.dead:
            raise SystemExit(f"shape.json 里有配置里没有的会话:{set(want) - set(c.bgp) - c.dead}")
        if a.filtered:
            for p in __import__("glob").glob(tmp + "/conf/sessions/*.conf"):
                with open(p) as f:
                    s = f.read()
                s = re.sub(r"(import (?:filter \w+|all);)", r"\1 import keep filtered;", s)
                with open(p, "w") as f:
                    f.write(s)
        net = shape.Net(c, tmp)
        roa = shape.Feed(net.d, a.feed, "rtr", "127.0.0.1:3323", a.data + "/vrp") if "protocol rpki" in c.text else None
        for k, s in c.bgp.items():
            o = {x: y for x, y in want.get(k, {}).items() if x != "share"}
            if a.max:
                o["max"] = min(a.max, o.get("max", a.max))
            o["keep"] = 1
            at = f"[{s['ip']}]:{s['port']}" if s["ip"].version == 6 else f"{s['ip']}:{s['port']}"
            nh = [s["ip"] if s["ip"].version == 4 else "192.0.2.1", s["ip"] if s["ip"].version == 6 else "2001:db8::1"]
            feeds[k] = shape.Feed(net.home[s["ip"]], a.feed, "peer", at, s["asn"], s["af"], *nh, *[f"{x}={a.data + '/' if x == 'file' else ''}{y}" for x, y in o.items()])
        say("会话", len(c.bgp), "OSPF 接口", len(c.ospf), "喂", {k: f.total for k, f in feeds.items() if f.total})
        log, sock = tmp + "/dut.log", tmp + "/dut.ctl"
        with open(tmp + "/limits", "w") as f:
            f.write(f"state-dir = {tmp}/state\n")
        extra = ["--limits", tmp + "/limits"] if "rbird" in os.path.basename(a.dut) else []
        dut = shape.spawn([*net.d.pre, a.dut, "-f", "-c", tmp + "/conf/bird.conf", "-s", sock, "-P", tmp + "/dut.pid", *extra], stdout=open(log, "w"), stderr=subprocess.STDOUT)
        pid = dut.pid
        ask = lambda q: shape.ctl(sock, q)

        def alive():
            if dut.poll() is not None:
                raise SystemExit(f"被测退出 {dut.returncode}\n" + open(log).read()[-3000:])

        def info(k):
            m = re.search(rf"^{k} .*", ask("show protocols"), re.M)
            return m[0].split(None, 6)[-1].strip() if m else ""

        shape.until("控制口", lambda: os.path.exists(sock) or dut.poll() is not None, 60)
        alive()
        near = lambda: sum(len(re.findall(r"\bFull/", ask(f"show ospf neighbors {p}"))) for p in re.findall(r"^protocol ospf v\d (\w+)", c.text, re.M))
        total = sum(len(o) for o in c.ospf.values())
        try:
            shape.until("OSPF 邻居全部 Full", lambda: near() == total, 90)
            shape.until("BGP 全部建立", lambda: all(info(k).startswith("Established") for k in c.bgp), 150)
        except SystemExit:
            print(ask("show protocols"), open(log).read()[-3000:])
            raise
        shape.quiet(pid, 3)
        say("会话全部建立")

        flaps = []  # 预定要断的那次之外,途中掉过几次

        def drops():
            n = {"OSPF": 0, "BFD": 0}
            for i in net.near:
                with open(f"{tmp}/{i}.log") as f:
                    for ln in f:
                        if m := re.search(r"changed state from (Full|Up) to", ln):
                            n["OSPF" if m[1] == "Full" else "BFD"] += 1
            n["BGP"] = len(flaps) + sum(x[0] == "closed" for f in feeds.values() for x in f.lines)
            return n

        def announce(k):
            feeds[k].cmd("announce")
            feeds[k].want("sent", 600)
            shape.quiet(pid, 2)

        # 逐个灌:同一前缀里落选路由的先后取决于谁先到
        t0 = time.monotonic()
        for k, f in feeds.items():
            if f.total:
                announce(k)
        say(f"灌完,用时 {time.monotonic() - t0:.0f} 秒", shape.rss(pid))
        if a.tamper:
            feeds[a.flap].cmd("probe 11.7.7.0")
            feeds[a.flap].want("probe")
        probe = {"4": ["1.1.1.1", "8.8.8.8", "9.9.9.9", "192.0.2.1"], "6": ["2606:4700:4700::1111", "2001:4860:4860::8888", "2001:db8::1"]}
        for s in c.bgp.values():
            probe[str(s["ip"].version)].append(str(s["src"]))
            probe[str(s["ip"].version)].append(str(s["ip"]))
        cmds = commands(c, c.text, {v: list(dict.fromkeys(x))[:12] for v, x in probe.items()})

        def snap(step):
            alive()
            shape.quiet(pid, 5)
            use = {**shape.rss(pid), "cpu": round(sum(shape.ran(pid)[0].values()), 1), "drops": drops()}
            d, t0 = f"{a.out}/{step}", time.monotonic()
            os.makedirs(d)
            cli = {}
            for q in cmds:
                r = subprocess.run([*net.d.pre, a.birdc, "-r", "-s", sock, *q.split()], capture_output=True, text=True, timeout=200)
                cli[q] = [r.returncode, r.stdout + r.stderr]
            with open(d + "/cli.json", "w") as f:
                json.dump(cli, f, ensure_ascii=False)
            query_raw(sock, "show route table all all", d + "/routes")
            if a.filtered:
                query_raw(sock, "show route table all filtered all", d + "/filtered")
            with open(d + "/kernel", "wb") as f:
                for v in "46":
                    subprocess.run([*net.d.pre, "ip", f"-{v}", "-d", "-o", "route", "show", "table", "all", "proto", "bird"], stdout=f, check=True)
            for k, f in feeds.items():
                f.cmd(f"dump {d}/to-{k}")
                f.want("dumped", 300)
            if a.pack:  # 全量表时每个时刻几个 GB;比的时候再逐个解开,大小对不上就不比
                with open(d + "/pack.json", "w") as f:
                    json.dump({f"to-{k}": os.path.getsize(f"{d}/to-{k}") for k in feeds}, f)
                subprocess.run(["zstd", "-q", "-T0", "--rm", *(f"{d}/to-{k}" for k in feeds)], check=True)
            alive()
            down = {k: info(k) for k in c.bgp if not info(k).startswith("Established")}
            say(f"{step}:已存,{time.monotonic() - t0:.0f} 秒;没建立的会话 {down};OSPF Full {near()}/{total};存之前", json.dumps(use), "存之后", json.dumps({**shape.rss(pid), "drops": drops()}))
            with open(d + "/state.json", "w") as f:
                json.dump({"down": down, "full": near(), "want": total, "drops": drops() if step != "down" else None}, f)
            with open(d + "/use.json", "w") as f:
                json.dump(use, f)

        snap("steady")
        if a.flap:
            # 断开后被测会自己重连;要在断着的时候存一份,先让上联那头不应答它
            s = c.bgp[a.flap]
            home, v = net.home[s["ip"]], s["ip"].version
            rule = f"nft add table inet nd; nft 'add chain inet nd i {{ type filter hook input priority 0; }}'; nft add rule inet nd i ip{'6' if v == 6 else ''} daddr {s['ip']} tcp dport {s['port']} reject with tcp reset"
            home.sh(rule)
            feeds[a.flap].cmd("drop")
            feeds[a.flap].want("dropped")
            shape.until("会话断开", lambda: not info(a.flap).startswith("Established"), 60)
            snap("down")
            gone = sum(x[0] == "closed" for x in feeds[a.flap].lines)
            flaps.extend([1] * (gone - 1))  # 预定的那一次不算
            feeds[a.flap].lines.clear()
            home.sh("nft delete table inet nd")
            shape.until("会话重新建立", lambda: info(a.flap).startswith("Established"), 400)
            time.sleep(1)
            announce(a.flap)
            if a.tamper:
                feeds[a.flap].cmd("probe 11.7.7.0")
                feeds[a.flap].want("probe")
                feeds[a.flap].cmd("probe 11.7.7.0")
            snap("back")
        if a.edit:
            for e in a.edit:
                name, rx, to = e.split(":", 2)
                with open(f"{tmp}/conf/{name}") as f:
                    s = f.read()
                s, n = re.subn(rx, to, s)
                if not n:
                    raise SystemExit(f"--edit 没有改到任何地方:{e}")
                with open(f"{tmp}/conf/{name}", "w") as f:
                    f.write(s)
            r = ask("configure")
            say("configure:", r.strip().splitlines()[-1])
            shape.until("重配置完成", lambda: "in progress" not in ask("configure status").lower(), 300)
            snap("reconf")
        with open(log) as f:
            text = f.read()
        with open(a.out + "/log", "w") as f:
            f.write(text)
    finally:
        if dut:
            dut.kill()
            dut.wait()
        for f in feeds.values():
            f.p.kill()
        __import__("shutil").rmtree(tmp, ignore_errors=True)
    t0 = time.monotonic()
    for step in STEPS:
        d = f"{a.out}/{step}"
        if os.path.isdir(d):
            n = index_routes(d + "/routes", d + "/routes.idx")
            m = index_lines(d + "/kernel", d + "/kernel.idx", kernel_key)
            if a.filtered:
                index_routes(d + "/filtered", d + "/filtered.idx")
            say(f"{step}:路由 {n} 条,内核 {m} 条")
            if not n or not m:
                raise SystemExit("一条都没有,不能拿来比")
    say(f"整理用时 {time.monotonic() - t0:.0f} 秒")


# ---------- 比 ----------

def merge(x, y):
    """两份按首列排好序的文件归并,给出 (键, 左边各行, 右边各行)。"""
    def rows(p, side):
        with open(p, "rb") as f:
            for ln in f:
                k, _, v = ln.rstrip(b"\n").partition(b"\t")
                yield k, side, v

    key, got = None, ([], [])
    for k, side, v in heapq.merge(rows(x, 0), rows(y, 1), key=lambda r: (r[0], r[1])):
        if k != key:
            if key is not None:
                yield key, *got
            key, got = k, ([], [])
        got[side].append(v)
    if key is not None:
        yield key, *got


def cut(path, v):
    a, n = v.split(b"\t")[-2:]
    with open(path, "rb") as f:
        f.seek(int(a))
        return f.read(int(n)).decode(errors="replace")


class Report:
    def __init__(self, show):
        self.show, self.bad = show, 0

    def line(self, what, total, kinds, samples):
        n = sum(kinds.values())
        self.bad += n
        print(f"{what}\t共 {total}\t不同 {n}" + (f"\t{json.dumps(kinds, ensure_ascii=False)}" if n else ""))
        for s in samples[: self.show] if n else []:
            print("    " + s.replace("\n", "\n    "))


def diff_routes(r, what, x, y):
    """按表分开数。"""
    tot, kinds, samples = {}, {}, {}
    for k, p, q in merge(x + ".idx", y + ".idx"):
        t = k.split(b"|")[0].decode()
        tot[t] = tot.get(t, 0) + 1
        if len(p) > 1 or len(q) > 1:
            kind = "同一前缀出现两次"
        elif not p or not q:
            kind = "只有一边有"
        else:
            g, h = p[0].split(b"\t"), q[0].split(b"\t")
            if g[:3] == h[:3]:
                continue
            kind = "最优不同" if g[0] != h[0] else "只是先后不同" if g[2] == h[2] else "落选路由不同"
        d = kinds.setdefault(t, {})
        d[kind] = d.get(kind, 0) + 1
        if d[kind] <= r.show:
            samples.setdefault(t, []).append(f"[{kind}]\n- " + ("没有" if not p else cut(x, p[0]).rstrip()) + "\n+ " + ("没有" if not q else cut(y, q[0]).rstrip()))
    for t in sorted(tot):
        r.line(f"{what} 表 {t}(按前缀)", tot[t], kinds.get(t, {}), samples.get(t, [])[: r.show * 3])


def diff_lines(r, what, x, y, by=lambda k: ""):
    tot, kinds, samples = {}, {}, {}
    for k, p, q in merge(x, y):
        t = by(k)
        tot[t] = tot.get(t, 0) + max(len(p), len(q))
        if sorted(p) == sorted(q):
            continue
        d = kinds.setdefault(t, {})
        kind = "只有官方有" if not q else "只有被测有" if not p else "内容不同"
        d[kind] = d.get(kind, 0) + 1
        if len(samples.setdefault(t, [])) < r.show:
            f = lambda v: b" / ".join(v).decode(errors="replace") or "没有"
            samples[t].append(f"[{kind}] {k.decode()}\n- {f(p)}\n+ {f(q)}")
    for t in sorted(tot) or [""]:
        r.line(what + t, tot.get(t, 0), kinds.get(t, {}), samples.get(t, []))


def tidy(q, t):
    """只抹掉两次运行之间本来就不同的东西。"""
    t = norm.times(t)
    if q == "show memory":
        t = norm.memory(t)
    if "lsadb" in q:
        # 序号、老化时间、校验和随收发时刻变
        t = re.sub(r"^(\s*\S+\s+\S+\s+\S+)\s+[0-9a-f]{8}\s+\d+\s+[0-9a-f]{4}\s*$", r"\1", t, flags=re.M)
        t = "\n".join(sorted(t.split("\n")))
    if q.startswith("show bfd"):
        # 行序取决于哪个邻居先起来;末两列是协商值,接口、状态、间隔都比
        t = "\n".join(sorted(t.split("\n")))
    if q.startswith("show route"):
        t = norm.routes(t)
    # RPKI 的倒计时:还剩几秒随查询时刻变,定的间隔照比
    t = re.sub(r"^(\s*(?:Refresh|Retry|Expire) timer\s*: )[\d.]+/", r"\1-/", t, flags=re.M)
    return re.sub(r"[ \t]+$", "", t, flags=re.M)


STATS = re.compile(r"\s*(Import|Export) (updates|withdraws):|\s*(Keepalives|KA|Hold timer|Keepalive timer|Send hold)")


def diff_cli(r, step, x, y):
    with open(x) as f, open(y) as g:
        p, q = json.load(f), json.load(g)
    kinds, samples, soft, softs = {}, [], 0, []
    for c in p.keys() | q.keys():
        if c not in p or c not in q:
            raise SystemExit(f"两边执行的命令不同:{c}")
        (ra, ta), (rb, tb) = p[c], q[c]
        la, lb = tidy(c, ta).split("\n"), tidy(c, tb).split("\n")
        if ra == rb and la == lb:
            continue
        if len(la) == len(lb):  # 行数相同就逐行对,免得错位成一大片
            dl = [z for u, v in zip(la, lb) if u != v for z in ("-" + u, "+" + v)]
        else:
            dl = [z for z in difflib.unified_diff(la, lb, lineterm="", n=0) if z[:3] not in ("---", "+++") and z[:2] != "@@"]
        # 收发的累计次数取决于两边怎么合并途中的变化,单独列
        if ra == rb and all(STATS.match(z[1:]) for z in dl):
            soft += 1
            softs.append(f"{c}:" + " | ".join(dl[:4]))
            continue
        kinds[c] = 1
        samples.append(f"{c}(返回码 {ra} / {rb},差 {len(dl)} 行)\n" + "\n".join(dl[:14]))
    n = len(p)
    r.bad += len(kinds)
    print(f"{step} birdc 命令\t共 {n} 条\t不同 {len(kinds)}\t只有累计次数不同 {soft}")
    for s in sorted(samples)[: max(r.show, 25)]:
        print("    " + s.replace("\n", "\n    "))
    for s in sorted(softs)[:3]:
        print("    累计:" + s)


def diff(a):
    r, seen = Report(a.show), 0
    for step in STEPS:
        x, y = f"{a.one}/{step}", f"{a.two}/{step}"
        if os.path.isdir(x) != os.path.isdir(y):
            raise SystemExit(f"{step} 只有一边有")
        if not os.path.isdir(x):
            continue
        seen += 1
        print(f"== {step}")
        diff_routes(r, step, x + "/routes", y + "/routes")
        if os.path.exists(x + "/filtered"):
            diff_routes(r, step + " 被拒", x + "/filtered", y + "/filtered")
        diff_lines(r, f"{step} 内核 ", x + "/kernel.idx", y + "/kernel.idx", lambda k: "v%s 表 %s" % tuple(k.decode().split("|")[:2]))
        for f in sorted(z for z in os.listdir(x) if z.startswith("to-")):
            if f.endswith(".idx"):
                continue
            pack, f = f.endswith(".zst"), f.removesuffix(".zst")
            for d in (x, y):
                if pack:
                    subprocess.run(["zstd", "-q", "-d", "-f", f"{d}/{f}.zst", "-o", f"{d}/{f}"], check=True)
                    with open(d + "/pack.json") as g:
                        want = json.load(g)[f]
                    if os.path.getsize(f"{d}/{f}") != want:
                        raise SystemExit(f"{d}/{f} 解开后大小不对:{os.path.getsize(f'{d}/{f}')},应是 {want}")
                index_lines(f"{d}/{f}", f"{d}/{f}.idx", lambda ln: b" ".join(ln.split(b" ", 2)[:2]))
            diff_lines(r, f"{step} 发给 {f[3:]}", f"{x}/{f}.idx", f"{y}/{f}.idx")
            if pack:
                for d in (x, y):
                    os.unlink(f"{d}/{f}")
                    os.unlink(f"{d}/{f}.idx")
        with open(x + "/state.json") as f, open(y + "/state.json") as g:
            p, q = json.load(f), json.load(g)
        r.line(f"{step} 会话与邻居状态", 1, {"不同": 1} if p != q else {}, [f"- {p}\n+ {q}"])
        diff_cli(r, step, x + "/cli.json", y + "/cli.json")
        for d in (x, y):
            with open(d + "/use.json") as f:
                print(f"    资源与掉线 {d}: {f.read()}")
    if not seen:
        raise SystemExit("没有可比的内容")
    print(f"合计不同 {r.bad}")
    sys.exit(bool(r.bad))


p = argparse.ArgumentParser()
s = p.add_subparsers(dest="do", required=True)
q = s.add_parser("run")
for k in ("conf", "feed", "data", "dut", "out"):
    q.add_argument(k)
q.add_argument("--birdc", default="/usr/local/sbin/birdc")
q.add_argument("--flap")
q.add_argument("--edit", action="append", default=[])
q.add_argument("--max", type=int, default=0)
q.add_argument("--filtered", action="store_true")
q.add_argument("--pack", action="store_true", help="发给各对端的内容压缩存放,全量表时用")
q.add_argument("--tamper", action="store_true")
q = s.add_parser("swap")
for k in ("conf", "feed", "data", "dut", "new", "out"):
    q.add_argument(k)
q.add_argument("--max", type=int, default=0)
q.add_argument("--how", choices=["down", "kill", "gr"], default="down")
q.add_argument("--back", action="store_true")
q.add_argument("--no-gr", action="append", default=[])
q.add_argument("--want", action="append", default=[])
q.add_argument("--cpus")
q.add_argument("--avail", type=int, default=0)
q.add_argument("--swap", type=int, default=0)
q.add_argument("--churn", type=int, default=0)
q.add_argument("--flow", action="store_true")
q.add_argument("--only", action="store_true")
q.add_argument("--hog", type=int, default=0)
q.add_argument("--why", action="store_true")
q.add_argument("--dead", type=int, default=0, help="OSPF 失联时间,被测与邻居一起改")
q.add_argument("--weight", type=int, default=0, help="被测的 CPU 权重(别的进程是 100)")
q.add_argument("--split", action="store_true", help="换回官方时先只放开 v4,停稳后再打开主表的 v6 内核协议")
q.add_argument("--late-forward", action="store_true", help="跑稳之后才开转发,查它影响什么")
q.add_argument("--churn-rate", default="500,20000,reset,cease")
q.add_argument("--limit", type=int, default=0)
q = s.add_parser("diff")
q.add_argument("one")
q.add_argument("two")
q.add_argument("--show", type=int, default=5)
a = p.parse_args()
{"run": run, "swap": swap, "diff": diff}[a.do](a)
