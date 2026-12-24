#!/usr/bin/env python3
"""几路对端同时把整张表的属性换一遍、同时断线重连:各要多久,慢在哪一段。

  python3 -B compat/cases/load/swap.py [--peers 5] [--routes 500000] [--times 3] [--out] [--kernel] [--set 'shards=4'] 名字=程序 …
程序写 bird 就是官方。几份程序一遍一遍轮着跑(--times 遍),同一份输入:每路 --routes 条、6 条一份属性,换表时每份都换新、
没有撤销,正好一遍。报文事先造好,发送端不占用时。
都从下命令那一刻算起:
  发完    最慢那一路的最后一个字节交给了内核
  进表    每一路的最后一个前缀在表里都是新属性。查询和更新走同一条队,看得见就是前面的都处理完了
  收齐    (--out)另有一个只收的对端,全部前缀都收到了新属性
  内核    (--kernel)内核里全部前缀都是新的下一跳,一条不多一条不少。每换一版下一跳也换,不然内核没有东西要改
转绿(RIB-021)看"收齐"和"内核"两个里晚的那个。
会话重开后 `show route` 要等分片闲下来才答,最多等 2 秒,拿它当终点会多算最多 2 秒。所以重连、灌表要量准就带 --out,以对端
收齐为准,内核在那之后才看;"进表""查得到"只作旁注。换表时没有会话开关,查询不等,不受影响。
重连从下 restart 算起,包括重新建立会话。--split 把它拆开:停掉全部会话到表清空、再打开到全部重新建立、之后到进表。
对端每 10 毫秒拨一次号,被测这边不等随机的重连计时,所以"建立"里没有碰运气的部分。同时记被测各线程用的 CPU、限速触发过几次、内存级别到过哪一级。
"""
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
GROUP = 6
EVENTS = os.environ.get("SWAP_EVENTS", "cpu/event=0x3c,name=cycles/,instructions,mem_load_uops_retired.l3_miss,cycle_activity.stalls_mem_any,dtlb_load_misses.walk_duration")


def msg(t, b=b""):
    return b"\xff" * 16 + struct.pack("!HB", 19 + len(b), t) + b


def nets(n):
    out, base = [], 1 << 24
    while len(out) < n:
        if base >> 24 in (10, 127, 172, 192, 198):
            base += 1 << 24
            continue
        out.append(b"\x18" + struct.pack("!I", base)[:3])
        base += 256
    return out


def nets6(n):
    """文档用的 3fff::/20 里连续的 /48。"""
    return [b"\x30" + struct.pack("!IH", 0x3FFF0000 | i >> 16, i & 0xFFFF) for i in range(n)]


def hop6(local, v):
    """v6 的下一跳:2001:db8:: 加上 v4 地址的末位,单数版同样换一个。"""
    return ipaddress.ip_address("2001:db8::") + int(local.rpartition(".")[2]) + 100 * (v % 2)


def hop(local, v):
    """单数版用另一个同网段的下一跳。"""
    head, _, x = local.rpartition(".")
    return f"{head}.{int(x) + 100 * (v % 2)}"


def table(local, asn, n, v, mixed=False, n6=0):
    """第 v 版整张表的报文。属性个数约为路由数的 1/6,与真实全表相近。"""
    out, nl = [], nets(n)
    nh = b"\x40\x03\x04" + socket.inet_aton(hop(local, v))
    for k in range(0, n, GROUP):
        h = (k * 2654435761 + asn) & 0xFFFFFFFF
        path = [asn, 1000 + h % 50000, 1000 + (h >> 7) % 50000, 1000 + (h >> 13) % 50000, 70000 + v]
        if mixed:
            # 各路长短不一,多半在比路径长度时就分出胜负;第一路总是最短,最后胜出的不变
            path[1:1] = [2000 + h % 7] * (0 if asn == 64510 else 1 + (h >> 5) % 4)
        a = b"\x40\x01\x01\x00\x40\x02" + bytes([2 + 4 * len(path), 2, len(path)]) + struct.pack(f"!{len(path)}I", *path) + nh
        a += b"\xc0\x08\x08" + struct.pack("!HHHH", 65010, h % 60000, 65011, k // GROUP % 60000)
        body = struct.pack("!HH", 0, len(a)) + a + b"".join(nl[k:k + GROUP])
        out.append(msg(2, body))
    out.append(msg(2, b"\0\0\0\0"))
    nl = nets6(n6)
    for k in range(0, n6, GROUP):
        h = (k * 2654435761 + asn + 1) & 0xFFFFFFFF
        path = [asn, 1000 + h % 50000, 1000 + (h >> 7) % 50000, 1000 + (h >> 13) % 50000, 70000 + v]
        body = struct.pack("!HBB", 2, 1, 16) + hop6(local, v).packed + b"\0" + b"".join(nl[k:k + GROUP])
        a = b"\x40\x01\x01\x00\x40\x02" + bytes([22, 2, 5]) + struct.pack("!5I", *path) + b"\xc0\x08\x08" + struct.pack("!HHHH", 65010, h % 60000, 65011, k // GROUP % 60000)
        a += b"\x90\x0e" + struct.pack("!H", len(body)) + body
        out.append(msg(2, struct.pack("!HH", 0, len(a)) + a))
    return b"".join(out) + (msg(2, b"\0\0\0\x06\x80\x0f\x03\x00\x02\x01") if n6 else b"")


def save(path, x):
    with open(path + ".new", "w") as f:
        json.dump(x, f)
    os.rename(path + ".new", path)


def _recv_msg(s):
    """Read exactly one BGP message from the socket.  Return the type byte."""
    b, need = b"", 19
    while len(b) < need:
        d = s.recv(need - len(b))
        if not d:
            raise OSError("closed")
        b += d
        if len(b) >= 19 and need == 19:
            need = struct.unpack_from("!H", b, 16)[0]
    return b[18]


def dial(local, asn, peer, v6=False):
    s = socket.socket()
    s.bind((local, 0))
    s.settimeout(20)
    s.connect((peer, 179))
    caps = b"\x01\x04\x00\x01\x00\x01" + b"\x01\x04\x00\x02\x00\x01" * v6 + b"\x41\x04" + struct.pack("!I", asn)
    s.sendall(msg(1, struct.pack("!BHH", 4, 23456, 240) + socket.inet_aton(local) + bytes([len(caps) + 2, 2, len(caps)]) + caps) + msg(4))
    t_open, t_ka = _recv_msg(s), _recv_msg(s)
    if (t_open, t_ka) != (1, 4):
        raise OSError(f"handshake: expected OPEN+KEEPALIVE, got types {t_open},{t_ka}")
    s.settimeout(None)
    s.setblocking(False)
    return s


def sender(local, asn, peer, n, state, mixed, n6=0):
    """听命令文件:swap V。断了就重连,从头发现在这一版。"""
    v, st = 0, {"sent": {}, "ups": 0, "drops": 0}
    tabs = {0: table(local, asn, n, 0, mixed, n6)}
    want = lambda: int((open(state + ".cmd").read().split() or ["0"])[0]) if os.path.exists(state + ".cmd") else 0
    while True:
        try:
            s = dial(local, asn, peer, n6 > 0)
        except OSError:
            time.sleep(0.01)
            continue
        st["ups"] += 1
        st["at"] = time.monotonic()
        tx, tag, ka = memoryview(tabs[v]), f"up{st['ups']}", time.monotonic()
        save(state, st)
        try:
            while True:
                r, w, _ = select.select([s], [s] if tx else [], [], 0.005)
                if r and not s.recv(1 << 16):
                    raise OSError("closed")
                if w:
                    tx = tx[s.send(tx[:1 << 18]):]
                if not tx and tag:
                    st["sent"][tag] = time.monotonic()
                    # 下一版现在就造好,换表时不耽误
                    save(state, st)
                    tabs = {v: tabs[v], v + 1: table(local, asn, n, v + 1, mixed, n6)}
                    st["ready"] = v + 1
                    save(state, st)
                    tag = None
                if not tx and time.monotonic() - ka > 40:
                    tx, ka = memoryview(msg(4)), time.monotonic()
                if not tx and (k := want()) > v:
                    v = k
                    tx, tag = memoryview(tabs[v]), f"v{v}"
        except OSError:
            st["drops"] += 1
            save(state, st)
            s.close()


def receiver(local, asn, peer, n, state, n6=0):
    """只收:每一版第一次全部收齐的时刻;断线重连造成的撤销之后再收齐的另记。"""
    s, buf = dial(local, asn, peer, n6 > 0), b""
    have, count, done, ka = {}, {}, {}, time.monotonic()
    save(state, done)
    while True:
        if select.select([s], [], [], 1)[0]:
            d = s.recv(1 << 20)
            if not d:
                return
            buf += d
        if time.monotonic() - ka > 40:
            s.send(msg(4))
            ka = time.monotonic()
        at = 0
        while len(buf) - at >= 19:
            ln, t = struct.unpack_from("!HB", buf, at + 16)
            if len(buf) - at < ln:
                break
            if t == 2:
                p, e = at + 19, at + ln
                w = struct.unpack_from("!H", buf, p)[0]
                for i in range(p + 2, p + 2 + w, 4):
                    old = have.pop(buf[i:i + 4], None)
                    if old is not None:
                        count[old] -= 1
                p += 2 + w
                a = struct.unpack_from("!H", buf, p)[0]
                p += 2
                v, more, less = None, (0, 0), (0, 0)
                q = p
                while q < p + a:
                    f, c = buf[q], buf[q + 1]
                    if f & 16:
                        m, q = struct.unpack_from("!H", buf, q + 2)[0], q + 4
                    else:
                        m, q = buf[q + 2], q + 3
                    if c == 2 and m:
                        v = struct.unpack_from("!I", buf, q + m - 4)[0] - 70000
                        # 最后都该是第一路胜出;别的几路暂时顶上的不算收齐
                        if struct.unpack_from("!I", buf, q + 6)[0] != 64510:
                            v = -1
                    elif c == 14:
                        more = q + 4 + buf[q + 3] + 1, q + m
                    elif c == 15:
                        less = q + 3, q + m
                    q += m
                for i in range(*less, 7):
                    old = have.pop(buf[i:i + 7], None)
                    if old is not None:
                        count[old] -= 1
                for x in [buf[i:i + 4] for i in range(p + a, e, 4)] + [buf[i:i + 7] for i in range(*more, 7)]:
                    old = have.get(x)
                    if old != v:
                        if old is not None:
                            count[old] -= 1
                        have[x] = v
                        count[v] = count.get(v, 0) + 1
                        if count[v] == n + n6:
                            done[str(v)] = time.monotonic()
                            save(state, done)
            at += ln
        buf = buf[at:]


def threads(pid):
    out = {}
    for t in os.listdir(f"/proc/{pid}/task"):
        try:
            x = open(f"/proc/{pid}/task/{t}/stat").read()
        except OSError:
            continue
        name, v = x[x.index("(") + 1:x.rindex(")")], x[x.rindex(")") + 1:].split()
        out[name] = out.get(name, 0) + (int(v[11]) + int(v[12])) / os.sysconf("SC_CLK_TCK")
    return out


def steal():
    """宿主把虚拟核拿走的时间,全部核合计(秒)。宿主不上报时一直是 0,不能当没有。"""
    with open("/proc/stat") as f:
        return int(f.readline().split()[8]) / os.sysconf("SC_CLK_TCK")


def fibcount(*gws):
    """这个网络命名空间里 proto bird 的路由,每族打印"下一跳是这个的条数 总条数"。总条数在前者数出来时才数。

    用 netlink 整表倒出来,按下一跳的原始字节数。不读 /proc/net/ipv6_route:它每读一段都从头找起,22 万条读一遍要几分钟。
    """
    for gw in gws:
        ip = ipaddress.ip_address(gw)
        s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
        s.setsockopt(270, 12, 1)  # 严格检查:内核按请求里写的协议先筛
        s.sendall(struct.pack("=IHHII", 28, 26, 0x301, 1, 0) + struct.pack("=BBBBBBBBI", socket.AF_INET6 if ip.version == 6 else socket.AF_INET, 0, 0, 0, 0, 12, 0, 0, 0))
        out, end = [], False
        while not end:
            b = s.recv(1 << 18)
            # 收尾的消息单独来一段,或者跟在最后一段的末尾
            at = 0
            if len(b) < 4096 or b[-20:-16] == struct.pack("=I", 20):
                while at < len(b):
                    ln, t = struct.unpack_from("=IH", b, at)
                    end |= t in (2, 3)
                    at += ln + 3 & ~3
            out.append(b)
        b = b"".join(out)
        n, total = b.count(struct.pack("=HH", 4 + len(ip.packed), 5) + ip.packed), -1
        if n:
            at = total = 0
            while at < len(b):
                ln, t = struct.unpack_from("=IH", b, at)
                total += t == 24
                at += ln + 3 & ~3
        print(n, total)


def fibwatch(state):
    """旁听这个网络命名空间的路由变更通知,每个下一跳最近一次写进内核是什么时候、一共几条。

    整表倒一遍会和写的抢锁(v6 尤其:表在变时每段都从头走),紧着倒能把写内核拖慢好几倍,所以不能拿它盯着。
    被测自己也在听同样的通知,多一个听的只多一次引用。只认主表里 proto bird 的写入;丢过通知(内核会说)的那遍作废重跑。
    处理得慢时"写完"会记晚,所以每 0.1 秒看一次自己还压着多少没读(积压,字节)。每秒 9.5 万条时一点不压
    (不经过路由程序直接整表换 30 万条量的);压到 4 MB 约合落后 0.05 秒,那遍的内核用时不能要。两次看之间一闪而过的积压看不到。
    """
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
    s.setsockopt(socket.SOL_SOCKET, 33, 1 << 30)  # SO_RCVBUFFORCE
    s.bind((0, 1 << 6 | 1 << 10))  # v4、v6 的路由变更
    s.settimeout(0.05)
    seen, lost, told, late = {}, 0, 0.0, 0
    port = str(s.getsockname()[0])
    save(state, {"到": time.monotonic(), "丢": 0, "写": {}, "积压": 0})
    pats = {4: (struct.pack("=HH", 8, 5), 4), 6: (struct.pack("=HH", 20, 5), 16)}
    while True:
        try:
            b = s.recv(1 << 16)
        except TimeoutError:
            b = b""
        except OSError:
            lost += 1
            continue
        t = time.monotonic()
        if len(b) > 32 and b[4] == 24 and b[20] == 254 and b[21] == 12:
            pat, k = pats[6 if b[16] == socket.AF_INET6 else 4]
            # 属性从 28 字节处起,四字节对齐;前面是前缀,别把它的内容认成下一跳
            at = 28
            while at + 4 <= len(b):
                ln = b[at] | b[at + 1] << 8
                if b[at:at + 4] == pat:
                    g = seen.setdefault(b[at + 4:at + 4 + k], [0, 0.0])
                    g[0] += 1
                    g[1] = t
                    break
                at += (ln + 3 & ~3) or 4
        if t - told > 0.1:
            told = t
            with open("/proc/net/netlink") as f:
                late = max([late] + [int(x[4]) for x in map(str.split, f) if x[1:3] == ["0", port]])
            save(state, {"到": t, "丢": lost, "积压": late, "写": {str(ipaddress.ip_address(g)): v for g, v in seen.items()}})


def written(path, gws, since, check):
    """这些下一跳(每族一个)写完内核的时刻;还没写完是 None。静下来半秒才整表核对一次,核对过才算。"""
    x = json.load(open(path))
    last = [x["写"].get(g, [0, 0.0])[1] for g in gws]
    # 一条都还没写时别去核对;真的什么都不用写的,等 5 秒再认
    if x["到"] - max([since, *last]) < (0.5 if max(last) > since else 5) or not check():
        return None
    return max([since, *last])


def switches(pid):
    """各线程主动让出过几次。两个线程轮流等时会比并行时多得多。"""
    out = {}
    for t in os.listdir(f"/proc/{pid}/task"):
        try:
            x = open(f"/proc/{pid}/task/{t}/status").read()
        except OSError:
            continue
        name = re.search(r"Name:\t(.*)", x)[1]
        out[name] = out.get(name, 0) + int(re.search(r"^voluntary_ctxt_switches:\t(\d+)", x, re.M)[1])
    return out


class Perf:
    """采样被测的各线程,停下来就按线程列出最费时的函数。"""

    def __init__(self, o, name, pid, tag):
        self.deep = o.callers
        self.on = o.perf and tag in o.perf.split(",")
        if self.on:
            self.f = f"/tmp/swap.{name}.{tag}.perf"
            self.p = subprocess.Popen(["perf", "record", "-q", "-e", "cpu-clock", "-F", "999" if o.callers else "2999", *(["--call-graph", "dwarf,16384"] if o.callers else []), "-p", str(pid), "-o", self.f], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.tag = f"{name} {tag}"
            self.g = self.f + ".stat"
            self.q = subprocess.Popen(["perf", "stat", "-x", ";", "--per-thread", "-e", EVENTS, "-p", str(pid), "-o", self.g], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(0.3)

    def stop(self):
        if not self.on:
            return
        for x in (self.p, self.q):
            x.send_signal(signal.SIGINT)
            x.wait()
        use = {}
        for x in open(self.g):
            v = x.strip().split(";")
            if len(v) > 4 and v[1].isdigit():
                use.setdefault(v[0].rsplit("-", 1)[0], {})[v[3]] = int(v[1]) if v[3].startswith("syscalls:") else round(int(v[1]) / 1e6, 1)
        for who, v in use.items():
            if v.get("instructions", 0) > 100 or any(k.startswith("syscalls:") and n > 100 for k, n in v.items()):
                print(f"  计数 {self.tag} {who}(百万;系统调用按次)", v, flush=True)
        t = subprocess.run(["perf", "report", "-i", self.f, "--stdio", "--children" if self.deep else "--no-children", *(["-g", "none"] if self.deep else []), "--sort", "comm,symbol", "--percent-limit", "0.8"], capture_output=True, text=True, errors="replace").stdout
        rows = [x.rstrip() for x in t.split("\n") if x.strip() and not x.startswith("#")]
        print(f"  采样 {self.tag}", *rows[:70 if self.deep else 45], sep="\n    ", flush=True)


def once(o, impl, prog):
    sys.path[:0] = [os.path.join(HERE, "../../harness"), os.path.join(HERE, "..")]
    import lab
    from common import head, link

    os.environ["RBIRD"] = prog
    info = {"换表": [], "重连": []}
    with lab.Lab() as l:
        a, f = l.node("a"), l.node("f")
        ips = [f"192.0.2.{i + 10}" for i in range(o.peers + 1)]
        link(a, f, "f0", "f0", ["192.0.2.1/24", "2001:db8::1/64"], [y for x in ips for y in (x + "/24", f"{hop6(x, 0)}/64")], 1)
        six = lambda x: f"ipv6 {{ {x} }};" if o.v6 else ""
        conf = head(1) + "debug protocols { states, events };\n" * o.states + "".join(f"protocol bgp s{i} {{ local 192.0.2.1 as 64500; neighbor {ips[i]} as {64510 + i}; hold time 240; error wait time 1, 2; connect retry time 1; connect delay time 1; ipv4 {{ import all; export none; }}; {six("import all; export none;")} }}\n" for i in range(o.peers))
        if o.out:
            conf += f"protocol bgp out {{ local 192.0.2.1 as 64500; neighbor {ips[-1]} as 64600; hold time 240; ipv4 {{ import none; export all; }}; {six("import none; export all;")} }}\n"
        if o.kernel:
            conf += "protocol kernel k { ipv4 { import none; export all; }; }\n" + "protocol kernel k6 { ipv6 { import none; export all; }; }\n" * (o.v6 > 0)
        whole = os.sched_getaffinity(0)
        if o.kernel:
            # 旁听的单独占最后一个核,被测和灌表的都不用它
            for n in (a, f):
                os.sched_setaffinity(n.p.pid, whole - {max(whole)})
        d = a.daemon(impl, conf, start=False)
        if impl == "rbird" and o.set:
            with open(f"{d.dir}/rbird.limits", "a") as fh:
                fh.write("\n".join(x.strip() for x in o.set.split(",")) + "\n")
        me = os.path.join(HERE, "swap.py")
        states = [f"{f.dir}/s{i}" for i in range(o.peers)]
        load = lambda i: json.load(open(states[i])) if os.path.exists(states[i]) else {"sent": {}, "ups": 0, "drops": 0}
        if o.kernel:
            ear = a.ask(op="spawn", argv=["taskset", "-c", str(max(whole)), "python3", "-B", me, "fibwatch", f"{a.dir}/fib"], cwd="/", output=f"{a.dir}/errfib")["pid"]
        d.start()
        pid = d.pid()
        if o.out:
            f.ask(op="spawn", argv=["python3", "-B", me, "receiver", ips[-1], "64600", "192.0.2.1", str(o.routes), f"{f.dir}/out", f"v6={o.v6}"], cwd="/", output=f"{f.dir}/errout")
        for i, s in enumerate(states):
            f.ask(op="spawn", argv=["python3", "-B", me, "sender", ips[i], str(64510 + i), "192.0.2.1", str(o.routes), s, f"v6={o.v6}"] + ["mixed"] * o.mixed, cwd="/", output=f"{f.dir}/err{i}")
        last = nets(o.routes)[-1]
        net = f"{last[1]}.{last[2]}.{last[3]}.0/24"
        if o.v6:  # v6 排在后面发
            net = f"{ipaddress.IPv6Address(nets6(o.v6)[-1][1:] + bytes(10))}/48"

        def seen(v):
            """最后一个前缀,每一路都是第 v 版。"""
            return len(re.findall(rf"BGP\.as_path: .*\b{70000 + v}$", d(f"show route {net} all").text, re.M)) == o.peers

        def out(v):
            x = json.load(open(f"{f.dir}/out")) if os.path.exists(f"{f.dir}/out") else {}
            return x.get(str(v))

        def fib(v):
            """内核里全部前缀都走新的下一跳了。各路属性一样长,最后都是路由器号最小的第一路胜出。"""
            gws = [hop(ips[0], v)] + [str(hop6(ips[0], v))] * (o.v6 > 0)
            x = a.sh(["python3", "-B", me, "fibcount", *gws], timeout=60).split()
            return [int(y) for y in x] == [o.routes] * 2 + [o.v6] * 2 * (o.v6 > 0)

        def kernel(v, since):
            """等第 v 版写完内核,返回写完的时刻。`since` 以前写的不算。"""
            gws, t = [hop(ips[0], v)] + [str(hop6(ips[0], v))] * (o.v6 > 0), None

            def look():
                nonlocal t
                t = written(f"{a.dir}/fib", gws, since, lambda: fib(v))
                return t is not None

            wait("写进内核", look, every=0.2)
            return t

        def wait(what, fn, most=240, every=0.02):
            t = time.monotonic()
            while not fn():
                if time.monotonic() - t > most:
                    raise lab.Fail(f"{most} 秒还没{what}")
                time.sleep(every)
            return time.monotonic()

        def rest(v):
            wait("备好下一版", lambda: all(load(i).get("ready") == v + 1 for i in range(o.peers)))
            time.sleep(2)

        # 负载级别哪一刻变成什么、为什么:日志的时间只到秒,自己盯着记
        moves, over = [], threading.Event()

        def tail():
            n = 0
            while not over.wait(0.03):
                try:
                    x = [y for y in d.log().split("\n")[:-1] if "Load level" in y]
                except OSError:
                    continue  # 刚启动,日志还没建
                moves.extend((time.monotonic(), re.sub(r".*Load level ", "", y)) for y in x[n:])
                n = max(n, len(x))

        def during(t0, t1):
            """这段时间开头是什么级别,中间怎么变的(秒数从这段开头算)。"""
            was = [x for t, x in moves if t <= t0]
            return {"开头": was[-1].split(":")[0] if was else "normal", "变动": [(round(t - t0, 2), x[:110]) for t, x in moves if t0 < t <= t1]}

        if impl == "rbird":
            threading.Thread(target=tail, daemon=True).start()
        level = lambda: next((x.split()[2] for x in d("show status load").text.split("\n")[:1]), "?") if impl == "rbird" else "-"
        wait("进表", lambda: seen(0))
        if o.out:
            wait("收齐", lambda: out(0))
        if o.kernel:
            kernel(0, 0)
        rest(0)
        levels = {level()}
        for v in range(1, o.swaps + 1):
            perf = Perf(o, os.path.basename(prog), pid, f"v{v}")
            l0, c0, t0 = steal(), threads(pid), time.monotonic()
            for s in states:
                with open(s + ".cmd.new", "w") as fh:
                    fh.write(str(v))
                os.rename(s + ".cmd.new", s + ".cmd")
            t1 = wait("进表", lambda: seen(v))
            levels.add(level())
            t2 = wait("收齐", lambda: out(v)) and out(v) if o.out else None
            t3 = kernel(v, t0) if o.kernel else None
            c1 = threads(pid)
            sent = max(load(i)["sent"].get(f"v{v}", 0) for i in range(o.peers))
            r = {"发完": round(sent - t0, 2), "进表": round(t1 - t0, 2), "CPU 秒": {k: round(x - c0.get(k, 0), 2) for k, x in sorted(c1.items()) if x - c0.get(k, 0) >= 0.05}}
            perf.stop()
            if t2:
                r["收齐"] = round(t2 - t0, 2)
            r["被宿主拿走 秒"] = round(steal() - l0, 2)
            if t3:
                r["内核"] = round(t3 - t0, 2)
            r["级别"] = during(t0, max(x for x in (t1, t2, t3) if x))
            if "收齐" in r and "内核" in r:
                r["都收齐"] = max(r["收齐"], r["内核"])
            info["换表"].append(r)
            rest(v)
        empty = lambda: re.search(r"^\S*?0 of 0 routes", d("show route count").text, re.M) is not None
        for k in range(o.drops if o.split else 0):
            perf = Perf(o, os.path.basename(prog), pid, f"clear{k + 1}")
            c0, t0 = threads(pid), time.monotonic()
            d('disable "s*"')
            t1 = wait("清空", empty)
            perf.stop()
            c1 = threads(pid)
            time.sleep(1)
            ups = [load(i)["ups"] for i in range(o.peers)]
            perf = Perf(o, os.path.basename(prog), pid, f"load{k + 1}")
            w2, c2, l2, t2 = switches(pid), threads(pid), steal(), time.monotonic()
            d('enable "s*"')
            sent = lambda: all(load(i)["ups"] > ups[i] and f"up{load(i)['ups']}" in load(i)["sent"] for i in range(o.peers))
            if o.out:
                wait("收齐", lambda: sent() and (out(o.swaps) or 0) > t2)
                t4 = out(o.swaps)
            else:
                t4 = wait("进表", lambda: sent() and seen(o.swaps))
            t3 = max(load(i)["at"] for i in range(o.peers))
            c3, w3, l3 = threads(pid), switches(pid), steal()
            perf.stop()
            late = wait("查得到", lambda: seen(o.swaps))
            cost = lambda x, y: {n: round(v - x.get(n, 0), 2) for n, v in sorted(y.items()) if v - x.get(n, 0) >= 0.05}
            info["重连"].append({"清空": round(t1 - t0, 2), "建立": round(t3 - t2, 2), "灌表": round(t4 - t3, 2), "查得到": round(late - t3, 2), "级别": during(t2, t4), "CPU 秒": [cost(c0, c1), cost(c2, c3)], "被宿主拿走 秒": round(l3 - l2, 2), "主动让出": {n: v - w2.get(n, 0) for n, v in w3.items() if v - w2.get(n, 0) > 200}})
            rest(o.swaps)
        for k in range(0 if o.split else o.drops):
            ups = [load(i)["ups"] for i in range(o.peers)]
            perf = Perf(o, os.path.basename(prog), pid, "up")
            l0, c0, t0 = steal(), threads(pid), time.monotonic()
            at = len(d.log()) if o.states else 0
            for i in range(o.peers):
                d(f"restart s{i}")
                if o.states:
                    print(f"  敲完 restart s{i} {time.monotonic() - t0:.2f} 秒", flush=True)
            up = wait("重新建立", lambda: all(load(i)["ups"] > ups[i] for i in range(o.peers)))
            back = lambda: all(f"up{ups[i] + 1}" in load(i)["sent"] for i in range(o.peers))
            t1 = None if o.out else wait("进表", lambda: back() and seen(o.swaps))
            levels.add(level())
            # 重连期间表会先空掉再长回来:等它停下来,全部是这一版才算
            t2 = wait("收齐", lambda: back() and (out(o.swaps) or 0) > t0) and out(o.swaps) if o.out else None
            t3 = kernel(o.swaps, t0) if o.kernel else None
            c1 = threads(pid)
            perf.stop()
            sent = max(load(i)["sent"][f"up{ups[i] + 1}"] for i in range(o.peers))
            # 有收的对端时最后才查:查得到的时刻可能比真的进表晚,见文件开头
            t1 = t1 or wait("进表", lambda: seen(o.swaps))
            if o.states:
                print(*[x for x in d.log()[at:].split("\n") if re.search(r"State changed|Restarting|established|delayed|closed", x)], sep="\n    ", flush=True)
            more = {"被宿主拿走 秒": round(steal() - l0, 2), **({"收齐": round(t2 - t0, 2)} if t2 else {}), **({"内核": round(t3 - t0, 2)} if t3 else {}), **({"都收齐": round(max(t2, t3) - t0, 2)} if t2 and t3 else {})}
            info["重连"].append({"建立": round(up - t0, 2), "发完": round(sent - t0, 2), "进表": round(t1 - t0, 2), "级别": during(t0, max(x for x in (t2, t3, t1 if not o.out else 0) if x)), **more, "CPU 秒": {k: round(x - c0.get(k, 0), 2) for k, x in sorted(c1.items()) if x - c0.get(k, 0) >= 0.05}})
            rest(o.swaps)
        over.set()
        log = d.log()
        info["级别变动"] = [x for _, x in moves]
        info["限速"] = {"内存级别": sorted(levels), "级别变动日志": len(re.findall("Load level", log)), "低内存提示": log.count("Low memory"), "状态": next((x.strip() for x in d("show status load").text.split("\n") if x.startswith("Reading limit")), "没有这一行") if impl == "rbird" else "-"}
        info["常驻 MB"] = round(d.rss_kb() / 1024)
        if o.kernel:
            heard = json.load(open(f"{a.dir}/fib"))
            info["旁听"] = {"丢了几次": heard["丢"], "最多压着 MB": round(heard["积压"] / 1e6, 2), "CPU 秒": round(sum(threads(ear).values()), 2)}
        info["会话多断了"] = sum(load(i)["drops"] for i in range(o.peers)) - o.drops * o.peers
        d.stop(timeout=60)
    return info


def main():
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--peers", type=int, default=5)
    ap.add_argument("--routes", type=int, default=500000)
    ap.add_argument("--v6", type=int, default=0, help="每路另带这么多条 v6 的 /48")
    ap.add_argument("--times", type=int, default=3)
    ap.add_argument("--swaps", type=int, default=2)
    ap.add_argument("--drops", type=int, default=1)
    ap.add_argument("--mixed", action="store_true", help="各路的路径长短不一,像真实全表;缺省是全部打平,选路最费的情形")
    ap.add_argument("--split", action="store_true")
    ap.add_argument("--out", action="store_true")
    ap.add_argument("--kernel", action="store_true")
    ap.add_argument("--set", default="")
    ap.add_argument("--callers", action="store_true", help="采样连同调用关系,列出含下级的占比")
    ap.add_argument("--perf", default="", help="采样哪几步:v1、v2……是第几次换表,up 是重连。采样会拖慢一点,那次的用时不算数")
    ap.add_argument("--states", action="store_true", help="重连时打出各会话的状态变化,看建立之前在等什么")
    ap.add_argument("progs", nargs="+")
    o = ap.parse_args()
    all_ = {}
    for k in range(o.times):
        for x in o.progs[k % len(o.progs):] + o.progs[:k % len(o.progs)]:
            name, _, prog = x.partition("=")
            for _ in range(3):
                i = once(o, "bird" if name == "bird" else "rbird", prog)
                if not i.get("旁听", {}).get("丢了几次") and i.get("旁听", {}).get("最多压着 MB", 0) <= 4:
                    break
                print(f"  {name} 第 {k + 1} 遍 旁听丢过通知或落后,作废重跑", json.dumps(i, ensure_ascii=False), flush=True)
            else:
                sys.exit("旁听三次都丢通知或落后")
            all_.setdefault(name, []).append(i)
            print(f"  {name} 第 {k + 1} 遍", json.dumps(i, ensure_ascii=False), flush=True)
    mid = lambda v: sorted(v)[len(v) // 2]
    print(f"{o.peers} 路 × {o.routes} 条{f' + v6 {o.v6} 条' if o.v6 else ''}{' 有收的对端' if o.out else ''}{' 写内核' if o.kernel else ''} {o.set},秒,中位(最小–最大)")
    for name, v in all_.items():
        row = []
        for part in ("换表", "重连"):
            for key in ("清空", "建立", "灌表", "发完", "进表", "收齐", "内核", "都收齐", "查得到", "被宿主拿走 秒"):
                y = [r[key] for i in v for r in i[part] if key in r]
                if y:
                    row.append(f"{part}{key} {mid(y)}({min(y)}–{max(y)})")
        print(f"  {name:8}", ";".join(row))


if __name__ == "__main__":
    if sys.argv[1:2] == ["fibcount"]:
        fibcount(*sys.argv[2:])
    elif sys.argv[1:2] == ["fibwatch"]:
        fibwatch(sys.argv[2])
    elif sys.argv[1:2] in (["sender"], ["receiver"]):
        k, local, asn, peer, n, state = sys.argv[1:7]
        n6 = next((int(x[3:]) for x in sys.argv[7:] if x.startswith("v6=")), 0)
        if k == "sender":
            sender(local, int(asn), peer, int(n), state, "mixed" in sys.argv[7:], n6)
        else:
            receiver(local, int(asn), peer, int(n), state, n6)
    else:
        main()
