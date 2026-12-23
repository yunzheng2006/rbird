#!/usr/bin/env python3
"""整机基准:拿一台在用路由器的配置副本,照它的样子搭出全部邻居,灌公开的全表,再按真实更新流稳定地跑。

  python3 compat/bench/shape.py <配置目录> <mrt_feed> <数据目录> <被测程序> [--rates 0,500,2000,5000] [--secs 600]
<<<<<<< HEAD
     [--cpus 2] [--mem MiB] [--set 'shards=1,…'] [--perf 前缀]     只在专用实验机里跑
=======
     [--cpus 2] [--mem MiB] [--set 'shards=1,…'] [--perf 文件]     只在专用实验机里跑
>>>>>>> 3ecd7a9 (整机对照:用一台的真实配置加全量表,逐条比官方与 rbird 的路由、内核、对端实收与命令输出)

配置目录放 bird.conf 和它包含的文件,再加一份 `shape.json`,说明各会话的对端喂什么。都不进仓库:
  {"会话名": {"file": "54", "max": 3000, "lp": 100, "large": "64496:8:2", "first": 64511, "share": 0.4}, …}
`file` 是数据目录里的对端编号(见 mrt_feed.rs 的 prep),没列的会话只收不发;`share` 是这个对端占更新速率的几成。

环境全从配置里推:OSPF 的每个接口各接一个跑官方 bird 的邻居,iBGP 对端的环回地址由它宣告;上行网关和 eBGP 对端
在另一个命名空间;其余提到的接口用 dummy。副本里只改三处:去掉密码、RPKI 改连本机、不写 syslog。

--cpus N:被测从启动起只用前 N 个核,别的(对端、灌表、本脚本)都用其余的核。
--mem N:被测从启动起放进内存上限 N MiB、不许换页的 cgroup,看小内存机器灌不灌得完。

先输出灌表用时与各处条数,再每档输出一行:
- VmHWM:从启动到现在的峰值内存,MiB
- cpu%:占单核的百分比,含内核态;sys% 是其中的内核态;busy 是最忙的一个线程
- ginst、kinst:用户态指令数(十亿),每条前缀变化折合多少千条。分母是发给被测的前缀变化条数,宣告加撤销都算
- kinst_net、kinst_k_net:扣掉空闲开销之后每条变化的用户态、内核态指令(千条);要先跑 0 那一档
- ginst_k、gcyc_u、gcyc_k:内核态指令、用户态周期、内核态周期(十亿)。机器忙时看这几项,别看 cpu%
- wake/s:每秒线程主动让出又被唤醒的次数
- krt_ms:从对端发出一条变化到它进了内核表的毫秒数 [中位数, 99%, 最大]
- hello_ms、bfd_ms:相邻两个报文的间隔最多超出应有间隔多少(在邻居那头抓包量)
- drops:这一档里 OSPF 邻居、BFD、BGP 会话各掉过几次,从邻居那头数;跑完真断一次,证明数得到;steal%:被宿主抢走的 CPU,高了延迟就不可信
"""
import argparse
import ctypes
import glob
import ipaddress
import json
import os
import re
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "../harness")]
import guard  # noqa: E402

guard.isolate()
import full  # noqa: E402

IP = ipaddress.ip_address
UP = os.environ.get("UPLINK", "vmbr0")  # 被测那台的上联接口名
LEN = {4: int(os.environ.get("UPLINK4", 24)), 6: int(os.environ.get("UPLINK6", 64))}  # 上联口的掩码长度


def spawn(c, **kw):
    """随本脚本一起结束的子进程。"""
    libc = ctypes.CDLL(None)
    return subprocess.Popen(c, preexec_fn=lambda: libc.prctl(1, signal.SIGKILL), **kw)


class Ns:
    def __init__(self):
        self.p = spawn(["unshare", "-n", "sleep", "1000000"])
        while os.readlink(f"/proc/{self.p.pid}/ns/net") == os.readlink("/proc/self/ns/net"):
            time.sleep(0.01)
        self.pre = ["nsenter", "-t", str(self.p.pid), "-n"]
        self.sh("sysctl -qw net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0 net.ipv6.conf.all.keep_addr_on_down=1 net.ipv6.conf.default.keep_addr_on_down=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 net.ipv6.route.max_size=10000000; ip link set lo up")

    def sh(self, c):
        r = subprocess.run([*self.pre, "sh", "-ec", c], capture_output=True, text=True)
        if r.returncode:
            sys.exit(f"{c}\n{r.stderr}")
        return r.stdout

    def addr(self, a, dev="lo", n=None):
        v6 = ":" in str(a)
        self.sh(f"ip addr replace {a}/{n or (128 if v6 else 32)} dev {dev}" + (" nodad" if v6 else ""))

    def socket(self, *a):
        """在这个命名空间里开的套接字。"""
        me = os.open("/proc/thread-self/ns/net", os.O_RDONLY)
        it = os.open(f"/proc/{self.p.pid}/ns/net", os.O_RDONLY)
        os.setns(it)
        try:
            return socket.socket(*a)
        finally:
            os.setns(me)
            os.close(me)
            os.close(it)


def veth(a, x, b, y):
    # 地址固定:链路本地地址由它来,每次不同的话两次运行的下一跳没法比
    veth.n += 1
    m = lambda k: f"02:00:00:00:{veth.n:02x}:{k:02x}"
    a.sh(f"ip link add {x} mtu 1420 address {m(1)} type veth peer name {y} mtu 1420 address {m(2)} netns {b.p.pid}; ip link set {x} up")
    b.sh(f"ip link set {y} up")


veth.n = 0


def blocks(s, head):
    """[(匹配, 花括号里的内容)]"""
    out = []
    for m in re.finditer(head + r"\s*\{", s, re.M):
        d, i = 1, m.end()
        while d and i < len(s):
            d += {"{": 1, "}": -1}.get(s[i], 0)
            i += 1
        out.append((m, s[m.end() : i - 1]))
    return out


class Conf:
    """配置副本里与搭环境有关的部分。"""

    def __init__(self, src, dst):
        shutil.copytree(src, dst)
        text = ""
        for p in sorted(glob.glob(dst + "/**/*.conf", recursive=True)):
            with open(p) as f:
                s = f.read()
            s = re.sub(r'^\s*password "[^"]*";', "", s, flags=re.M)
            s = re.sub(r'remote "[^"]*" port \d+;', "remote 127.0.0.1 port 3323;", s)
            s = re.sub(r"^log syslog all;", "", s, flags=re.M)
            with open(p, "w") as f:
                f.write(s)
            text += re.sub(r"#.*", "", s) + "\n"
        self.text = text
        self.asn = int(re.search(r"define MY_ASN\s*=\s*(\d+)", text)[1])
        # 隧道:{接口: {4: 网段, 6: 网段}}
        self.link = {}
        for net, dev in re.findall(r'route (\S+/(?:30|31|127)) via "(\w+)"', text):
            n = ipaddress.ip_network(net)
            self.link.setdefault(dev, {})[n.version] = n
        self.ospf, self.stub = {}, []
        for m, b in blocks(text, r"^protocol ospf (v\d)\s+\w+"):
            for i, o in blocks(b, r'interface "(\w+)"'):
                self.ospf.setdefault(i[1], {})[m[1]] = o.strip()
            self.stub += re.findall(r"stubnet (\S+)/\d+", b)
        self.bfd = {}
        for _, b in blocks(text, r"^protocol bfd\s+\w+"):
            self.bfd.update({i[1]: o for i, o in blocks(b, r'interface "(\w+)"')})
        self.via = {IP(a): IP(b) for a, b in re.findall(r"route (\S+)/(?:32|128) via ([0-9a-f.:]+)\s*;", text)}
        self.at = {IP(a): i for a, i in re.findall(r'route (\S+)/(?:32|128) via "(\w+)"', text)}
        self.src = [IP(a) for a in dict.fromkeys(re.findall(r"krt_prefsrc = ([0-9a-f.:]+);", text))]
        self.bgp = {}
        for m, b in blocks(text, r"^protocol bgp (\w+)"):
            n = re.search(r"neighbor\s+(\S+?)(?: port (\d+))? as (\d+)", b)
            s = re.search(r"source address (\S+);", b) or re.search(r"local (\S+) as", b)
            af = "".join(v for v in "46" if re.search(rf"\bipv{v}\s*\{{", b))
            self.bgp[m[1]] = dict(ip=IP(n[1]), port=int(n[2] or 179), asn=int(n[3]), src=IP(s[1]), af=af)
        self.names = set(re.findall(r'via "(\w+)"', text))
        for _, b in blocks(text, r"^protocol direct\s+\w+"):
            self.names |= {x for x in re.findall(r'"([\w*]+)"', b) if "*" not in x}
        # 不在隧道网段里的下一跳就是上行网关
        nets = [n for l in self.link.values() for n in l.values()]
        gw = [g for g in dict.fromkeys(self.via.values()) if not any(g in n for n in nets)]
        self.gw = {v: next((g for g in gw if g.version == v), None) for v in (4, 6)}


class Net:
    """按配置搭起来的全部命名空间。被测在 self.d 里。"""

    def __init__(self, c, tmp):
        self.c, self.d, self.up = c, Ns(), Ns()
        self.home = {}  # 地址 -> 命名空间
        self.near = {}  # OSPF 接口 -> (邻居命名空间, 它的控制口)
        d = self.d
        veth(d, UP, self.up, "e0")
        # 次序与 MAC 都固定,否则接口号、链路本地地址每次不同
        for k, i in enumerate(sorted(c.names - set(c.ospf) - {"lo", UP})):
            d.sh(f"ip link add {i} address 02:00:00:01:00:{k:02x} type dummy; ip link set {i} up")
        for s in c.bgp.values():
            v = s["ip"].version
            if s["asn"] != c.asn:
                # 配置里写明在哪个接口上的主机地址照它放,其余在上联口
                if s["src"] in c.at:
                    d.addr(s["src"], c.at[s["src"]])
                else:
                    d.addr(s["src"], UP, LEN[v])
                self.up.sh(f"ip -{v} route replace {s['src']} dev e0")
                self.up.addr(s["ip"])
                self.home[s["ip"]] = self.up
            elif s["ip"].is_loopback:
                self.home[s["ip"]] = d
            else:
                d.addr(s["src"])
        for v, g in c.gw.items():
            if g:
                self.up.addr(g, "e0", LEN[v])
                d.sh(f"ip -{v} route replace {g} dev {UP}; ip -{v} route add default via {g} dev {UP}")
        for a in [*c.stub, *c.src]:
            if not any(IP(a) == s["src"] for s in c.bgp.values()):
                d.addr(a, c.at.get(IP(a), "lo"))
        # iBGP 对端的环回地址归谁宣告:配置里有静态解析路由的照它,其余轮流
        lo = {i: [] for i in c.ospf}
        for k, a in enumerate(x["ip"] for x in c.bgp.values() if x["ip"] not in self.home):
            g = c.via.get(a)
            i = next((i for i, l in c.link.items() if i in lo and g and l.get(g.version) and g in l[g.version]), None)
            lo[i or sorted(lo)[k % len(lo)]].append(a)
        hop = set(c.via.values())
        for k, i in enumerate(sorted(c.ospf)):
            n = Ns()
            veth(d, i, n, "e0")
            for v, net in c.link.get(i, {}).items():
                x, y = list(net)[1:3] if net.num_addresses == 4 else net
                if x in hop:
                    x, y = y, x
                d.addr(x, i, net.prefixlen)
                n.addr(y, "e0", net.prefixlen)
            for a in lo[i]:
                n.addr(a)
                self.home[a] = n
            self.near[i] = n, self.bird(i, n, k, lo[i], tmp)
        for a in {str(s["src"]) for s in c.bgp.values() if s["asn"] == c.asn and not s["src"].is_loopback}:
            d.sh(f"ip -{IP(a).version} rule add from {a} lookup 1000 pref 90")

    def bird(self, i, n, k, lo, tmp):
        """OSPF / BFD 邻居。"""
<<<<<<< HEAD
        s = f"router id 10.255.0.{k + 1};\nlog stderr all;\ndebug protocols {{ states, events }};\nprotocol device {{ }}\nprotocol kernel {{ ipv4 {{ export all; }}; }}\nprotocol kernel {{ ipv6 {{ export all; }}; }}\n"
=======
        s = f"router id 10.255.0.{k + 1};\nlog stderr all;\ndebug protocols {{ events }};\nprotocol device {{ }}\nprotocol kernel {{ ipv4 {{ export all; }}; }}\nprotocol kernel {{ ipv6 {{ export all; }}; }}\n"
>>>>>>> 3ecd7a9 (整机对照:用一台的真实配置加全量表,逐条比官方与 rbird 的路由、内核、对端实收与命令输出)
        s += f'protocol bfd b {{ interface "e0" {{ {self.c.bfd.get(i, "")} }}; }}\n'
        for v, o in self.c.ospf[i].items():
            f = 4 if v == "v2" else 6
            stub = "".join(f"stubnet {a}/{a.max_prefixlen} {{ cost 1; }}; " for a in lo if a.version == f)
            s += f'protocol ospf {v} o{f} {{ ipv{f} {{ import all; export none; }}; area 0 {{ {stub} interface "e0" {{ {o} }}; }}; }}\n'
        with open(f"{tmp}/{i}.conf", "w") as f:
            f.write(s)
        ctl = f"{tmp}/{i}.ctl"
        spawn([*n.pre, "bird", "-f", "-c", f"{tmp}/{i}.conf", "-s", ctl, "-P", f"{tmp}/{i}.pid"], stdout=open(f"{tmp}/{i}.log", "w"), stderr=subprocess.STDOUT)
        return ctl


class Feed(full.Feed):
    def __init__(self, ns, *a):
        self.p = spawn([*ns.pre, *map(str, a)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
        self.lines, self.cv = [], threading.Condition()
        threading.Thread(target=self.read, daemon=True).start()
        self.total = int(self.want("ready", 120)[1])

    def read(self):
        # 断过几次单独数:`lines` 别处会清
        self.closed = 0
        for l in self.p.stdout:
            with self.cv:
                self.closed += l.startswith("closed")
                self.lines.append(l.split())
                self.cv.notify_all()


def ctl(sock, c):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(120)
    s.connect(sock)
    f = s.makefile("r")
    f.readline()
    s.sendall(c.encode() + b"\n")
    out = ""
    for l in f:
        if re.match(r"\d{4} ", l):
            return out + l[5:]
        out += l[5:] if re.match(r"\d{4}-", l) else l[1:]
    return out


class Sniff(threading.Thread):
    """在每个邻居那头抓被测发来的 hello 与 BFD,记相邻两个的间隔超出多少。"""

    def __init__(self, net):
        super().__init__(daemon=True)
        self.s, self.last, self.late, self.n = {}, {}, {"hello": [], "bfd": []}, 0
        for i, (n, _) in net.near.items():
            s = n.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3))
            s.setsockopt(socket.SOL_SOCKET, 35, 1)  # SO_TIMESTAMPNS
            s.bind(("e0", 0))
            g = lambda o, k, d: float((re.search(rf"\b{k} (\d+)", o) or [0, d])[1])
            o = net.c.ospf[i]
            # BFD 间隔随机减去 10%–25%
            self.s[s] = i, g(next(iter(o.values())), "hello", 10), g(net.c.bfd.get(i, ""), "min tx interval", 100) * 0.9 / 1000

    def run(self):
        while True:
            for s in select.select(list(self.s), [], [])[0]:
                p, c, _, a = s.recvmsg(256, 256)
                if a[2] == 4:  # 邻居自己发的
                    continue
                v = p[0] >> 4
                proto, q = (p[9], p[(p[0] & 15) * 4 :]) if v == 4 else (p[6], p[40:])
                k = "hello" if proto == 89 and q[1] == 1 else "bfd" if proto == 17 and q[2:4] == b"\x0e\xc8" else None
                if k:
                    t = struct.unpack("qq", c[0][2][:16])
                    t = t[0] + t[1] / 1e9
                    i, hello, bfd = self.s[s]
                    key = i, v, k
                    if key in self.last:
                        self.late[k].append((t - self.last[key] - (hello if k == "hello" else bfd)) * 1000)
                    self.last[key] = t
                    self.n += 1

    def take(self):
        r = {k: round(max(v, default=0), 1) for k, v in self.late.items()}
        self.late = {"hello": [], "bfd": []}
        return r


def spare(data):
    """挑一个 /24 当探针:各份全表和更新里都没有,也没有 ROA 覆盖。"""
    tabs = []
    for p in glob.glob(data + "/*.4") + glob.glob(data + "/*.4u"):
        with open(p, "rb") as f:
            tabs.append(f.read())
    with open(data + "/vrp", "rb") as f:
        b = f.read()
    roa, i = set(), 0
    while i < len(b):
        if b[i] == 4:
            roa.add((b[i + 7], int.from_bytes(b[i + 8 : i + 7 + b[i + 6]].ljust(4, b"\0"), "big")))
        i += 7 + b[i + 6]
    for x in range(11 << 24, 60 << 24, 1 << 16):
        k = bytes([24]) + (x >> 8 | 7).to_bytes(3, "big")
        n = x | 7 << 8
        if not any(k in t for t in tabs) and not any((l, n >> 32 - l << 32 - l) in roa for l in range(8, 25)):
            return str(IP(n))
    sys.exit("找不到能当探针的网段")


class Krt(threading.Thread):
    """盯着被测命名空间里的内核路由通知,记探针出现、消失的时刻。"""

    def __init__(self, ns, probe):
        super().__init__(daemon=True)
        self.s = ns.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
        self.s.setsockopt(socket.SOL_SOCKET, 33, 256 << 20)  # SO_RCVBUFFORCE
        self.s.bind((0, 0x40))  # RTMGRP_IPV4_ROUTE
        self.at, self.want = {24: [], 25: []}, socket.inet_aton(probe)

    def run(self):
        while True:
            try:
                b = self.s.recv(1 << 16)
            except OSError:  # 积压太多丢了通知
                continue
            if self.want in b:
                self.at.setdefault(struct.unpack_from("=H", b, 4)[0], []).append(time.time())


def ran(pid):
    """({线程: 在 CPU 上的秒数}, 主动切换次数, 内核态秒数)"""
    ns, n = {}, 0
    for t in glob.glob(f"/proc/{pid}/task/*"):
        try:
            ns[t] = int(open(t + "/schedstat").read().split()[0]) / 1e9
            n += int(re.search(r"\nvoluntary_ctxt_switches:\s+(\d+)", open(t + "/status").read())[1])
        except OSError:
            pass
    f = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
    return ns, n, int(f[12]) / os.sysconf("SC_CLK_TCK")


class Hw:
    """一档里的硬件计数(十亿):内核态指令、用户态与内核态周期。CPU 时间随宿主忙闲能差几倍,指令数不会。"""

    EV = {"instructions:k": "ginst_k", "cycles:u": "gcyc_u", "cycles:k": "gcyc_k"}

    def __init__(self, pid):
        self.p = spawn(["perf", "stat", "-x", ",", "-e", ",".join(self.EV), "-p", str(pid)], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)

    def stop(self):
        self.p.send_signal(signal.SIGINT)
        out = {}
        for l in self.p.communicate()[1].splitlines():
            f = l.split(",")
            if len(f) > 2 and f[2] in self.EV and f[0].isdigit():
                out[self.EV[f[2]]] = round(int(f[0]) / 1e9, 2)
        return out


def rss(pid):
    s = open(f"/proc/{pid}/status").read()
    return {k: round(int(re.search(rf"{k}:\s+(\d+)", s)[1]) / 1024, 1) for k in ("VmRSS", "VmHWM")}


def steal():
    x = [int(v) for v in open("/proc/stat").readline().split()[1:9]]
    return x[7], sum(x)


def kernel(pid):
    """被测命名空间内核表里的条数:v4 按表号,v6 合计。"""
    n, cur = {}, None
    for l in open(f"/proc/{pid}/net/fib_triestat"):
        if not l[0].isspace() and l.rstrip().endswith(":"):
            cur = l.split()[-1].rstrip(":")
        elif "Prefixes:" in l and cur in ("1000", "1001", "1002"):
            n[cur] = int(l.split()[1])
    n["v6"] = int(open(f"/proc/{pid}/net/rt6_stats").read().split()[3], 16)
    return n


def quiet(pid, still=6, limit=900):
    """等到连续 still 秒几乎不占 CPU,返回开始安静的时刻。"""
    t0 = last = time.monotonic()
    c = sum(ran(pid)[0].values())
    while time.monotonic() - last < still:
        if time.monotonic() - t0 > limit:
            sys.exit("一直停不下来")
        time.sleep(0.5)
        n = sum(ran(pid)[0].values())
        if not os.path.exists(f"/proc/{pid}/fd/0") and open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[0] == "Z":
            sys.exit("被测没了(看 --keep 的日志和 memory.events)")
        if n - c > 0.05:
            last = time.monotonic()
        c = n
    return last


def until(what, f, t=120):
    end = time.monotonic() + t
    while not f():
        if time.monotonic() > end:
            sys.exit(f"等不到:{what}")
        time.sleep(0.2)


class Rig:
    """搭好环境、起被测、等全部会话建立。`a` 要有 conf、feed、data、dut、set、dump;`limit` 限每个对端的条数。"""

    def __init__(self, a, pre=(), limit=0, env=()):
        self.a, self.tmp = a, tempfile.mkdtemp(prefix="shape-")
        self.feeds, self.dut = {}, None
        self.log, self.sock = self.tmp + "/dut.log", self.tmp + "/dut.ctl"
        try:
            self.start(pre, limit, env)
        except BaseException:
            self.close()
            raise

    def start(self, pre, limit, env):
        a, tmp = self.a, self.tmp
        with open(a.conf + "/shape.json") as f:
            self.shape = shape = json.load(f)
        self.c = c = Conf(a.conf, tmp + "/conf")
        assert set(shape) <= set(c.bgp), set(shape) - set(c.bgp)
        self.net = net = Net(c, tmp)
        self.roa = Feed(net.d, a.feed, "rtr", "127.0.0.1:3323", a.data + "/vrp")
        for k, s in c.bgp.items():
            o = shape.get(k, {})
            at = f"[{s['ip']}]:{s['port']}" if s["ip"].version == 6 else f"{s['ip']}:{s['port']}"
            nh = [s["ip"] if s["ip"].version == 4 else "192.0.2.1", s["ip"] if s["ip"].version == 6 else "2001:db8::1"]
            if a.dump:
                o = {**o, "keep": 1}
            if limit and o.get("file"):
                o = {**o, "max": min(o.get("max", limit), limit), **({"churn": 1} if o.get("share") else {})}
            opts = [f"{x}={a.data + '/' if x == 'file' else ''}{y}" for x, y in o.items() if x != "share"]
            self.feeds[k] = Feed(net.home[s["ip"]], a.feed, "peer", at, s["asn"], s["af"], *nh, *opts)
        print(json.dumps({"dut": a.dut, "bgp": len(c.bgp), "ospf": len(c.ospf), "roa": self.roa.total, "feed": {k: f.total for k, f in self.feeds.items() if f.total}}), flush=True)
        extra = []
        if a.set:
            with open(tmp + "/limits", "w") as f:
                f.write(a.set.replace(",", "\n"))
            extra = ["--limits", tmp + "/limits"]
        self.dut = spawn([*pre, *net.d.pre, a.dut, "-f", "-c", tmp + "/conf/bird.conf", "-s", self.sock, "-P", tmp + "/dut.pid", *extra],
                         stdout=open(self.log, "w"), stderr=subprocess.STDOUT, env={**os.environ, **dict(env)})
        self.pid = self.dut.pid
        until("控制口", lambda: os.path.exists(self.sock) or self.dut.poll() is not None, 60)
        if self.dut.poll() is not None:
            sys.exit(open(self.log).read()[-3000:])
        self.want = sum(len(o) for o in c.ospf.values())
        try:
            until("OSPF 邻居全部 Full", self.full, 90)
            until("BGP 全部建立", lambda: not self.down(), 150)
        except SystemExit:
            print(ctl(self.sock, "show protocols"), open(self.log).read()[-3000:])
            raise
        quiet(self.pid)
        # 更新从哪些对端来、各占几成
        self.src = [(k, o["share"]) for k, o in shape.items() if o.get("share")]

    def down(self):
        """没建立的 BGP 会话。"""
        t = ctl(self.sock, "show protocols")
        s = {k: re.search(rf"^{k} .*", t, re.M)[0].split(None, 6)[-1].strip() for k in self.c.bgp}
        return {k: v for k, v in s.items() if not v.startswith("Established")}

    def drops(self):
        """至今各类会话掉过几次。看邻居的日志,不看被测的:被测照现网配置跑,没开这些记录。"""
        n = {"ospf": 0, "bfd": 0, "bgp": sum(f.closed for f in self.feeds.values())}
        for i in self.net.near:
            with open(f"{self.tmp}/{i}.log", errors="replace") as f:
                t = f.read()
            n["ospf"] += len(re.findall(r"Neighbor \S+ on \S+ changed state from Full to", t))
            n["bfd"] += len(re.findall(r"Session to \S+ changed state from Up to", t))
        return n

    def prove_drops(self):
        """真断一次,证明 `drops` 数得到;数不到就退出。放在最后做:被测会停几秒到一分钟,再让一个 BGP 对端断开。"""
        was = self.drops()
        more = lambda k: self.drops()[k] - was[k]
        self.dut.send_signal(signal.SIGSTOP)
        try:
            until("停住被测之后数到 OSPF、BFD 掉线", lambda: more("ospf") and more("bfd"), 90)
        finally:
            self.dut.send_signal(signal.SIGCONT)
        until("OSPF 恢复", self.full, 150)
        next(iter(self.feeds.values())).cmd("drop")
        until("断开一个对端之后数到 BGP 掉线", lambda: more("bgp"), 30)
        until("BGP 恢复", lambda: not self.down(), 300)
        return {k: more(k) for k in was}

    def full(self):
        n = sum(len(re.findall(r"\bFull/", ctl(q, f"show ospf neighbors {o}"))) for _, q in self.net.near.values() for o in ("o4", "o6"))
        return n == self.want

    def announce(self):
        for f in self.feeds.values():
            if f.total:
                f.cmd("announce")

    def rate(self, n):
        for k, x in self.src:
            self.feeds[k].cmd(f"rate {round(n * x)}")

    def dump(self, to):
        """路由表、内核、各对端手里的,逐条存下;返回各对端的条数。"""
        subprocess.run([*self.net.d.pre, sys.executable, os.path.join(HERE, "../bestdiff.py"), "dump", self.sock, to], check=True)
        for k, f in self.feeds.items():
            f.cmd(f"dump {to}/to-{k}")
        return {k: int(f.want("dumped", 300)[1]) for k, f in self.feeds.items()}

    def close(self):
        if self.dut:
            self.dut.kill()
            self.dut.wait()
        for f in self.feeds.values():
            f.p.kill()
        keep = getattr(self.a, "keep", "")
        if keep and os.path.exists(self.log):
            shutil.copy(self.log, keep)
        shutil.rmtree(self.tmp, ignore_errors=True)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("conf")
    p.add_argument("feed")
    p.add_argument("data")
    p.add_argument("dut")
    p.add_argument("--rates", default="0,500,2000,5000")
    p.add_argument("--secs", type=float, default=600)
    p.add_argument("--cpus", type=int, default=0)
    p.add_argument("--mem", type=int, default=0)
    p.add_argument("--set", default="")
    p.add_argument("--perf", default="", help="最后一档按函数采样(含内核),写到 <这个前缀>.<程序名>;另数这一档各线程的系统调用")
    p.add_argument("--dump", default="", help="灌完、停稳、重放之前,把结果逐条存到这个目录:路由表与内核(bestdiff.py)、各对端实际收到的内容。两种程序各存一份再比")
    p.add_argument("--keep", default="", help="结束时把被测的日志拷到这里")
    a = p.parse_args()
    pre = []
    if a.cpus:
        cores = sorted(os.sched_getaffinity(0))
        if a.cpus >= len(cores):
            sys.exit("核不够:要给对端和灌表留几个")
        pre = ["taskset", "-c", ",".join(map(str, cores[: a.cpus]))]
        os.sched_setaffinity(0, cores[a.cpus :])  # 之后起的都跟着
    cg = f"/sys/fs/cgroup/shape-{os.getpid()}"
    if a.mem:
        os.mkdir(cg)
        for k, v in (("memory.max", a.mem << 20), ("memory.swap.max", 0)):
            with open(f"{cg}/{k}", "w") as f:
                f.write(str(v))
        # 线程数、内存档位在启动时定,所以一开始就要在组里
        pre = ["sh", "-c", f'echo $$ > {cg}/cgroup.procs; exec "$@"', "sh", *pre]
<<<<<<< HEAD
    r = None
=======
    tmp = tempfile.mkdtemp(prefix="shape-")
    feeds, dut = {}, None
>>>>>>> 3ecd7a9 (整机对照:用一台的真实配置加全量表,逐条比官方与 rbird 的路由、内核、对端实收与命令输出)
    try:
        r = Rig(a, pre)
        net, c, feeds, pid, sock, log, src = r.net, r.c, r.feeds, r.pid, r.sock, r.log, r.src
        probe = spare(a.data)
        krt = Krt(net.d, probe)
        krt.start()
<<<<<<< HEAD
=======
        dut = spawn([*pre, *net.d.pre, a.dut, "-f", "-c", tmp + "/conf/bird.conf", "-s", sock, "-P", tmp + "/dut.pid", *extra], stdout=open(log, "w"), stderr=subprocess.STDOUT)
        pid = dut.pid
        until("控制口", lambda: os.path.exists(sock) or dut.poll() is not None, 60)
        if dut.poll() is not None:
            sys.exit(open(log).read()[-3000:])
        state = lambda: {k: re.search(rf"^{k} .*", ctl(sock, "show protocols"), re.M)[0].split(None, 6)[-1].strip() for k in c.bgp}
        full_n = lambda: sum(len(re.findall(r"\bFull/", ctl(q, f"show ospf neighbors {o}"))) for _, q in net.near.values() for o in ("o4", "o6"))
        want = sum(len(o) for o in c.ospf.values())
        try:
            until("OSPF 邻居全部 Full", lambda: full_n() == want, 90)
            until("BGP 全部建立", lambda: all(v.startswith("Established") for v in state().values()), 150)
        except SystemExit:
            print(ctl(sock, "show protocols"), open(log).read()[-3000:])
            raise
        quiet(pid)
>>>>>>> 3ecd7a9 (整机对照:用一台的真实配置加全量表,逐条比官方与 rbird 的路由、内核、对端实收与命令输出)
        sn = Sniff(net)
        sn.start()
        count = full.Count(pid)
        before, i0, t0 = sum(ran(pid)[0].values()), count.now(), time.monotonic()
        r.announce()
        took = quiet(pid) - t0
        if a.mem:
            grab = lambda k: open(f"{cg}/{k}").read().split("\n")
            print(json.dumps({"mem_max": a.mem, "peak": int(grab("memory.peak")[0]) >> 20, "events": grab("memory.events")[:-1], "log": [x for x in open(log).read().split("\n") if re.search("overload|pressure|memory", x, re.I)][-20:]}, ensure_ascii=False), flush=True)
        time.sleep(1)
        got = {k: f.count()[1] for k, f in feeds.items()}
        print(json.dumps({"load_s": round(took, 1), "cpu_s": round(sum(ran(pid)[0].values()) - before, 1), "ginst": count.since(i0, count.now())[0], **rss(pid), **{k + "_ms": v for k, v in sn.take().items()},
                          "kernel": kernel(pid), "sent_to": got, "routes": ctl(sock, "show route count").strip().splitlines()}, ensure_ascii=False), flush=True)
        if a.dump:
            print(json.dumps({"dump": r.dump(a.dump)}), flush=True)
            quiet(pid)
        first = next(k for k, _ in src if c.bgp[k]["af"] == "4")
        idle = None  # 空闲时每秒多少十亿条指令(用户态, 内核态),由 0 那一档量出
        for rate in map(int, a.rates.split(",")):
            r.rate(rate)
            time.sleep(3)
            perf = None
            if a.perf and rate == int(a.rates.split(",")[-1]):
                out = f"{a.perf}.{os.path.basename(a.dut)}"
                perf = spawn(["perf", "record", "-q", "-F", "997", "-g", "-p", str(pid), "-o", out])
                calls = spawn(["perf", "trace", "-s", "-p", str(pid), "-o", out + ".calls"])
                time.sleep(1)
            sn.take()
            sent = lambda: sum(feeds[k].count()[2] for k, _ in src)
            d0, st0, k0, i0, (c0, w0, y0), t0 = r.drops(), steal(), sent(), count.now(), ran(pid), time.monotonic()
            late, lost, hw = [], 0, Hw(pid)
            while time.monotonic() - t0 < a.secs:
                time.sleep(0.9)
                if not rate:
                    continue  # 全静止:探针也不发
                feeds[first].cmd(f"probe {probe}")
                _, on, at = feeds[first].want("probe")
                q = krt.at[24 if on == "1" else 25]
                end = time.monotonic() + 5
                while not (q and q[-1] >= float(at)) and time.monotonic() < end:
                    time.sleep(0.01)
                if q and q[-1] >= float(at):
                    late.append(next(x for x in q if x >= float(at)) * 1000 - float(at) * 1000)
                else:
                    lost += 1
            (c1, w1, y1), secs = ran(pid), time.monotonic() - t0
            hw = hw.stop()
            i1, k1, st1 = count.now(), sent(), steal()
            if perf:
                perf.send_signal(2)
                perf.wait()
                calls.send_signal(2)
                calls.wait()
            use = sorted((v - c0.get(t, 0) for t, v in c1.items()), reverse=True)
            total, by = count.since(i0, i1)
            late.sort()
            pc = lambda v: round(v / secs * 100, 2)
            if not rate:
                idle = total / secs, hw.get("ginst_k", 0) / secs
            net = {}
            if idle and k1 > k0:
                net = {"kinst_net": round((total - idle[0] * secs) * 1e6 / (k1 - k0), 1), "kinst_k_net": round((hw.get("ginst_k", 0) - idle[1] * secs) * 1e6 / (k1 - k0), 1)}
            print(json.dumps({"rate": rate, "real": round((k1 - k0) / secs), "secs": round(secs), "cpu%": pc(sum(use)), "sys%": pc(y1 - y0), "busy%": pc(use[0]),
                              "ginst": total, "kinst": round(total * 1e6 / (k1 - k0), 1) if k1 > k0 else None, **net, **hw, "by": by, "wake/s": round((w1 - w0) / secs, 1), **rss(pid),
                              "krt_ms": [round(late[int(len(late) * x)], 1) for x in (0.5, 0.99)] + [round(late[-1], 1)] if late else None, "krt_lost": lost,
                              **{k + "_ms": v for k, v in sn.take().items()}, "drops": {k: v - d0[k] for k, v in r.drops().items()}, "steal%": round(100 * (st1[0] - st0[0]) / (st1[1] - st0[1]), 2)}), flush=True)
        r.rate(0)
        quiet(pid)
        bad, full_ok = r.down(), r.full()
        print(json.dumps({"end": kernel(pid), "ospf_full": full_ok, "bgp_down": bad}), flush=True)
        if bad or not full_ok:
            print(open(log).read()[-3000:])
            sys.exit(1)
        print(json.dumps({"drops_proved": r.prove_drops()}), flush=True)
    finally:
<<<<<<< HEAD
        if r:
            r.close()
=======
        if dut:
            dut.kill()
            dut.wait()
        for f in feeds.values():
            f.p.kill()
        if a.keep and os.path.exists(tmp + "/dut.log"):
            shutil.copy(tmp + "/dut.log", a.keep)
        shutil.rmtree(tmp, ignore_errors=True)
>>>>>>> 3ecd7a9 (整机对照:用一台的真实配置加全量表,逐条比官方与 rbird 的路由、内核、对端实收与命令输出)
        for _ in range(50 if a.mem else 0):
            try:
                os.rmdir(cg)
                break
            except OSError:
                time.sleep(0.1)


if __name__ == "__main__":
    main()
