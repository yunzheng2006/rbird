"""互通实验的公共部分:网络命名空间、链路、两种守护进程的启停与查询。

要在有 CAP_NET_ADMIN / CAP_NET_RAW / CAP_SYS_ADMIN 的独立网络命名空间里跑。
每条链路是主命名空间里的一个网桥,各节点用 veth 接上去;"静默切断"是把网桥端口设为不转发,
两头都看不到断链。只用内核自带或已加载的功能(bridge、veth),不会触发加载模块。
"""
import atexit, ctypes, os, re, shutil, signal, socket, subprocess, sys, tempfile, time

sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../../../compat/harness"))
import guard

guard.isolate()  # 下面直接在当前命名空间里建网卡:先换进新的,不是专用实验机就退出

IGPD = os.environ.get("IGPD", "igpd")
BIRD = os.environ.get("BIRD", "bird")
# 完整的守护进程(节点种类 "full"),命令行与控制口同 bird
RBIRD = os.environ.get("RBIRD", "rbird")
DIR = tempfile.mkdtemp(prefix="igp-lab-")
atexit.register(shutil.rmtree, DIR, ignore_errors=True)


def spawn(c, **kw):
    """起一个随本脚本一起结束的子进程:脚本被强杀也不留残余。"""
    PR_SET_PDEATHSIG = 1
    libc = ctypes.CDLL(None)
    return subprocess.Popen(c, preexec_fn=lambda: libc.prctl(PR_SET_PDEATHSIG, signal.SIGKILL), **kw)


def sh(c, check=True):
    r = subprocess.run(c, shell=True, capture_output=True, text=True)
    if check and r.returncode:
        raise SystemExit(f"{c}\n{r.stdout}{r.stderr}")
    return r.stdout


class Node:
    def __init__(self, lab, i, kind):
        self.lab, self.i, self.kind = lab, i, kind
        self.ns = spawn(["unshare", "-n", "sleep", "100000"])
        for _ in range(200):
            a, b = (os.readlink(f"/proc/{p}/ns/net") for p in ("self", self.ns.pid))
            if a != b:
                break
            time.sleep(0.01)
        self.d = f"{DIR}/n{i}"
        os.makedirs(self.d, exist_ok=True)
        self.sock = f"{self.d}/ctl"
        self.p = None
        self.links = {}
        self.exports = {}
        self.ip("link set lo up")
        for v, a, l in ((4, f"192.0.2.{i}", 32), (6, f"2001:db8:ffff::{i:x}", 128)):
            self.ip(f"addr add {a}/{l} dev lo" + (" nodad" if v == 6 else ""))

    def run(self, c, check=True):
        return sh(f"nsenter -t {self.ns.pid} -n {c}", check)

    def ip(self, c, check=True):
        return self.run("ip " + c, check)

    def start(self, conf):
        open(f"{self.d}/conf", "w").write(conf)
        for f in (self.sock,):
            if os.path.exists(f):
                os.unlink(f)
        c = [BIRD, "-f", "-c", f"{self.d}/conf", "-s", self.sock, "-P", f"{self.d}/pid"]
        if self.kind == "full":
            c[0] = RBIRD
        if self.kind == "rbird":
            c = [IGPD, f"{self.d}/conf", self.sock]
        log = open(f"{self.d}/log", "a")
        pre = self.lab.prefix(self)
        self.p = spawn(
            ["nsenter", "-t", str(self.ns.pid), "-n"] + pre + c, stdout=log, stderr=log)
        for _ in range(300):
            if os.path.exists(self.sock):
                break
            if self.p.poll() is not None:
                raise SystemExit(f"n{self.i} 起不来:\n" + open(f"{self.d}/log").read()[-3000:])
            time.sleep(0.01)
        for (inst, net), m in self.exports.items():
            self.export(inst, net, m)

    def stop(self, hard=False):
        if not hard:
            self.cmd("down")
        else:
            self.p.kill()
        self.p.wait(10)

    def configure(self, conf):
        open(f"{self.d}/conf", "w").write(conf)
        return self.cmd("configure")

    def cmd(self, c, timeout=10):
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(timeout)
        s.connect(self.sock)
        out = b""
        if self.kind == "rbird":
            s.sendall(c.encode() + b"\n")
            while True:
                b = s.recv(65536)
                if not b:
                    return out.decode()
                out += b
        f = s.makefile("r")
        f.readline()
        s.sendall(c.encode() + b"\n")
        lines, code = [], ""
        for l in f:
            l = l.rstrip("\n")
            if re.match(r"\d{4}[ -]", l):
                code, end, l = l[:4], l[4] == " ", l[5:]
                if not (end and l == ""):
                    lines.append(l)
                if end:
                    return "\n".join(lines) + "\n"
            else:
                lines.append(l[1:])
        return "\n".join(lines) + "\n"

    def export(self, inst, net, m):
        """rbird 的小守护进程不跑过滤器和静态协议,用命令引入同样的路由。"""
        self.exports[(inst, net)] = m
        if self.kind == "rbird":
            self.cmd(f"export {inst} {net} {'' if m is None else m}")

    def routes(self):
        """{(实例, 网段): (说明, [下一跳])},两种守护进程写成同样的样子。"""
        r = {}
        if self.kind == "rbird":
            for inst in self.lab.insts:
                for l in self.cmd(f"routes {inst}").splitlines():
                    a, rest = l.split(" ", 1)
                    info, gw, dev, w = rest.strip().rsplit(" ", 3)
                    r.setdefault((inst, a), (info, []))[1].append((gw, dev, w))
        else:
            for inst in self.lab.insts:
                key = None
                for l in self.cmd(f"show route protocol {inst}").splitlines():
                    m = re.match(r"(\S*)\s+unicast \[(\S+) [^\]]*\]( \*)? (.*)", l)
                    if m:
                        if m[1]:
                            net = m[1]
                        key = (inst, net)
                        r[key] = (m[4], [])
                        continue
                    m = re.match(r"\t(?:via (\S+) on|dev) (\S+)(?: weight (\d+))?", l)
                    if m and key:
                        r[key][1].append((m[1] or "-", m[2], m[3] or "1"))
        # 只有一个下一跳时 bird 不显示权重
        one = lambda n: [(a, b, "1") for a, b, _ in n] if len(n) == 1 else sorted(n)
        return {k: (i, one(n)) for k, (i, n) in r.items()}


class Lab:
    def __init__(self, kinds, insts, prefix=lambda n: []):
        self.insts, self.prefix = insts, prefix
        shutil.rmtree(DIR, ignore_errors=True)
        os.makedirs(DIR)
        self.n = {i + 1: Node(self, i + 1, k) for i, k in enumerate(kinds)}
        self.nl = 0

    def link(self, ends, mtu=1500):
        """ends:节点编号。返回链路号;节点里的接口叫 l<链路号>。"""
        self.nl += 1
        l = self.nl
        sh(f"ip link add br{l} type bridge mcast_snooping 0; ip link set br{l} up")
        for i in ends:
            n, p = self.n[i], f"p{l}n{i}"
            sh(f"ip link add {p} mtu {mtu} type veth peer name l{l} mtu {mtu} netns {n.ns.pid}")
            sh(f"ip link set {p} master br{l} up; ip link set {p} addrgenmode none")
            n.ip(f"link set l{l} addrgenmode none")
            n.ip(f"addr add 10.0.{l}.{i}/24 brd + dev l{l}")
            n.ip(f"addr add 2001:db8:{l:x}::{i:x}/64 dev l{l} nodad")
            n.ip(f"addr add fe80::{l:x}:{i:x}/64 dev l{l} nodad")
            n.ip(f"link set l{l} up")
            n.links[l] = ends
        return l

    def silent(self, l, on):
        """静默切断 / 恢复整条链路。"""
        for i in self.n:
            if l in self.n[i].links:
                sh(f"bridge link set dev p{l}n{i} state {3 if on else 0}")

    def close(self):
        for n in self.n.values():
            if n.p and n.p.poll() is None:
                n.p.kill()
            for l in n.links:
                sh(f"ip link del p{l}n{n.i}", False)
            n.ns.kill()
            n.ns.wait()
        for l in range(1, self.nl + 1):
            sh(f"ip link del br{l}", False)
        time.sleep(0.2)


def wait(f, secs, step=0.1):
    """等到 f() 为真,返回用了多久;超时返回 None。"""
    t = time.monotonic()
    while time.monotonic() - t < secs:
        if f():
            return time.monotonic() - t
        time.sleep(step)
    return None


def fulls(n):
    return n.cmd("show ospf neighbors").count("Full/")
