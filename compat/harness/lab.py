"""对拍用的小型实验网:每个节点一个网络命名空间,里面跑官方 bird 或 rbird。

只用标准库。以 root 在专用的虚拟机里跑。不要在有别的路由程序的机器上跑:命名空间隔离不了内核改路由用的锁。
"""
import json
import os
import re
import shutil
import signal as sig
import socket
import subprocess
import tempfile
import time

import guard
import norm

BIRD = os.environ.get("BIRD", "/usr/local/sbin/bird")
BIRDC = os.environ.get("BIRDC", "/usr/local/sbin/birdc")
BIRDCL = os.environ.get("BIRDCL", "/usr/local/sbin/birdcl")


def rbird_path():
    p = os.environ.get("RBIRD")
    if p:
        return p
    d = os.environ.get("CARGO_TARGET_DIR", "target")
    # 取较新的那个:只编译了调试版时,目录里可能留着很旧的正式版
    have = [p for k in ("release", "debug") if os.path.exists(p := f"{d}/{k}/rbird")]
    if have:
        return max(have, key=os.path.getmtime)
    raise SystemExit("找不到 rbird,先编译或设置 RBIRD=")


def die_with_parent():
    """进程池的子进程用:主进程被强杀时跟着退出,节点随之清场。"""
    import ctypes

    ctypes.CDLL(None, use_errno=True).prctl(1, sig.SIGKILL, 0, 0, 0)  # PR_SET_PDEATHSIG


class Fail(Exception):
    pass


class Timeout(Fail):
    """等待的条件没有出现。其余 `Fail` 都是环境或用例本身的问题。"""


class Short(Fail):
    """要检查的东西不够数:往下判只会是空过,不管两边一不一样都不算过。"""


def oom_report(path, since):
    """限内存的用例收尾时调:本组的 memory.events,连同内核记下的 OOM(谁触发、上限、匿名内存、套接字、slab 各多少)。
    `since` 是用例开始的时间戳;内核里 anon、sock、slab 按字节记,这里都换成 MB。
    每次杀进程各一条,带进程号和时刻。杀得太密时内核不再逐次写用量,那几条只有"杀了、进程号、时刻",不能拿前一条的用量当它的。"""
    out = {}
    try:
        with open(f"{path}/memory.events") as f:
            out["memory.events"] = {k: int(v) for k, v in (x.split() for x in f)}
    except OSError as e:
        out["memory.events"] = str(e)
    r = subprocess.run(["journalctl", "-k", "-o", "short-unix", "--no-pager", "--since", f"@{int(since) - 1}"], capture_output=True, text=True)
    if r.returncode:
        out["内核日志"] = "取不到:" + r.stderr.strip()[:200]
        return out
    kills, cur, mine = [], {}, False
    for x in r.stdout.splitlines():
        if not (m := re.match(r"([\d.]+) \S+ kernel: (.*)", x)):
            continue
        at, x = float(m[1]), m[2]
        if m := re.match(r"(.+) invoked oom-killer", x):
            cur, mine = {"谁触发": m[1]}, False
        elif m := re.match(r"memory: usage (\d+)kB, limit (\d+)kB", x):
            cur["用量 MB"], cur["上限 MB"] = (round(int(v) * 1024 / 1e6, 1) for v in m.groups())
        elif x.startswith("Memory cgroup stats for "):
            mine = os.path.basename(path) in x
            if mine:
                kills.append(cur)
        elif mine and (m := re.match(r"(anon|file|kernel|sock|slab|pagetables|kernel_stack) (\d+)$", x)):
            cur[m[1] + " MB"] = round(int(m[2]) / 1e6, 1)
        elif m := re.search(r"Killed process (\d+) \((.+?)\)", x):
            if mine and "杀了" in cur:
                # 没有新的用量记录:另记一条
                cur = {}
                kills.append(cur)
            if mine:
                cur.update({"杀了": m[2], "进程号": int(m[1]), "时刻": at})
    out["OOM"] = kills
    return out


def wait_until(what, f, timeout=20, step=0.05):
    """反复调 f,直到返回真值;超时报错并带上最后一次的结果。"""
    end = time.monotonic() + timeout
    while True:
        r = f()
        if r:
            return r
        if time.monotonic() > end:
            raise Timeout(f"等不到:{what}")
        time.sleep(step)


class Reply(list):
    """一次命令的应答:[(编号, 文字)]。"""

    @property
    def text(self):
        return "\n".join(t for _, t in self)

    @property
    def raw(self):
        return "\n".join(f"{c:04d} {t}" for c, t in self)

    @property
    def code(self):
        return self[-1][0] if self else None


class Ctl:
    """直接说控制口协议。birdc 会丢掉应答编号,对拍要看原始内容。"""

    def __init__(self, path):
        self.s = socket.socket(socket.AF_UNIX)
        self.s.settimeout(30)
        self.s.connect(path)
        self.buf = b""
        self.hello = self.read()

    def line(self):
        while b"\n" not in self.buf:
            d = self.s.recv(65536)
            if not d:
                raise Fail("控制口被关闭")
            self.buf += d
        line, self.buf = self.buf.split(b"\n", 1)
        return line.decode(errors="replace")

    def read(self):
        """读到最后一行(编号后面是空格)。`+` 开头的异步消息记为编号 10000。"""
        r, code = Reply(), 0
        while True:
            ln = self.line()
            if ln.startswith("+"):
                r.append((10000, ln[1:]))
            elif ln.startswith(" "):
                r.append((code, ln[1:]))
            else:
                m = re.match(r"(\d{4})([ -])(.*)$", ln)
                if not m:
                    raise Fail(f"应答格式不对:{ln!r}")
                code = int(m[1])
                r.append((code, m[3]))
                if m[2] == " ":
                    return r

    def send(self, cmd):
        self.s.sendall(cmd.encode() + b"\n")

    def __call__(self, cmd):
        self.send(cmd)
        return self.read()

    def close(self):
        self.s.close()


class Node:
    def __init__(self, lab, name):
        self.lab, self.name = lab, name
        self.dir = os.path.join(lab.dir, name)
        os.makedirs(self.dir)
        self.daemons = []
        helper = os.path.join(os.path.dirname(os.path.abspath(__file__)), "node.py")
        self.p = subprocess.Popen(
            ["unshare", "-n", "-m", "-u", "python3", "-B", helper, f"{self.dir}/node.sock"],
            stdin=subprocess.PIPE,  # 关掉它(包括本进程意外退出)节点就自己清场
            start_new_session=True,  # 超时按进程组发的信号不要先打死它,否则没有人清场
        )

        def up():
            if self.p.poll() is not None:
                raise Fail(f"节点 {name} 没起来")
            return os.path.exists(f"{self.dir}/node.sock")

        wait_until(f"节点 {name}", up)
        # 每个节点有自己的 /run 和主机名:默认控制口、syslog、PID 文件都能按真实路径测
        self.sh(["mount", "-t", "tmpfs", "tmpfs", "/run"])
        self.sh(["mkdir", "-p", "/run/bird", "/run/systemd/journal"])
        self.sh(["hostname", name])
        self.ip("link set lo up")

    def ask(self, **q):
        with socket.socket(socket.AF_UNIX) as c:
            c.settimeout(q.get("timeout", 30) + 5)
            wait_until("节点应答", lambda: c.connect_ex(f"{self.dir}/node.sock") == 0)
            with c.makefile("rw") as f:
                f.write(json.dumps(q) + "\n")
                f.flush()
                r = json.loads(f.readline())
        if "error" in r:
            raise Fail(f"{self.name}: {q}: {r['error']}")
        return r

    def run(self, argv, timeout=30, cwd="/"):
        """在节点里执行,返回 {rc, out, err}。"""
        return self.ask(op="run", argv=argv, timeout=timeout, cwd=cwd)

    def path(self, p):
        """节点里的路径,换成从外面能打开的。"""
        return f"/proc/{self.p.pid}/root{p}"

    def sh(self, argv, check=True, timeout=30):
        r = self.run(argv, timeout)
        if check and r["rc"]:
            raise Fail(f"{self.name}: {' '.join(argv)}: {r['rc']}\n{r['out']}{r['err']}")
        return r["out"]

    def ip(self, args, **kw):
        return self.sh(["ip", *args.split()], **kw)

    def sysctl(self, key, val):
        self.sh(["sh", "-c", f"echo {val} > /proc/sys/{key.replace('.', '/')}"])

    def dummy(self, name, *addrs):
        self.ip(f"link add {name} type dummy")
        self.up(name, *addrs)

    def up(self, name, *addrs):
        self.sysctl(f"net.ipv6.conf.{name}.accept_dad", 0)
        for a in addrs:
            self.ip(f"addr add {a} dev {name}" + (" nodad" if ":" in a else ""))
        self.ip(f"link set {name} up")

    def routes(self, table="main", proto="bird"):
        """内核路由表,规整成可比较的行。接口按名字,次序按前缀。"""
        out = []
        for af in ("-4", "-6"):
            j = self.sh(
                ["ip", af, "-j", "-d", "route", "show", "table", str(table), "proto", proto],
                check=False,
            )
            for r in json.loads(j or "[]"):
                r.pop("pref", None)
                hops = r.pop("nexthops", None)
                if hops:
                    hops = sorted(json.dumps(h, sort_keys=True) for h in hops)
                    r["nexthops"] = hops
                out.append(json.dumps(r, sort_keys=True))
        return "\n".join(sorted(out))

    def daemon(self, impl, conf, name="bird", args=(), files=None, start=True, unit=False):
        """unit=True:像主服务那样启动(默认控制口、`-P`、转后台),否则 `-f -s`。"""
        d = Daemon(self, impl, conf, name, list(args), files or {}, unit)
        self.daemons.append(d)
        if start:
            d.start()
        return d


class Daemon:
    def __init__(self, node, impl, conf, name, args, files, unit):
        self.node, self.impl, self.args = node, impl, args
        self.dir = os.path.join(node.dir, name)
        os.makedirs(self.dir)
        self.conf_path = f"{self.dir}/bird.conf"
        self.unit = unit
        self.sock = "/run/bird/bird.ctl" if unit else f"{self.dir}/bird.ctl"
        self.pid_file = "/run/bird/bird.pid"
        self.log_path = f"{self.dir}/log"
        for f, text in files.items():
            os.makedirs(os.path.dirname(f"{self.dir}/{f}"), exist_ok=True)
            self.write(text, f)
        self.write(conf)
        if impl == "rbird" and "rbird.limits" not in files:
            # 默认的存档目录在 /var/lib 下,沙箱里写不了
            self.write(f"state-dir = {self.dir}/state\n", "rbird.limits")
        self.spawned = None

    def write(self, text, name="bird.conf"):
        if name == "rbird.limits":
            # RBIRD_LIMITS="键 = 值; …":整套用例换一种设置跑。用例自己写了的键不动
            for x in filter(None, map(str.strip, os.environ.get("RBIRD_LIMITS", "").split(";"))):
                if not re.search(rf"^{re.escape(x.split('=')[0].strip())}\s*=", text, re.M):
                    text = text.rstrip("\n") + f"\n{x}\n"
        with open(f"{self.dir}/{name}", "w") as f:
            f.write(text)

    @property
    def bin(self):
        return BIRD if self.impl == "bird" else rbird_path()

    def start(self, wait=True):
        how = ["-P", self.pid_file] if self.unit else ["-f", "-s", self.sock]
        argv = [os.path.abspath(self.bin), "-c", self.conf_path, *how, *self.args]
        self.spawned = self.node.ask(
            op="spawn", argv=argv, cwd=self.dir, output=f"{self.dir}/stderr"
        )["pid"]
        if self.unit:
            wait_until("转入后台", lambda: self.rc() is not None, 30)
            if self.rc():
                raise Fail(f"{self.impl} 退出 {self.rc()}:{self.stderr()}")
        if wait:
            wait_until(f"{self.impl} 启动", self.ready, timeout=15)

    def rc(self):
        """直接起的那个进程的退出码;还在跑返回 None。"""
        return self.node.ask(op="poll", pid=self.spawned)["rc"]

    def ready(self):
        if not self.unit and self.rc() is not None:
            raise Fail(f"{self.impl} 退出 {self.rc()}:{self.stderr()}")
        try:
            self.ctl().close()
            return True
        except OSError:
            return False

    def stderr(self):
        with open(f"{self.dir}/stderr") as f:
            return f.read()

    def log(self):
        with open(self.log_path, errors="replace") as f:  # 官方的日志里可能有乱字节
            return norm.own(f.read())

    def __call__(self, cmd):
        """在一个新的控制口连接里执行一条命令。"""
        c = self.ctl()
        try:
            return c(cmd)
        finally:
            c.close()

    def ctl(self):
        return Ctl(self.node.path(self.sock))

    def birdc(self, *args, bin=None):
        """用官方客户端执行,返回 (退出码, 输出)。"""
        where = [] if self.unit else ["-s", self.sock]
        r = self.node.run([bin or BIRDC, *where, *args], timeout=60)
        return r["rc"], r["out"] + r["err"]

    def wait_proto(self, name, info="Established", timeout=30):
        wait_until(
            f"{self.node.name} 的 {name} 到 {info}",
            lambda: info in self(f"show protocols {name}").text,
            timeout,
        )

    def wait_route(self, query, present=True, timeout=20):
        wait_until(
            f"{self.node.name} {'有' if present else '没有'} {query}",
            lambda: (self(f"show route {query}").code != 8001) == present,
            timeout,
        )

    def pid(self):
        """守护进程本身的进程号;没在跑返回 None。"""
        if self.unit:
            try:
                with open(self.node.path(self.pid_file)) as f:
                    pid = int(f.read())
                os.kill(pid, 0)
                return pid
            except (OSError, ValueError):
                return None
        return self.spawned if self.spawned and self.rc() is None else None

    def rss_kb(self):
        with open(f"/proc/{self.pid()}/status") as f:
            return int(re.search(r"VmRSS:\s+(\d+)", f.read())[1])

    def cpu_seconds(self):
        with open(f"/proc/{self.pid()}/stat") as f:
            w = f.read().rsplit(")", 1)[1].split()
        return (int(w[11]) + int(w[12])) / os.sysconf("SC_CLK_TCK")

    def signal(self, s):
        os.kill(self.pid(), s)

    def stop(self, signum=sig.SIGTERM, timeout=15):
        """发信号并等它退出,返回退出码(转后台的取不到,返回 0)。"""
        pid = self.pid()
        if pid:
            os.kill(pid, signum)
            end = time.monotonic() + timeout
            while self.pid():
                if time.monotonic() > end:
                    os.kill(pid, sig.SIGKILL)
                    raise Fail(f"{self.impl} 收到信号后 {timeout} 秒没退出")
                time.sleep(0.02)
        return self.rc() if self.spawned else None

    def kill(self):
        pid = self.pid()
        if pid:
            os.kill(pid, sig.SIGKILL)


class Lab:
    def __init__(self):
        guard.need_lab()
        # 控制口路径最长 107 字节,目录要短
        self.dir = tempfile.mkdtemp(prefix="cl-", dir="/tmp")
        self.nodes = {}
        self.links = 0

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close(keep=exc[0] is not None and os.environ.get("KEEP"))

    def node(self, name):
        n = self.nodes[name] = Node(self, name)
        return n

    def link(self, a, b, an, bn, a_addrs=(), b_addrs=()):
        """两个节点之间拉一对 veth。"""
        # MAC 写死:否则每次的 IPv6 本地链路地址都不同
        self.links += 1
        mac = "02:00:00:00:%02x:%02x"
        ma, mb = mac % (self.links, 1), mac % (self.links, 2)
        a.ip(
            f"link add {an} address {ma} type veth"
            f" peer name {bn} address {mb} netns {b.p.pid}"
        )
        a.up(an, *a_addrs)
        b.up(bn, *b_addrs)

    def close(self, keep=False):
        for n in self.nodes.values():
            for d in n.daemons:
                d.kill()
        # 都停完了再关节点:节点退出时会删整个目录,包括别的节点的套接字
        for n in self.nodes.values():
            if keep:
                n.p.stdin.write(b"keep")
            n.p.stdin.close()
        for n in self.nodes.values():
            n.p.wait()
        if keep:
            print(f"现场保留在 {self.dir}")
        else:
            shutil.rmtree(self.dir, ignore_errors=True)
