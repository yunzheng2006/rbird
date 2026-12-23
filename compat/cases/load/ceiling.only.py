"""内存真到上限:只许两种结局——路由一条不缺,或者被杀;不许活着却悄悄缺路由。只跑 rbird。

进程从启动起就关在限额的 cgroup 里,不许换页。对端一批一批加路由(每条属性都不同,专吃内存),
每批停稳后逐前缀比路由表和内核;直到装不下被杀。被杀时内核路由原样留着,放宽上限重启后一条不缺。
"""
import os
import re
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

COVERS = ["OVL-029"]
MIB = int(os.environ.get("MIB", "48"))
STEP = 5000
CONF = head() + """protocol bgp up { local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; passive; hold time 240; ipv4 { import all; export none; }; }
protocol kernel k4 { kernel table 3100; scan time 20; ipv4 { export all; }; }
"""
# 标准输入一行一个数:发到第几条为止;发完回一行。断了就重连,从头发
FEED = r'''
import os, select, socket, struct, sys, time
msg = lambda t, b=b"": b"\xff" * 16 + struct.pack("!HB", 19 + len(b), t) + b
def ann(k):
    c = b"".join(struct.pack("!HH", k >> 8 & 65535, (k & 255) << 8 | i) for i in range(50))
    a = b"\x40\x01\x01\0" + b"\x40\x02\x06\x02\x01" + struct.pack("!I", 64501) + b"\x40\x03\x04\xc0\0\2\2" + b"\xc0\x08" + bytes([len(c)]) + c
    return msg(2, struct.pack("!HH", 0, len(a)) + a + struct.pack("!BI", 24, (20 << 24) + (k << 8))[:4])
def connect():
    while 1:
        try:
            s = socket.create_connection(("192.0.2.1", 179), 5, ("192.0.2.2", 0))
            s.sendall(msg(1, struct.pack("!BHH", 4, 64501, 240) + socket.inet_aton("192.0.2.2") + b"\x0e\x02\x0c\x01\x04\0\x01\0\x01\x41\x04" + struct.pack("!I", 64501)) + msg(4))
            b = b""
            while b.count(b"\xff" * 16) < 2:
                x = s.recv(4096)
                if not x: raise OSError
                b += x
            s.setblocking(False)
            return s
        except OSError:
            time.sleep(0.5)
want = sent = 0; out = b""; s = None; told = True; ka = 0; os.set_blocking(0, False); inp = b""
while 1:
    if s is None:
        s, sent, out = connect(), 0, b""
    while sent < want and len(out) < 1 << 20:
        out += ann(sent); sent += 1
    if time.monotonic() - ka > 20 and not out:
        out += msg(4); ka = time.monotonic()
    r, w, _ = select.select([0, s], [s] if out else [], [], 1)
    try:
        if s in r and not s.recv(65536): raise OSError
        if w: out = out[s.send(out):]
    except BlockingIOError: pass
    except OSError: s = None; continue
    if 0 in r:
        x = os.read(0, 4096)
        if not x: sys.exit()
        inp += x
        while b"\n" in inp:
            l, inp = inp.split(b"\n", 1); want, told = int(l), False
    if not told and sent == want and not out:
        print("sent", flush=True); told = True
'''


def run(t):
    import importlib.util

    import lab

    sp = importlib.util.spec_from_file_location("oomcase", os.path.join(os.path.dirname(os.path.abspath(__file__)), "oom.case.py"))
    oom = importlib.util.module_from_spec(sp)
    sp.loader.exec_module(oom)
    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/24"], ["192.0.2.2/24"])
    name = lambda k: f"{20 + (k >> 16)}.{k >> 8 & 255}.{k & 255}.0/24"
    kern = lambda: {x.split()[0] for x in a.sh(["ip", "-4", "route", "show", "table", "3100"], check=False, timeout=60).split("\n") if x}
    rib = lambda d: set(re.findall(r"^(?:\d{4}.)?(\S+/24) ", d("show route").raw, re.M))
    g = oom.Group("ceiling")
    try:
        g.put("memory.max", str(MIB << 20))
        d = g.start(a, lambda: t.dut(a, CONF))
        f = subprocess.Popen(["nsenter", "-t", str(b.p.pid), "-n", "python3", "-c", FEED], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

        def feed(n):
            f.stdin.write(f"{n}\n")
            f.stdin.flush()

        pid, n, full = d.pid(), 0, 0
        while oom.alive(pid):
            n += STEP
            assert n <= 400000, "加到四十万条还没到上限,这个用例没测到东西"
            feed(n)
            want, end, why = {name(k) for k in range(n)}, time.monotonic() + 120, ""
            while oom.alive(pid):
                try:
                    x = rib(d)
                    y = kern()
                    if x == want and y == want:
                        full = n
                        break
                    why = f"路由表 {len(x)}、内核 {len(y)},应为 {n}"
                except (OSError, lab.Fail) as e:
                    why = repr(e)
                assert time.monotonic() < end, f"没被杀,却缺路由:{why};{d('show status load').text}"
                time.sleep(0.5)
        assert g.kills() > 0, f"不是被 OOM 杀的:{d.stderr()[-500:]}"
        had = kern()
        lost = {name(k) for k in range(full)} - had
        assert full and not lost, f"被杀后内核少了 {len(lost)} 条,之前 {full} 条都写好了"
        time.sleep(5)
        assert kern() == had, "被杀之后内核路由还在变"
        print(f"上限 {MIB} MiB:{full} 条时一条不缺,加到 {n} 条时被杀;内核留着 {len(had)} 条")
        g.put("memory.max", "max")
        path = f"{a.dir}/mon"
        w = a.ask(op="spawn", argv=["ip", "-4", "-rcvbuf", str(64 << 20), "monitor", "route"], cwd="/", output=path)["pid"]
        time.sleep(0.5)
        g.start(a, d.start)
        want = {name(k) for k in range(n)}
        lab.wait_until("重启后补齐", lambda: rib(d) == want and kern() == want, 120, 1)
        time.sleep(1)
        os.kill(w, 9)
        with open(path) as fh:
            gone = {x.split()[1] for x in fh if x.startswith("Deleted ") and "table 3100" in x}
        # 不带 -R 起来时先清掉再重学,与官方一样(KRN-024 专门比);这里只报数
        print(f"重启后到补齐之间删过 {len(gone)} 条(不带 -R)")
        t.rec("上限", "通过")
        f.stdin.close()
        f.wait(10)
        d.stop()
    except BaseException:
        # 组里还有进程时删不掉,别盖住真正的错
        for x in g.get("cgroup.procs").split():
            os.kill(int(x), 9)
        raise
    finally:
        g.close()
