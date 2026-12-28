"""命令行选项与起停:前台、调试输出、-l、用法错误、抢占已有的控制口、关闭期间的应答、各种信号的退出方式。"""
import os
import re
import signal
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head  # noqa: E402

EMPTY_OK = {
    "-d:SIGTERM 退出码、控制口、内核路由": "正常退出:退出码 0,控制口文件没了,内核路由清掉",
    "-f:配置里没写 log 时的标准错误": "-f 不往标准错误写日志;-d 那项有内容",
    "-D:父进程退出码、调试文件在": "父进程正常退出就是 0",
    "birdc down": "退出码 0,控制口文件没了,内核路由清掉",
}
COVERS = ["LIFE-002", "LIFE-007", "LIFE-009", "LIFE-012", "LIFE-015"]
MUTATE = ("protocol kernel k {", "protocol kernel k { metric 77;")

CONF = head() + """protocol kernel k { ipv4 { export all; }; }
protocol static s1 { ipv4; route 198.51.100.0/24 unreachable; }
"""


def run(t):
    import lab

    a = t.lab.node("a")
    d = t.dut(a, CONF, start=False)
    exe = os.path.abspath(d.bin)
    clean = lambda s: re.sub(r"^\S*bird: ", "bird: ", s.replace(exe, "<bird>").replace(d.dir, "<目录>"), flags=re.M).replace("Usage: rbird ", "Usage: bird ")

    def once(name, *args, cwd="/"):
        r = a.run([exe, *args], cwd=cwd)
        t.times(name, f"[{r['rc']}]\n{clean(r['out'])}--\n{clean(r['err'])}")

    # 直接退出的几种
    for x in (("--help",), ("-h",), ("-x",), ("多余的参数",), ("-c",), ("-f", "-c", "/没有这个文件", "-s", "/run/x.ctl"), ("-u", "没有这个用户", "-c", d.conf_path), ("-g", "没有这个组", "-c", d.conf_path)):
        once("bird " + " ".join(x).replace(d.dir, "<目录>"), *x)
    t.rec("失败的启动留没留下控制口", os.path.exists(a.path("/run/x.ctl")))
    d.write("bogus;\n", "bad.conf")
    once("配置有错", "-f", "-c", f"{d.dir}/bad.conf", "-s", d.sock)

    def spawn(*args, cwd=None, out="o"):
        return a.ask(op="spawn", argv=[exe, *args], cwd=cwd or d.dir, output=f"{d.dir}/{out}")["pid"]

    rc = lambda p: a.ask(op="poll", pid=p)["rc"]

    def text(f):
        with open(f"{d.dir}/{f}") as fh:
            return fh.read()

    def up(sock):
        def ok():
            try:
                lab.Ctl(a.path(sock)).close()
                return True
            except OSError:
                return False
        lab.wait_until("启动", ok, 15)
        lab.wait_until("写进内核", lambda: "198.51.100" in a.routes(), 15)

    # -d:前台、日志到标准错误。-D 文件:调试日志写到文件,仍转后台
    p = spawn("-d", "-c", d.conf_path, "-s", d.sock, out="d1")
    up(d.sock)
    t.rec("-d 仍在前台", rc(p) is None)
    os.kill(p, signal.SIGTERM)
    lab.wait_until("退出", lambda: rc(p) is not None)
    t.rec("-d:SIGTERM 退出码、控制口、内核路由", (rc(p), os.path.exists(d.sock), a.routes()))
    t.rec("-d:配置里写了 log 时,标准错误里有没有启动日志", "Started" in text("d1"))
    d.write(CONF.replace('log "log" all;\n', ""), "nolog.conf")
    for how in ("-d", "-f"):
        p = spawn(how, "-c", f"{d.dir}/nolog.conf", "-s", d.sock, out="n" + how)
        up(d.sock)
        os.kill(p, signal.SIGTERM)
        lab.wait_until("退出", lambda: rc(p) is not None)
        # 本程序多报两句,官方没有:自己的版本、配置确认的情况。只滤这两句,多出别的照样不一致
        x = re.sub(r"(?m)^bird: (rbird \S+ \(\w+\) starting|Starting with .* left unconfirmed\..*)\n", "", clean(text("n" + how)))
        t.times(f"{how}:配置里没写 log 时的标准错误", x)
    p = spawn("-D", f"{d.dir}/dbg", "-c", d.conf_path, "-s", d.sock, "-P", f"{d.dir}/pid", out="d2")
    lab.wait_until("父进程退出", lambda: rc(p) is not None)
    up(d.sock)
    t.rec("-D:父进程退出码、调试文件在", (rc(p), os.path.exists(f"{d.dir}/dbg")))
    # -l:在当前目录找 bird.conf 与 bird.ctl;此时上一个实例还活着,控制口被直接抢走
    first = int(text("pid"))
    p = spawn("-l", "-f", "-R", out="d3")
    lab.wait_until("第二个实例的应答", lambda: rc(p) is not None or "Started" in text("d3") or text("log").count("Started") >= 3, 15)
    t.rec("已有活着的实例时:第二个的退出码", rc(p))
    t.times("已有活着的实例时:第二个的输出", clean(text("d3")))
    if rc(p) is None:
        os.kill(p, signal.SIGKILL)
        lab.wait_until("第二个没了", lambda: rc(p) is not None)
    os.kill(first, signal.SIGTERM)
    lab.wait_until("第一个退出", lambda: not os.path.exists(f"/proc/{first}") or "Z" in open(f"/proc/{first}/stat").read().rsplit(")", 1)[1][:3])
    lab.wait_until("路由撤掉", lambda: not a.routes())
    p = spawn("-l", "-f", out="d4")
    up(d.sock)
    t.rec("-l 起来了", rc(p) is None)
    # SIGINT 没有接管:直接死,控制口与内核路由都留着
    os.kill(p, signal.SIGINT)
    lab.wait_until("退出", lambda: rc(p) is not None)
    t.rec("SIGINT:退出码、控制口、内核路由", (rc(p), os.path.exists(d.sock), a.routes()))
    # 留下的死控制口不妨碍再起
    p = spawn("-l", "-f", out="d5")
    up(d.sock)
    t.rec("死控制口上再起", rc(p) is None)
    r = a.run([lab.BIRDC, "-s", d.sock, "down"])
    lab.wait_until("退出", lambda: rc(p) is not None)
    t.rec("birdc down", (r["rc"], r["out"], rc(p), os.path.exists(d.sock), a.routes()))
