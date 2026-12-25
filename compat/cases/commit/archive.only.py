"""`config-archive = no`:存档目录完全不碰;开着时启动日志说清用的是哪一份,目录不是自己的就不写。

关着又分两种:目录不存在,全程不许建出来;目录里有旧存档和"未确认"的标记,不许打开。后者用 inotify 盯着,
同一个目录、同样的内容再开着启动一次作对照:必须盯得到、而且用的是旧版本,否则"没打开过"说明不了什么。
"""
import ctypes
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from commitlib import BASE, MARK2, MARK3, V2, V3, C, need  # noqa: E402

COVERS = ["CMT-056", "CMT-057", "CMT-058"]
OFF = "config-archive = no\n"
THIRD = BASE.replace("198.51.100.0/24 unreachable;", "198.51.100.0/24 unreachable; route 198.18.77.0/24 unreachable;")
NEW = ("configure plan", "configure commit 1", "configure rollback", "configure history")


class Watch:
    """盯一个目录:它自己和里面的文件被打开、读、写、增删、改属性都记一笔。"""

    def __init__(self, path):
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.fd = self.libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
        need(self.fd >= 0 and self.libc.inotify_add_watch(self.fd, path.encode(), 0xFFF) >= 0, f"盯不住 {path}:{os.strerror(ctypes.get_errno())}")

    def seen(self):
        try:
            return len(os.read(self.fd, 1 << 20))
        except BlockingIOError:
            return 0

    def close(self):
        os.close(self.fd)


def tree(p):
    """目录里每个文件的内容、属主、权限、修改时间。"""
    out = {}
    for f in sorted(os.listdir(p)):
        s = os.lstat(f"{p}/{f}")
        with open(f"{p}/{f}", "rb") as fh:
            out[f] = (fh.read(), s.st_uid, s.st_mode, s.st_mtime_ns)
    return out


def limits(c, extra=""):
    c.d.write(f"config-mode = compat\nstate-dir = {c.state}\n{extra}", "rbird.limits")


def restart(c, conf=None):
    c.crash()
    if conf:
        c.d.write(conf)
    c.d.start()


def absent(t):
    """目录不存在:启动、configure、到点退回、undo、强杀再起,都不许建出来。两段式命令拒绝。"""
    c = C(t, t.lab.node("a"), BASE, extra=OFF)
    none = lambda what: need(not os.path.lexists(c.state), f"{what}之后有了存档目录")
    none("启动")
    c.d.write(V2)
    c.ask("configure")
    c.running(v2=True)
    none("configure")
    c.ask("configure undo")
    c.running()
    none("undo")
    c.ask("configure timeout 2")
    c.running(v2=True)
    c.wait("到点退回", lambda: not c.has(MARK2), 10)
    none("到点退回")
    c.ask("configure timeout 30")
    c.ask("configure confirm")
    c.running(v2=True)
    for cmd in NEW:
        need("config-archive" in c.ask(cmd, ok=False), f"`{cmd}` 没说是存档关了")
    c.running(v2=True)
    restart(c, V3)
    c.running(v3=True)
    none("强杀再起")
    need("Cannot store" not in c.d.log(), "关着存档却报存不进去")
    t.rec("目录不存在", "通过")


def default_place(t):
    """不写 state-dir 时的缺省位置也一样。"""
    d = t.dut(t.lab.node("b"), BASE, files={"rbird.limits": OFF}, start=False)
    d.start()
    at = "/var/lib/rbird/" + d.sock.lstrip("/").replace("/", "_")
    need(d("configure").code < 8000, "configure 不成")
    need(not os.path.lexists(d.node.path(at)), f"建了 {at}")
    t.rec("缺省位置", "通过")


def leftover(t):
    """目录里有旧存档和未确认的标记。"""
    c = C(t, t.lab.node("c"), BASE)
    c.commit(V2, confirm=True)
    c.commit(V3, timeout=60)
    c.crash()
    with open(f"{c.state}/.99.new", "w") as fh:
        fh.write("half")
    was = tree(c.state)
    need("pending" in was["state"][0].decode(), "没造出未确认的标记")
    limits(c, OFF)
    w = Watch(c.state)
    try:
        c.d.write(THIRD)
        c.d.start()
        need(c.has("198.18.77.0/24") and not c.has(MARK2) and not c.has(MARK3), "用的不是磁盘上的配置")
        c.ask("configure")
        c.ask("configure timeout 1")
        time.sleep(2)
        c.crash()
        need(w.seen() == 0, "打开过存档目录")
        need(tree(c.state) == was, "旧存档变了")
        w.seen()  # 上一行自己读的,清掉
        need("unconfirmed" not in c.d.log().split("Started")[-1], "日志提到了旧存档")
        # 对照:同样的目录,开着
        limits(c)
        c.d.start()
        need(w.seen() > 0, "开着存档也没盯到,盯的办法不管用")
    finally:
        w.close()
    c.running(v2=True)
    need(not os.path.exists(f"{c.state}/.99.new"), "写到一半的临时文件没清")
    t.rec("有旧存档", "通过")


def said(t):
    """启动日志:用了哪一份、另一份在哪;不带配置内容。"""
    c = C(t, t.lab.node("d"), BASE)
    c.commit(V2, confirm=True)
    at = len(c.d.log())
    restart(c, THIRD)
    new = c.d.log()[at:]
    line = [x for x in new.split("\n") if "Starting with" in x]
    need(len(line) == 1 and all([w in line[0] for w in (c.d.conf_path, c.state, "version", "stored 20")]), f"用了磁盘,没说清另一份:{line}")
    c.running()
    c.commit(V3, timeout=60)
    at = len(c.d.log())
    restart(c)
    line = [x for x in c.d.log()[at:].split("\n") if "starting with confirmed" in x]
    need(len(line) == 1 and all([w in line[0] for w in (c.d.conf_path, c.state, "unconfirmed", "stored 20", "differs from")]), f"用了存档,没说清:{line}")
    need("198.18." not in c.d.log() and "protocol static" not in c.d.log(), "日志里有配置内容")
    at = len(c.d.log())
    c.d.write(THIRD)
    c.ask("configure")
    restart(c)
    need("Starting with" not in c.d.log()[at:] and "starting with" not in c.d.log()[at:], "两份一样也说不同")
    t.rec("启动日志", "通过")


def foreign(t):
    """属主不对、是符号链接:原有命令照常,两段式拒绝,目录原样。"""
    for how in ("目录属主", "文件属主", "符号链接"):
        c = C(t, t.lab.node("e" + str(len(t.lab.nodes))), BASE)
        c.crash()
        real = c.state
        if how == "目录属主":
            os.chown(c.state, 65534, 65534)
        elif how == "文件属主":
            os.chown(f"{c.state}/state", 65534, 65534)
        else:
            real = c.state + ".real"
            os.rename(c.state, real)
            os.symlink(real, c.state)
        was, own = tree(real), os.stat(real)
        at = len(c.d.log())
        c.d.start()
        why = "symbolic link" if how == "符号链接" else "belongs to user 65534"
        need(why in c.d.log()[at:], f"{how}不对,启动日志没报")
        c.d.write(V2)
        at = len(c.d.log())
        c.ask("configure")
        c.running(v2=True)
        need(why in c.d.log()[at:], f"{how}不对,configure 没记错误")
        i, _ = c.plan(V3)
        c.ask(f"configure commit {i}", ok=False)
        c.ask("configure history", ok=False)
        c.running(v2=True)
        now = os.stat(real)
        need(tree(real) == was and (now.st_uid, now.st_mode) == (own.st_uid, own.st_mode), f"{how}不对却动了目录")
        t.rec(how, "通过")


UID = 65534


def as_user(t, name, state=None):
    """带 `-u` 起。属主按换过之后的用户查;先查后换的话,自己建的目录会被当成别人的。"""
    d = t.dut(t.lab.node(name), BASE, args=["-u", str(UID)], start=False)
    for p in (t.lab.dir, d.node.dir):
        os.chmod(p, 0o755)
    for p in (d.dir, d.conf_path):
        os.chown(p, UID, -1)
    state = state(d) if state else f"{d.dir}/state"
    d.write(f"state-dir = {state}\n", "rbird.limits")
    d.start()
    # 不看 /proc/<进程号> 的属主:换过用户的进程,那里可能仍归 root
    with open(f"/proc/{d.pid()}/status") as fh:
        ids = re.search(r"^Uid:\s+(.*)$", fh.read(), re.M)[1].split()
    need(ids == [str(UID)] * 4, f"没有换用户,后面都不算数:{ids}")
    return d, state


def plain(t, d):
    """原有命令照常:应答与存档好用的那个实例相同。"""
    ok = C(t, t.lab.node(d.node.name + "z"), BASE)
    got = []
    for x in (ok.d, d):
        x.write(V2)
        got.append(x("configure").raw.replace(x.conf_path, "CONF"))
        need(x(f"show route {MARK2}").code != 8001, "configure 没生效")
    need(os.path.exists(f"{ok.state}/state"), "对照的存档没写成")
    need(got[0] == got[1], f"应答是 {got[1]!r},应是 {got[0]!r}")


def user_own(t):
    """自己的目录:连着启动两次都能用。"""
    d, state = as_user(t, "h1")
    d.stop()
    d.start()
    need(d("configure history").code < 8000, "第二次启动用不了自己的存档")
    need({os.lstat(p).st_uid for p in (state, f"{state}/state")} == {UID}, "存档不归运行用户")
    need("belongs to user" not in d.log(), "把自己的目录当成了别人的")
    t.rec("换用户,自己的目录", "通过")


def user_root_dir(t):
    """先以 root 起过,后来才换用户:照常启动,报一次,目录原样。"""

    def made(d):
        s = f"{d.dir}/state"
        os.mkdir(s, 0o755)
        for f, x in (("1", "old"), ("state", "confirmed 1\n")):
            with open(f"{s}/{f}", "w") as fh:
                fh.write(x)
        return s

    d, state = as_user(t, "h2", made)
    was, own = tree(state), os.stat(state)
    need(d.log().count("belongs to user 0") == 1, f"启动时应报一次:{d.log()}")
    plain(t, d)
    now = os.stat(state)
    need(tree(state) == was and (now.st_uid, now.st_mode, now.st_mtime_ns) == (own.st_uid, own.st_mode, own.st_mtime_ns), "动了 root 的目录")
    t.rec("换用户,目录归 root", "通过")


def user_no_room(t):
    """上一级归 root,里面没有自己的:用磁盘上的配置。"""

    def up(d):
        os.mkdir(f"{d.dir}/up", 0o755)
        return f"{d.dir}/up/mine"

    d, state = as_user(t, "h3", up)
    need(d("show route 198.51.100.0/24").code != 8001, "没用磁盘上的配置")
    plain(t, d)
    need(not os.path.lexists(state), "不该建得出来")
    t.rec("换用户,上一级归 root", "通过")


def same_as_bird(t):
    """关着存档,原有命令的应答与官方逐字相同。"""
    got = {}
    for impl in ("bird", "rbird"):
        n = t.lab.node("f" + impl[0])
        d = n.daemon(impl, BASE, start=False)
        if impl == "rbird":
            d.write(OFF, "rbird.limits")
        d.start()
        out = got[impl] = []

        def ask(cmd):
            out.append((cmd, re.sub(r"\d+(\.\d+)? s\b", "N s", str(d(cmd).raw).replace(d.dir, "DIR"))))

        for conf, cmds in (
            (V2, ("configure check", "configure", "configure status", "configure undo", "configure undo")),
            (V3, ("configure timeout 30", "configure status", "configure confirm", "configure confirm")),
            (V2, ("configure soft", "configure timeout 30", "configure undo", "configure status")),
        ):
            d.write(conf)
            for x in cmds:
                ask(x)
                time.sleep(0.3)
    need(len(got["bird"]) == 13, "没问全")
    diff = [(a, b) for a, b in zip(got["bird"], got["rbird"]) if a != b]
    need(not diff, f"应答与官方不同:{diff}")
    t.rec("原有命令的应答", "通过")


def strict(t):
    c = C(t, t.lab.node("g"), BASE)
    c.crash()
    c.d.write(f"config-mode = strict\nstate-dir = {c.state}\n{OFF}", "rbird.limits")
    r = c.d.node.run([c.d.bin, "-p", "-c", c.d.conf_path], timeout=20)
    need(r["rc"] != 0 and "config-archive" in r["out"] + r["err"], f"strict 与关存档同时写,应拒绝:{r}")
    t.rec("与 strict 同时写", "通过")


def run(t):
    # 一段不过也接着跑别的:反证要看清是哪几段红
    bad = []
    for f in (absent, default_place, leftover, said, foreign, user_own, user_root_dir, user_no_room, same_as_bird, strict):
        try:
            f(t)
        except Exception as e:
            bad.append(f"[{f.__name__}] {type(e).__name__}: {e}")
            print("不过", bad[-1][:300], flush=True)
    need(not bad, f"{len(bad)} 段不过:\n" + "\n".join(bad))
