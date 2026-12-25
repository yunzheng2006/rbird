"""回退:文件全删后仍成功、版本记录、份数、权限与密码、只重启变了的、与磁盘不一致的提示、存档写不进时拒绝。只跑 rbird。"""
import os
import re
import stat
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from commitlib import BASE, MARK2, V2, V3, C, need  # noqa: E402
from common import every, head, link, wait_from  # noqa: E402

COVERS = ["CMT-023", "CMT-024", "CMT-030", "CMT-031", "CMT-032", "CMT-033", "CMT-034", "CMT-035", "CMT-036", "CMT-044", "CMT-045", "CMT-050", "CMT-051"]
SECRET = "correct-horse-battery"
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"


def files_gone(t):
    main = BASE + 'include "one.inc.conf";\ninclude "dir/*.conf";\n'
    c = C(t, t.lab.node("a"), main, files={"one.inc.conf": "define A = 1;\n", "dir/a.conf": "protocol static inc1 { ipv4; route 198.18.1.0/24 unreachable; }\n"})
    d = c.d
    clean = d("show status").text.split("\n")
    c.commit(main.replace("198.51.100.0/24 unreachable;", "198.51.100.0/24 unreachable; route 203.0.113.0/24 unreachable;"), confirm=True)
    c.running(v2=True)
    c.wipe()
    r = c.ask("configure rollback")
    c.running()
    need(c.has("198.18.1.0/24"), "include 里的协议没有回来")
    # 与磁盘不一致:三处都要说明;程序不得自己写回配置文件
    for cmd in ("configure status", "show status"):
        need("differs from" in c.ask(cmd), f"`{cmd}` 没有说明与磁盘不一致")
    need("differs from" in d.log(), "日志没有说明与磁盘不一致")
    need(d("show status").text.split("\n")[-1] == clean[-1], "show status 的末行必须仍是原来那句")
    need(not os.path.exists(d.conf_path), f"程序自己写了配置文件:{r}")
    # 磁盘放回同样的内容:提示消失,应答与 bird 完全相同
    d.write(main)
    d.write("define A = 1;\n", "one.inc.conf")
    os.makedirs(f"{d.dir}/dir", exist_ok=True)
    d.write("protocol static inc1 { ipv4; route 198.18.1.0/24 unreachable; }\n", "dir/a.conf")
    c.wait("提示消失", lambda: "differs from" not in d("show status").text)
    need(len(d("show status").text.split("\n")) == len(clean), "一致时 show status 多了行")
    t.rec("文件全删后回退", "通过")


def quiet(t):
    """只用 bird 原有命令:运行版本与磁盘不一致时应答一字不多,只写日志。"""
    c = C(t, t.lab.node("q"), BASE)
    d = c.d
    zero = lambda s: re.sub(r"\d", "0", s)
    clean = [zero(d(x).raw) for x in ("show status", "configure status")]
    d.write(V2)
    c.ask("configure timeout 60")
    c.ask("configure undo")
    c.running()
    need([zero(d(x).raw) for x in ("show status", "configure status")] == clean, "只用原有命令,应答却变了")
    need("differs from" in d.log(), "日志没有说明与磁盘不一致")
    t.rec("只用原有命令", "应答不变")


def versions(t):
    c = C(t, t.lab.node("b"), BASE)
    d = c.d
    c.commit(V2, confirm=True)
    c.commit(V3, confirm=True)
    h = c.history()
    need(len(h) >= 3 and any("current" in x for _, x in h), f"版本记录不对:{h}")
    # 没确认的提交上回退:回到上一个确认过的(V3),不是更早的
    c.commit(BASE, timeout=60)
    need(any("unconfirmed" in x for _, x in c.history()), "未确认的版本没有标出来")
    c.ask("configure rollback")
    c.running(v3=True)
    need("undo in" not in c.ask("configure status"), "回退后还在倒计时")
    c.ask("configure rollback 99999", ok=False)
    c.running(v3=True)
    # 指定版本;回退本身留了记录,可以再退回来
    n = len(c.history())
    c.ask("configure rollback")
    now = [m for m in (MARK2, "198.18.3.0/24") if c.has(m)]
    need(now == [MARK2], f"再退一步应是 V2,现在有 {now}")
    need(len(c.history()) > n, "回退没有留下记录")
    c.ask("configure rollback")
    c.running(v3=True)
    t.rec("版本", "通过")
    # 连续提交 25 次:最多留 20 份,当前与上一个确认过的都在
    for k in range(25):
        c.commit(BASE.replace("198.51.100.0/24 unreachable;", f"198.51.100.0/24 unreachable; route 198.18.{100 + k}.0/24 unreachable;"), confirm=True)
    need(len(c.history()) <= 20, f"留了 {len(c.history())} 份")
    c.ask("configure rollback")
    need(c.has("198.18.123.0/24") and not c.has("198.18.124.0/24"), "清理旧份之后退不回上一个确认过的版本")
    t.rec("份数", "通过")


def secrets(t):
    n = t.lab.node("c")
    n.dummy("eth0", "192.0.2.1/30")
    conf = BASE + f'protocol bgp x {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; password "{SECRET}"; ipv4 {{ import all; export all; }}; }}\n'
    c = C(t, n, BASE)
    _, txt = c.plan(conf)
    c.ask(f"configure commit {re.search(r'^Plan (\S+)', txt, re.M)[1]}")
    c.ask("configure confirm")
    c.d.write(conf.replace(SECRET, SECRET + "2"))
    _, txt2 = c.plan()
    seen = txt + txt2 + c.ask("configure history") + c.ask("configure status") + c.d.log() + c.d.stderr()
    need(SECRET not in seen, "密码出现在应答或日志里")
    need(stat.S_IMODE(os.stat(c.state).st_mode) == 0o700, "存档目录不是 0700")
    k = 0
    for r, ds, fs in os.walk(c.state):
        for f in fs:
            k += 1
            need(stat.S_IMODE(os.stat(os.path.join(r, f)).st_mode) == 0o600, f"{f} 不是 0600")
        for f in ds:
            need(stat.S_IMODE(os.stat(os.path.join(r, f)).st_mode) == 0o700, f"目录 {f} 不是 0700")
    need(k, "存档目录是空的")
    t.rec("密码与权限", "通过")


def sessions(t):
    """断掉管理通路不确认 → 自动退回、宣告一致;只改过滤器再回退 → 没有会话重启;回退时套接字绑不上 → 不退出。"""
    a, b = t.lab.node("d"), t.lab.node("e")
    link(a, b, "e1", "e1", ["192.0.2.1/30"], ["192.0.2.2/30"], 1)
    link(a, b, "e2", "e2", ["192.0.2.5/30"], ["192.0.2.6/30"], 2)

    def conf(cut="198.18.0.0/24", mgmt=True):
        return head() + f"""
filter out {{ if net ~ [ {cut} ] then reject; accept; }}
protocol static own {{ ipv4; route 198.51.100.0/24 unreachable; route 198.51.101.0/24 unreachable {{ bgp_community.add((64500, 7)); }}; }}
{f"protocol bgp mgmt {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; strict bind; {T} ipv4 {{ import all; export filter out; }}; }}" if mgmt else ""}
protocol bgp other {{ local 192.0.2.5 as 64500; neighbor 192.0.2.6 as 64502; strict bind; {T} ipv4 {{ import all; export filter out; }}; }}
"""

    c = C(t, a, conf())
    d = c.d
    p = t.peer(b, head(2) + "debug protocols { events };\n" + "".join(
        f"protocol bgp p{k} {{ local 192.0.2.{x} as {n}; neighbor 192.0.2.{x - 1} as 64500; {T} ipv4 {{ import all; export none; }}; }}\n" for k, x, n in ((1, 2, 64501), (2, 6, 64502))))
    for k in ("p1", "p2"):
        wait_from(p, k, "198.51.101.0/24")
    strip = lambda s: re.sub(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(\.\d+)?", "", s)
    seen = lambda k: sorted(strip(p(f"show route all protocol {k}").text).split("\n"))
    good = {k: seen(k) for k in ("p1", "p2")}
    since = lambda n: d(f"show protocols {n}").text.split("\n")[1].split()[4:6]
    ups = lambda k: p.log().count(f"{k}: BGP session established")

    # 只改过滤器,再回退
    s0, u0 = (since("mgmt"), since("other")), (ups("p1"), ups("p2"))
    need(every(u0, bool, 2), "对端日志里看不到会话建立,数次数就不算数")
    c.commit(conf(cut="198.51.100.0/24"), confirm=True)
    c.wait("过滤器生效", lambda: "198.51.100.0/24" not in p("show route protocol p1").text)
    c.ask("configure rollback")
    c.wait("过滤器退回", lambda: {k: seen(k) for k in good} == good)
    need((since("mgmt"), since("other")) == s0 and (ups("p1"), ups("p2")) == u0, "只改过滤器却重启了会话")
    t.rec("只改过滤器", "通过")

    # 断掉管理通路
    time.sleep(1.2)
    c.commit(conf(mgmt=False), timeout=4)
    c.wait("管理会话断", lambda: "Established" not in p("show protocols p1").text)
    c.wait("自动退回后会话恢复", lambda: "Established" in p("show protocols p1").text, 20)
    c.wait("宣告逐条一致", lambda: {k: seen(k) for k in good} == good)
    need(since("other") == s0[1] and ups("p2") == u0[1], "没变的会话也被重启了")
    t.rec("断掉管理通路", "通过")

    # 回退时旧版本的监听地址已被别的程序占住
    c.commit(conf(mgmt=False), confirm=True)
    a.ask(op="spawn", argv=["socat", "TCP4-LISTEN:179,bind=192.0.2.1,reuseaddr,fork", "/dev/null"], cwd="/", output="/dev/null")
    c.wait("占住", lambda: "192.0.2.1:179" in a.sh(["ss", "-Hltn"]))
    d("configure rollback")
    time.sleep(2)
    need(d.pid() is not None, "回退遇到错误后进程退出了")
    need(re.search(r"<(ERR|WARN)>", d.log()), "回退遇到错误却没有错误日志")
    need("Established" in p("show protocols p2").text and since("other") == s0[1], "能用的部分受了影响")
    t.rec("回退遇到错误", "通过")


def unwritable(t):
    """存档写不进:两段式命令与 strict 拒绝,配置不变;compat 下 bird 原有的命令照常执行并写错误日志。"""
    # 只读:测试以 root 跑,改权限位挡不住,要用只读挂载
    n = t.lab.node("f")
    n.sh(["mkdir", "-p", "/run/st"])
    n.sh(["mount", "-t", "tmpfs", "-o", "size=1m,mode=700", "t", "/run/st"])
    d = t.dut(n, BASE, files={"rbird.limits": "config-mode = compat\nstate-dir = /run/st\n"})
    d.write(V2)
    m = re.search(r"^Plan (\S+)", d("configure plan").text, re.M)
    n.sh(["mount", "-o", "remount,ro", "/run/st"])
    need(d(f"configure commit {m[1]}").code >= 8000, "存档目录只读还接受了两段式提交")
    need(d(f"show route {MARK2}").code == 8001, "拒绝之后配置变了")
    size = len(d.log())
    need(d("configure timeout 30").code == 3, "compat 下 `configure timeout` 应照 bird 执行")
    need(d(f"show route {MARK2}").code != 8001, "`configure timeout` 没有生效")
    need("<ERR>" in d.log()[size:], "存档写不进,没有写错误日志")
    need(d("configure undo").code == 3, "旧配置还在内存里,`configure undo` 应能退")
    need(d(f"show route {MARK2}").code == 8001, "`configure undo` 没有退回")
    t.rec("只读", "通过")
    # 写满:存档目录放在很小的内存盘上
    n2 = t.lab.node("g")
    n2.sh(["mkdir", "-p", "/run/st"])
    n2.sh(["mount", "-t", "tmpfs", "-o", "size=64k,mode=700", "t", "/run/st"])
    d = t.dut(n2, BASE, files={"rbird.limits": "config-mode = compat\nstate-dir = /run/st\n"})
    n2.sh(["sh", "-c", "head -c 100000 /dev/zero > /run/st/fill || true"])
    big = V2 + "# " + "x" * 90000 + "\n"
    d.write(big)
    m = re.search(r"^Plan (\S+)", d("configure plan").text, re.M)
    r = d(f"configure commit {m[1]}") if m else None
    need(r is None or r.code >= 8000, "存档写满还接受了提交")
    need(d(f"show route {MARK2}").code == 8001, "拒绝之后配置变了")
    need(d("configure").code == 3, "存档写满时,compat 下的普通 configure 应与 bird 相同")
    t.rec("写满", "拒绝")


def run(t):
    files_gone(t)
    quiet(t)
    versions(t)
    secrets(t)
    sessions(t)
    unwritable(t)
