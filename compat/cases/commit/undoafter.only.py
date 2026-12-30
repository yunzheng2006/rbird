"""`configure … -r 秒数`:换上后不确认就退回,与 `timeout 秒数` 一样。官方在这里一律报语法错误,所以归 rbird;别的写法与官方逐字相同。

三种对拍:① 同一批写法发给官方 bird,证明它全不认;② rbird 不认的写法,应答与官方逐字相同;
③ 两个客户端敲同一条命令行(没有轮到我们的 -r),输出与退出码相同。
"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from commitlib import BASE, V2, V3, C, need  # noqa: E402

COVERS = ["CMT-010"]
HINT = "-r needs a number of seconds"


def run(t):
    import lab
    own = os.path.abspath(os.environ.get("RBIRDC") or os.path.join(os.path.dirname(lab.rbird_path()), "birdc"))
    need(os.path.exists(own), f"找不到 rbird 自带的客户端 {own}")
    c = C(t, t.lab.node("a"), BASE)
    left = lambda: int((re.search(r"undo in (\d+)", c.ask("configure status")) or [0, 0])[1])

    def shell(client, *a, sock=None):
        r = c.d.node.run([client, "-s", sock or c.d.sock, *a], timeout=20)
        return r["rc"], r["out"]

    # 每种写法:换上了、倒计时对、退得回去、确认得住
    f = f'"{c.d.dir}/other.conf"'
    c.d.write(V3, "other.conf")
    for how in ("控制口", "自带客户端"):
        for args, v in ((("-r", "60"), "v2"), (("soft", "-r", "60"), "v2"), ((f, "-r", "60"), "v3"), (("soft", f, "-r", "60"), "v3")):
            c.d.write(V2)
            if how == "控制口":
                c.ask("configure " + " ".join(args))
            else:
                rc, out = shell(own, "configure", *args)
                need(rc == 0, f"自带客户端没成:{args} {out}")
            c.running(**{v: True})
            need(50 < left() <= 60, f"{how} {args}:倒计时不对,还剩 {left()}")
            c.ask("configure undo")
            c.running()
            t.rec(f"{how} configure {' '.join(args).replace(c.d.dir, '<目录>')}", "换上、倒计时、退回")
    for how in ("控制口", "自带客户端"):
        i, _ = c.plan(V2)
        if how == "控制口":
            c.ask(f"configure commit {i} -r 60")
        else:
            rc, out = shell(own, "configure", "commit", i, "-r", "60")
            need(rc == 0, out)
        need(50 < left() <= 60, f"{how} commit:还剩 {left()}")
        c.ask("configure undo")
        c.running()
        t.rec(f"{how} configure commit <编号> -r 60", "换上、倒计时、退回")
    c.d.write(V2)
    c.ask("configure -r 2")
    c.running(v2=True)
    c.wait("到时自己退回", lambda: "Config timeout expired" in c.d.log(), 8)
    c.running()
    c.ask("configure -r 3")
    c.ask("configure confirm")
    time.sleep(4)
    c.running(v2=True)
    t.rec("到时退回;确认后不退", "对")
    c.d.write(BASE)
    c.ask("configure")

    # 写错的:一条都不许应用,也不许起倒计时
    c.d.write(V2)
    for q in ("configure -r", "configure -r 0", "configure -r x", "configure soft -r", "configure -r -5", "configure -r 60 soft", "configure -r 99999999999"):
        c.ask(q, ok=False)
        c.running()
        need("undo in" not in c.ask("configure status"), f"`{q}` 起了倒计时")
        t.rec(q, "拒绝")
    need(HINT in c.d("configure -r").text, "没说清该怎么写")

    # ① ② 官方 bird:归我们的写法它全不认;不归我们的,应答逐字相同
    o = t.lab.node("o").daemon("bird", V2, name="off")

    def both(q):
        """官方客户端把整句原样送出去(`--` 之后不再认选项),分别问官方 bird 和 rbird。"""
        return [x.birdc("-v", "--", *q.split(" ")) for x in (o, c.d)]
    for q in ("configure -r 60", "configure soft -r 60", 'configure "x" -r 60', "configure commit 1 -r 60", "configure -r", "configure -r 0"):
        rc, out = o.birdc("-v", "--", *q.split(" "))
        need(rc == 1 and "9001 syntax error" in out, f"官方居然认 `{q}`:{out}")
        t.rec(f"官方 {q}", "语法错误")
    # `configure confirm` 后面 rbird 本来就能带计划编号,不在这里比
    for q in ("configure timeout 5 -r 60", "configure check -r", "configure -rx", "configure soft -rx", 'configure "x" -rx', "configure undo -r 60"):
        a, b = both(q)
        need(a == b and a[0] == 1, f"`{q}` 与官方不同:\n{a}\n{b}")
        t.rec(q, a[1].strip().split("\n")[-1])
    # ③
    for a in (("configure", "-r"), ("configure", "-r", "timeout", "60"), ("configure", "timeout", "-r", "60"), ("configure", "check", "-r"),
              ("configure", "-r", "0"), ("-r", "configure"), ("-r", "configure", "timeout", "60"), ("show", "protocols", "-r"), ("configure", "confirm", "-r")):
        x, y = shell(lab.BIRDC, *a), shell(own, *a)
        need(x == y, f"birdc {' '.join(a)}:两个客户端不同\n{x}\n{y}")
        c.running()
        t.rec("birdc " + " ".join(a), f"[{x[0]}] 相同")
