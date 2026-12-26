"""pipe 两头的条数上限:四种动作各试一遍,看两张表的条数、协议状态、日志;回到上限以下再超一次,看会不会再来一遍。
写在 pipe 里的 import limit 管 pri 收的,export limit 管 sec 收的。restart 的还看重启之后又撞上限时的样子。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head  # noqa: E402

COVERS = []  # 编号登记后填
MUTATE = ("export limit 3 action block", "export limit 30 action block")


def conf(which, act, n=6, front=False):
    nets = lambda k, n: "".join(f" route 198.18.{k}.{i}/32 unreachable;" for i in range(n))
    a, b = (n, 6) if which == "export" else (6, n)
    s = f"""protocol static s1 {{ ipv4; {nets(1, a)} }}
protocol static s2 {{ ipv4 {{ table side; }}; {nets(2, b)} }}
"""
    p = f"protocol pipe pp {{ table master4; peer table side; import all; export all; {which} limit 3 action {act}; }}\n"
    return head() + "ipv4 table side;\n" + (p + s if front else s + p)


def run(t):
    d = t.dut(t.lab.node("a"), conf("export", "block"), start=False)

    def hits(at=0):
        """日志里提到上限和停起 pp 的行,去掉时刻,按原来的先后。"""
        return [re.sub(r"^\S+ \S+ ", "", x) for x in d.log()[at:].split("\n") if re.search(r"\bpp\b", x) and re.search(r"limit|Disabling|Restarting|State changed", x)]

    def look(w, at):
        text = d("show protocols all pp").text
        m = re.search(r"^pp\s+Pipe\s+(\S+)\s+(\S+)\s+\S+(?: \S+)?\s*(.*)$", text, re.M)
        t.rec(f"{w}:状态", " ".join(m.groups()) if m else text)
        t.rec(f"{w}:上限那两行", "\n".join(x.strip() for x in text.split("\n") if re.search(r"(Import|Export) limit|Action", x)))
        for tab in ("master4", "side"):
            t.rec(f"{w}:{tab} 条数", d(f"show route table {tab} count").raw)
        t.rec(f"{w}:日志", "\n".join(hits(at)) or "没有提到上限")

    for which in ("export", "import"):
        for act in ("block", "warn", "disable", "restart"):
            w = f"{which} limit 3 action {act}"
            d.write(conf(which, act))
            if os.path.exists(d.log_path):
                os.truncate(d.log_path, 0)
            d.start()
            if act == "restart":
                # 撞上限 → 停 → 起 → 又撞。状态在来回,看每次怎么停的、隔多久;次数看时长,不逐一比
                seen, end = set(), time.monotonic() + 8
                while time.monotonic() < end:
                    m = re.search(r"^pp\s+Pipe\s+\S+\s+(\S+)", d("show protocols pp").text, re.M)
                    seen.add(m[1] if m else "没有")
                    time.sleep(0.05)
                h = hits()
                n = sum("hits route" in x for x in h)
                at = [float(m[1]) * 60 + float(m[2]) for x in d.log().split("\n") if (m := re.match(r"\S+ \d+:(\d+):([\d.]+) .*hits route", x))]
                gap = sorted(round(q - p, 2) for p, q in zip(at, at[1:]))
                print(f"\n{d.impl} {w}:8 秒里撞了 {n} 次,间隔 {gap[:3]} … {gap[-3:]}", file=sys.stderr, flush=True)
                # 停的时候要等各分片清完,偶尔看得见 flush;官方在同一轮里做完,命令行看不见
                t.rec(f"{w}:见过的状态", " ".join(sorted(seen - {"flush"})))
                t.rec(f"{w}:日志有哪几种", "\n".join(sorted(set(h))) or "没有提到上限")
                t.rec(f"{w}:起来之后还会再撞", n >= 2)
                t.rec(f"{w}:平均隔多久(四分之一秒一档)", round((at[-1] - at[0]) / (len(at) - 1) * 4) if len(at) > 1 else "没有")
                # 降到上限以下:起得来,不再撞
                d.write(conf(which, act, 0))
                d("configure")
                time.sleep(3)
                k = len(d.log())
                time.sleep(2)
                look(f"{w}:降到以下", k)
            else:
                time.sleep(2)
                look(w, 0)
                # 一条不留:六条里先进来的是哪三条看散列的先后,留几条的话剩下多少就没有定数
                for what, n in (("降到以下", 0), ("又超", 6), ("再降", 0)):
                    k = len(d.log())
                    d.write(conf(which, act, n))
                    d("configure")
                    if act == "disable" and what != "再降":
                        d("enable pp")
                    time.sleep(1.5)
                    look(f"{w}:{what}", k)
            d.stop()
    # 上面 pipe 都写在静态协议后面:轮到它换配置时,路由已经删了。写在前面的,核条数时还没删
    for which in ("export", "import"):
        for act in ("warn", "disable"):
            w = f"pipe 写在前面:{which} limit 3 action {act}"
            d.write(conf(which, "warn", front=True))
            os.truncate(d.log_path, 0)
            d.start()
            time.sleep(2)
            look(f"{w}:开头", 0)
            k = len(d.log())
            d.write(conf(which, act, 0, front=True))
            d("configure")
            time.sleep(1.5)
            look(f"{w}:删光", k)
            d.stop()
