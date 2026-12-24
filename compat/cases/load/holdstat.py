"""保持时间 90 秒的会话,本端停 60 秒会断多少:很多条会话一起量,并量平时两条 KEEPALIVE 隔多久。对端始终是官方 bird。

  python3 -B compat/cases/load/holdstat.py [--count 40] [--stall 60] [--rounds 3] [--calm 200]   官方与被测同时各跑一份

保持时间到点前要减去随机的 0–25%(RFC 4271 第 10 节,官方与 rbird 都这样):90 秒实际是 67.5–90 秒,
所以停 60 秒断不断本来就是碰运气,一两条会话跑几次看不出两边有没有差别。
"""
import argparse
import datetime
import os
import re
import signal
import statistics
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "../../harness"), os.path.join(HERE, "..")]
import lab  # noqa: E402
from common import head, link  # noqa: E402

DROP = "add table inet z; add chain inet z i { type filter hook input priority 0; policy drop; }; add chain inet z o { type filter hook output priority 0; policy drop; }"


def conf(n, me, you, count):
    out = head(n) + "debug protocols { states, events, packets };\n"
    for i in range(1, count + 1):
        out += f"protocol bgp h{i} {{ local 10.0.{me}.{i} as {64500 + me}; neighbor 10.0.{you}.{i} as {64500 + you}; hold time 90; {'graceful restart on;' if i % 2 else ''} ipv4 {{ import all; export all; }}; }}\n"
    return out


def one(impl, o):
    say = lambda *x: print(impl, *x, flush=True)
    with lab.Lab() as l:
        a, b = l.node("a"), l.node("b")
        link(a, b, "eth0", "eth0", [f"10.0.1.{i}/16" for i in range(1, o.count + 1)], [f"10.0.2.{i}/16" for i in range(1, o.count + 1)])
        p, d = b.daemon("bird", conf(2, 2, 1, o.count)), a.daemon(impl, conf(1, 1, 2, o.count))
        up = lambda: sum("Established" in x for x in d("show protocols").text.split("\n"))
        gaps = []
        for r in range(o.rounds):
            for mode in ("proc", "host"):
                lab.wait_until("全部建立", lambda: up() == o.count, 200, 1)
                at = len(p.log())
                time.sleep(o.calm)
                seen = {}
                for ts, n in re.findall(r"^(\S+ \S+) \S+ (h\d+): Got KEEPALIVE", p.log()[at:], re.M):
                    t = datetime.datetime.fromisoformat(ts).timestamp()
                    if n in seen:
                        gaps.append(t - seen[n])
                    seen[n] = t
                if up() != o.count:
                    say("平时就有会话断了", d("show protocols").text)
                da, pa = len(d.log()), len(p.log())
                if mode == "host":
                    a.sh(["nft", DROP])
                d.signal(signal.SIGSTOP)
                time.sleep(o.stall)
                if mode == "host":
                    a.sh(["nft", "delete table inet z"])
                d.signal(signal.SIGCONT)
                time.sleep(45)
                cut = lambda t: {n for n in re.findall(r" (h\d+): Error: Hold timer expired", t)}
                mine, his = cut(d.log()[da:]), cut(p.log()[pa:])
                lost = {n for n in re.findall(r" (h\d+): State changed to (?:stop|down|start|flush)", d.log()[da:])}
                say(f"第 {r} 次 {mode}:{o.count} 条里断 {len(lost)};本端判超时 {len(mine)},对端判超时 {len(his)}")
                time.sleep(o.calm / 2)
        q = statistics.quantiles(gaps, n=20)
        say(f"平时两条 KEEPALIVE 隔(秒):{len(gaps)} 个,最短 {min(gaps):.1f},中位 {statistics.median(gaps):.1f},平均 {statistics.mean(gaps):.2f},95% 在 {q[-1]:.1f} 以内,最长 {max(gaps):.1f}")


def main():
    ap = argparse.ArgumentParser()
    for k, v in (("count", 40), ("stall", 60), ("rounds", 3), ("calm", 200)):
        ap.add_argument("--" + k, type=int, default=v)
    ap.add_argument("--one")
    o = ap.parse_args()
    if o.one:
        return one(o.one, o)
    ps = [subprocess.Popen([sys.executable, "-B", os.path.abspath(__file__), *sys.argv[1:], "--one", i]) for i in ("bird", "rbird")]
    sys.exit(max(p.wait() for p in ps))


main()
