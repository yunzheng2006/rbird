#!/usr/bin/env python3
"""限速的速率反复变时,20 个 eBGP 会话都还读得到保底的量,一个不断,最后逐个收齐(OVL-030)。

  python3 -B compat/cases/load/rateflip.py [--sessions 20] [--routes 3000] [--secs 60] [--freeze] [--json 文件]
内存级别在"高"与"危急"之间来回:不去真占内存,而是把门槛调低,再来回改被测所在控制组的上限(始终比用量大得多,
不会被杀)。`recover-hold` 设到最小,级别一变就跟着变。另有两个会话不停断开重连,看会话进出会不会连累别人。
只测 rbird:官方不限速。`--freeze` 是反证:停住被测 20 秒,必须判不过。
"""
import argparse
import json
import os
import random
import re
import signal
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "../../harness"), os.path.join(HERE, "..")]
import lab  # noqa: E402
from common import every, head, link  # noqa: E402

HOLD = 9
FLOOR = 8192  # 会话的保底速率,字节每秒
LIMITS = "memory-elevated = 10%\nmemory-high = 20%\nmemory-critical = 50%\nrecover-hold = 1ms\n"


def conf(n):
    one = lambda i: f"protocol bgp s{i} {{ local 192.0.2.1 as 64500; neighbor 192.0.2.{i + 10} as {64510 + i}; hold time {HOLD}; error wait time 1, 2; connect retry time 1; ipv4 {{ import all; export none; }}; }}\n"
    return head(1) + "".join(one(i) for i in range(n))


class Flip(threading.Thread):
    """每 40–160 毫秒把控制组上限换到另一档。上限按当时的用量算,一档约三成,一档约六成二。"""

    def __init__(self, path):
        super().__init__(daemon=True)
        self.path, self.on, self.n = path, True, 0

    def put(self, v):
        with open(f"{self.path}/memory.max", "w") as f:
            f.write(str(v))

    def run(self):
        rnd = random.Random(1)
        while self.on:
            with open(f"{self.path}/memory.current") as f:
                used = max(int(f.read()), 16 << 20)
            self.put(int(used * (3.2 if self.n % 2 else 1.6)))
            self.n += 1
            time.sleep(rnd.uniform(0.04, 0.16))
        self.put("max")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sessions", type=int, default=20)
    ap.add_argument("--routes", type=int, default=3000)
    ap.add_argument("--secs", type=int, default=60)
    ap.add_argument("--freeze", action="store_true")
    ap.add_argument("--json")
    o = ap.parse_args()
    info, ok = {}, {}
    grp = f"/sys/fs/cgroup/rateflip-{os.getpid()}"
    os.mkdir(grp)
    try:
        with lab.Lab() as l:
            a, f = l.node("a"), l.node("f")
            link(a, f, "f0", "f0", ["192.0.2.1/24"], [f"192.0.2.{i + 10}/24" for i in range(o.sessions)], 1)
            d = a.daemon("rbird", conf(o.sessions), start=False)
            with open(f"{d.dir}/rbird.limits", "a") as fh:
                fh.write(LIMITS)
            # 被测起动时就按自己所在的组打开文件,所以起它的助手先进组,起完再搬走
            with open(f"/proc/{a.p.pid}/cgroup") as fh:
                home = "/sys/fs/cgroup" + fh.read().strip().split("::", 1)[1]
            move = lambda to: open(f"{to}/cgroup.procs", "w").write(str(a.p.pid))
            move(grp)
            try:
                d.start()
            finally:
                move(home)
            flip = Flip(grp)
            flip.start()
            states = [f"{f.dir}/inj{i}" for i in range(o.sessions)]
            for i, s in enumerate(states):
                with open(s + ".cmd", "w") as fh:
                    fh.write("churn")
                f.ask(op="spawn", argv=["env", "INJECT_GROUP=1", "python3", "-B", os.path.join(HERE, "inject.py"), f"192.0.2.{i + 10}", str(64510 + i), "192.0.2.1", str(o.routes), s], cwd="/", output=f"{f.dir}/err{i}")

            def seen():
                """每个会话:状态、收到的路由更新数(宣告加撤销)、现有条数。"""
                n, at = {}, None
                for x in d("show protocols all").text.split("\n"):
                    if m := re.match(r"(\S+) +BGP +\S+ +(\S+)", x):
                        at = n[m[1]] = [m[2], 0, 0]
                    elif at and (m := re.match(r"\s+Routes: +(\d+) imported", x)):
                        at[2] = int(m[1])
                    elif at and (m := re.match(r"\s+Import (?:updates|withdraws): +(\d+)", x)):
                        at[1] += int(m[1])
                return [n[f"s{i}"] for i in range(o.sessions)]

            steady = o.sessions - 2  # 最后两个来回断开重连
            lab.wait_until("都建立", lambda: every(seen(), lambda x: x[0] == "up", o.sessions), 90)
            first, t0, kicks, levels = seen(), time.monotonic(), 0, []
            while time.monotonic() - t0 < o.secs:
                d(f"restart s{steady + kicks % 2}")
                kicks += 1
                for _ in range(20):
                    levels.append(re.search(r"Memory level:\s+(\w+)", d("show status load").text)[1])
                    time.sleep(0.1)
                if o.freeze and kicks == 5:
                    os.kill(d.pid(), signal.SIGSTOP)
                    time.sleep(20)
                    os.kill(d.pid(), signal.SIGCONT)
            took, last = time.monotonic() - t0, seen()
            st = [json.load(open(s)) for s in states]
            each = sum(s["out_mb"] for s in st[:steady]) * 1e6 / sum(s["ann"] + s["wd"] for s in st[:steady])
            rate = [round((y[1] - x[1]) * each / took) for x, y in zip(first, last)][:steady]
            info |= {"换上限次数": flip.n, "级别": {x: levels.count(x) for x in set(levels)}, "级别变了几次": sum(x != y for x, y in zip(levels, levels[1:])), "每条字节": round(each), "各会话字节每秒": sorted(rate), "重连次数": kicks}
            flip.on = False
            flip.join()
            for s in states:
                with open(s + ".cmd", "w") as fh:
                    fh.write("quiet")
            try:
                lab.wait_until("都收齐", lambda: every(seen(), lambda x: x[2] == o.routes, o.sessions), 90, 1)
                ok["收齐"] = True
            except Exception as e:
                info["没收齐"], ok["收齐"] = [x[2] for x in seen()], False
                print(e)
            st = [json.load(open(s)) for s in states]
            ok["没动过的会话一次没断"] = every(st[:steady], lambda s: s["drops"] == 0 and s["notify"] is None, steady)
            ok["每个会话都读得到保底的量"] = min(rate) >= FLOOR * 0.8
            ok["级别真的在来回变"] = info["级别变了几次"] >= o.secs / 2 and {"high", "critical"} <= set(levels)
            if d.pid():
                d.stop(timeout=60)
    finally:
        info["控制组"] = lab.oom_report(grp, time.time() - o.secs - 300)
        for _ in range(100):
            try:
                os.rmdir(grp)
                break
            except OSError:
                time.sleep(0.1)
    ok["没被杀"] = info["控制组"].get("memory.events", {}).get("oom_kill") == 0
    print(json.dumps(info, ensure_ascii=False))
    for x, y in ok.items():
        print("达标" if y else "不达标", x)
    if o.json:
        with open(o.json, "w") as fh:
            json.dump([info, ok], fh, ensure_ascii=False)
    sys.exit(0 if every(ok.values(), bool, 5) else 1)


if __name__ == "__main__":
    main()
