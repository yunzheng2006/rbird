#!/usr/bin/env python3
"""对端断开会话之后,我方多久发现、多久重新连上,逐次记。soak.py 用;单独运行是自检。

    python3 compat/bench/cuts.py                              自检
    python3 compat/bench/cuts.py 名字=soak的输出 …             列各份的次数、中位、最长

断开的报文正好丢在断路那几秒时,我方留着一条旧连接,要等内核重发撞上对端才知道(重发间隔加倍:约 13、27、53 秒
那几次),官方也这样。rbird 比同场的官方明显久才算有事,所以两份都记,超过官方最长值的那次留下抓包和两端日志。

时刻都取本机时钟:对端的是读到它那一行的时候,我方的是日志里的时刻(只到秒),所以相差一秒以内不算数。
"""
import collections
import datetime
import json
import os
import re
import shutil
import statistics
import subprocess
import sys
import threading
import time

LOST = re.compile(r"^(\S+ \S+) <\w+> (\S+): (Connection (?:lost|closed)|Received: |Error: |BFD session down|Neighbor lost)(.*)$")


class Pair:
    """把对端的 closed、connected 与我方日志里的断开配成一次一次的。只管配,不碰外面,好自检。"""

    def __init__(self):
        self.wait, self.mine, self.done = {}, collections.defaultdict(list), []

    def lost(self, k, t, why):
        w = self.wait.get(k)
        if w and w["found"] is None and t >= int(w["at"]) - 1:
            w["found"], w["why"] = max(0, t - int(w["at"])), why
        else:
            self.mine[k] = [(t, why)]

    def closed(self, k, t):
        w = {"cut": k, "at": t, "found": None, "back": None, "why": ""}
        # 我方先断的,日志在前面
        for x, why in self.mine.pop(k, []):
            if t - 3 <= x:
                w["found"], w["why"] = 0, why
        self.wait[k] = w

    def connected(self, k, t):
        w = self.wait.pop(k, None)
        if w:
            w["back"] = round(t - w["at"], 1)
            self.done.append(w)


class Cuts(threading.Thread):
    """r:shape.Rig;say:往输出里写一行;out:留现场的目录;slow:超过几秒才留;board:官方把最长值写在这个文件里。"""

    def __init__(self, r, say, out, slow, board, bird):
        super().__init__(daemon=True)
        self.r, self.say, self.out, self.slow, self.board, self.bird = r, say, out, slow, board, bird
        self.pair, self.at, self.pos, self.kept, self.stop, self.top, self.failed = Pair(), {k: 0 for k in r.feeds}, 0, 0, False, 0, ""
        self.recent = collections.deque(maxlen=4000)
        import shape

        for k in r.c.bgp:
            shape.ctl(r.sock, f"debug {k} {{ states, events }}")
        self.pos = os.path.getsize(r.log)
        os.mkdir(out + "/cap")
        # 只留报文头,20 MB 一个轮着写 10 个
        self.cap = shape.spawn([*r.net.d.pre, "tcpdump", "-Z", "root", "-i", "any", "-nn", "-s", "120", "-C", "20", "-W", "10", "-w", out + "/cap/bgp", "tcp port 179"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def scan(self):
        ev = []
        for k, f in self.r.feeds.items():
            new = f.seen[self.at[k]:]
            self.at[k] += len(new)
            ev += [(t, w, k, "") for t, w in new]
        with open(self.r.log, errors="replace") as f:
            f.seek(self.pos)
            text = f.read()
        text = text[: text.rfind("\n") + 1]
        self.pos += len(text.encode(errors="replace"))
        for m in map(LOST.match, text.split("\n")):
            if m and m[2] in self.r.feeds:
                ev.append((datetime.datetime.fromisoformat(m[1]).timestamp(), "lost", m[2], (m[3] + m[4])[:60]))
        for t, w, k, why in sorted(ev, key=lambda e: e[0]):
            self.recent.append((t, w, k, why))
            if w == "lost":
                self.pair.lost(k, t, why)
            elif w in ("closed", "connected"):
                getattr(self.pair, w)(k, t)
        for w in self.pair.done:
            self.say(**{**w, "at": time.strftime("%H:%M:%S", time.gmtime(w["at"]))})
            self.judge(w)
        self.pair.done.clear()

    def judge(self, w):
        n = max(w["found"] or 0, w["back"])
        if self.bird:
            if n > self.top:
                self.top = n
                if self.board:
                    with open(self.board + ".new", "w") as f:
                        f.write(str(n))
                    os.rename(self.board + ".new", self.board)
            return
        try:
            with open(self.board) as f:
                most = float(f.read())
        except (OSError, ValueError):
            most = 0
        # 官方的最长值越跑越大,开头还小的时候多留几份没关系,最多 10 份
        if n > max(most, self.slow) and self.kept < 10:
            self.kept += 1
            to = f"{self.out}/slow.{self.kept}"
            time.sleep(2)  # 抓包有缓冲
            shutil.copytree(self.out + "/cap", to)
            shutil.copy(self.r.log, to + "/dut.log")
            for i in self.r.net.near:
                shutil.copy(f"{self.r.tmp}/{i}.log", to)
            with open(to + "/events", "w") as f:
                f.writelines(json.dumps(e, ensure_ascii=False) + "\n" for e in self.recent)
            self.say(slow=w["cut"], took=n, official=most, kept=to)

    def run(self):
        try:
            while not self.stop:
                time.sleep(1)
                self.scan()
        except Exception as e:  # 不能悄悄停掉:后面的断开就都没记
            self.failed = repr(e)
            self.say(cuts_failed=self.failed)

    def close(self):
        self.stop = True
        self.join(30)
        self.cap.terminate()
        self.cap.wait()
        # 到结束还没连回来的也算一笔
        for k, w in self.pair.wait.items():
            self.say(cut=k, at=time.strftime("%H:%M:%S", time.gmtime(w["at"])), found=w["found"], back=None, waited=round(time.time() - w["at"], 1))


def table(paths):
    for name, p in paths.items():
        v = []
        for line in open(p):
            try:
                x = json.loads(line)
            except ValueError:
                continue
            if "cut" in x:
                v.append(x)
        for key, what in (("found", "我方发现"), ("back", "重新连上")):
            y = [x[key] for x in v if x[key] is not None]
            if y:
                print(f"{name} {what}:{len(y)} 次,中位 {statistics.median(y):.1f},超过 25 秒 {sum(i > 25 for i in y)},超过 40 秒 {sum(i > 40 for i in y)},最长 {max(y):.1f}")
        print(f"{name} 没连回来 {sum(x['back'] is None for x in v)},没配上我方日志 {sum(x['found'] is None for x in v)}")


def selftest():
    p = Pair()
    p.closed("当场", 100.4), p.lost("当场", 100, "x"), p.connected("当场", 105.2)
    p.closed("半开", 200.9), p.lost("半开", 255, "x"), p.connected("半开", 259.8)
    p.lost("我方先断", 300, "x"), p.closed("我方先断", 300.5), p.connected("我方先断", 304.5)
    p.lost("老早断过", 400, "x"), p.closed("老早断过", 450.0), p.lost("老早断过", 470, "y"), p.connected("老早断过", 475.0)
    p.connected("头一次连上", 500)
    p.closed("没回来", 600.0)
    got = [(w["cut"], w["found"], w["back"]) for w in p.done]
    print(got, list(p.wait))
    assert got == [("当场", 0, 4.8), ("半开", 55, 58.9), ("我方先断", 0, 4.0), ("老早断过", 20, 25.0)], got
    assert list(p.wait) == ["没回来"]
    for s, want in (
        ("2026-01-02 03:04:05 <TRACE> a_v4: Connection lost (Connection reset by peer)", "a_v4"),
        ("2026-01-02 03:04:05 <RMT> a_v4: Error: Hold timer expired", "a_v4"),
        ("2026-01-02 03:04:05 <TRACE> a_v4: Connected", None),
    ):
        m = LOST.match(s)
        assert (m and m[2]) == want, s


if __name__ == "__main__":
    a = dict(x.split("=", 1) for x in sys.argv[1:])
    table(a) if a else selftest()
