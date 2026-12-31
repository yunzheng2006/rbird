"""去邻居的 /32 多久写进内核。WHO=bird|rbird。

一、整表重灌时(PART=1):另一个对端断开重连、重灌 N 条,其间每半秒放出一条新的 /32,量各自多久写进内核。放出之后
不再动它:马上又撤的话,写得慢的会被合并掉,正好量不到。
二、接口断一下(PART=2):内核会删掉经它的 /32,要靠守护进程重写。瞬断(关掉马上打开)和断 1 秒各几次,量缺多久。
三、两头抢着写时(PART=3):对端把 N 条全撤,同时放出几万条静态的,量撤销多久发完,和不放静态时比;撤销途中放出
一条、几千条静态的,量多久写进内核。每遍三种轮着来。
只出数,不判。内核对账间隔第二种设成 20 秒,缺到那么久就是靠对账才补上的;`GAP=0|1|2` 只做瞬断、断 1 秒,或停住进程时瞬断(两条通知必然一起到)。"""
import os
import re
import statistics
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../cases"))
from common import every, head, link  # noqa: E402

WHO, N = os.environ.get("WHO", "rbird"), int(os.environ.get("N", "300000"))
PART, M, WANT = os.environ.get("PART", "1"), 60, 30
SCAN = 20 if PART == "2" else 60
MANY, FEW, ROUNDS = 30000, 3000, int(os.environ.get("ROUNDS", "5"))
if PART == "2":
    N = 1000
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
OSPF = 'protocol ospf v2 o { ipv4 { import all; export none; }; area 0 { interface "eth0" { type ptp; hello 1; dead 4; }; interface "lo0" { stub; }; }; }'
# 平时走 OSPF 的,同一前缀另有一条优先级低的静态兜底:口恢复后先靠它补上,邻接重建后再换回
FALL = "" if PART != "2" else "protocol static fb { ipv4 { preference 140; }; route 192.0.2.103/32 via 192.0.2.2; }\n"
CONF = head(1).replace("log iso long;", "log iso long ms;") + f"""debug protocols {{ states, events }};
protocol kernel k4 {{ kernel table 3100; metric 640; scan time {SCAN}; ipv4 {{ export where source != RTS_DEVICE; }}; }}
{"".join(f"protocol static h{i} {{ disabled; ipv4 {{ preference 250; }}; route 198.51.100.{i}/32 via 192.0.2.2; }}{chr(10)}" for i in range(M))}protocol static s {{ ipv4 {{ preference 250; }}; route 192.0.2.202/32 via 192.0.2.2; }}
{FALL}{OSPF}
protocol static many {{ disabled; ipv4 {{ preference 250; }};
include "many.inc";
}}
protocol static few {{ disabled; ipv4 {{ preference 250; }};
include "few.inc";
}}
protocol bgp big {{ local 192.0.2.5 as 64500; neighbor 192.0.2.6 as 64501; {T} ipv4 {{ import all; export none; }}; }}
"""
NEAR = head(2) + OSPF
BIG = head(3) + f"""protocol static s {{ ipv4;
include "routes.inc";
}}
protocol bgp d {{ local 192.0.2.6 as 64501; neighbor 192.0.2.5 as 64500; {T} ipv4 {{ import none; export all; next hop self; }}; }}
"""


class Levels(threading.Thread):
    """每 0.2 秒问一次负载级别,记下变化的时刻。官方没有这条命令,不问。"""

    def __init__(self, d):
        super().__init__(daemon=True)
        self.d, self.seen, self.over = d, [], WHO != "rbird"
        self.start()

    def run(self):
        while not self.over:
            try:
                v = re.findall(r"(Memory|CPU) level:\s+(\S+)", self.d("show status load").text)
                m = v and (0, " ".join(f"{x} {y}" for x, y in v))
            except OSError:
                return
            if m and (not self.seen or self.seen[-1][1] != m[1]):
                self.seen.append((time.time(), m[1]))
            time.sleep(0.2)

    def since(self, a, b):
        """[a, b] 里的级别变化,连同 a 时的级别。"""
        was = [x for t, x in self.seen if t <= a][-1:]
        return was + [f"{t - a:.1f} 秒 {x}" for t, x in self.seen if a < t <= b]


say = lambda v: "没有" if not v else f"{len(v)} 次,中位 {statistics.median(v):.3f} 秒,最长 {max(v):.3f} 秒,超过 5 秒 {sum(x > 5 for x in v)} 次"


def run(t):
    import lab
    import routemon

    a, b, c = t.lab.node("a"), t.lab.node("b"), t.lab.node("c")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"], 1)
    link(a, c, "eth1", "eth1", ["192.0.2.5/30"], ["192.0.2.6/30"], 2)
    a.dummy("lo0", "192.0.2.101/32")
    b.dummy("lo0", "192.0.2.102/32", *(["192.0.2.103/32"] if FALL else []))
    local = lambda net, n: "".join(f"route {net}.{i >> 8}.{i & 255}/32 via 192.0.2.2;\n" for i in range(n))
    n3 = PART == "3"
    d = a.daemon(WHO, CONF, files={"many.inc": local("10.1", MANY if n3 else 1), "few.inc": local("10.3", FEW if n3 else 1)})
    b.daemon("bird", NEAR)
    big = c.daemon("bird", BIG, files={"routes.inc": "".join(f"route 20.{i >> 16}.{i >> 8 & 255}.{i & 255}/32 unreachable;\n" for i in range(N))})
    count = lambda: int(a.sh(["sh", "-c", "ip -4 route show table 3100 | wc -l"]))
    lab.wait_until("灌完", lambda: count() >= N + 2, 200, 1)
    time.sleep(3)
    bad = []

    def heard(mon):
        """旁听落后超过 0.05 秒,或者丢过通知:这遍作废,返回 None。"""
        try:
            r = mon.stop()
        except routemon.Invalid as e:
            bad.append(str(e))
            print(f"  {WHO} 作废一遍,重跑:{e}", flush=True)
            assert len(bad) <= 8, "作废的太多,这台机器现在量不准"
            return None
        print(f"  {WHO} 旁听最多落后 {r.late():.3f} 秒", flush=True)
        return r

    if PART == "1":
        lag, ask, took, slow, lv = {"撤的时候": [], "灌的时候": []}, [], [], [], Levels(d)
        while sum(map(len, lag.values())) < WANT and len(took) < 8:
            mon, sent = routemon.Mon(a, tight=0.05), []
            big("restart d")
            t0 = time.monotonic()
            for i in range(M):
                sent.append((time.time(), f"198.51.100.{i}/32"))
                d(f"enable h{i}")
                ask.append(time.time() - sent[-1][0])
                time.sleep(max(0, t0 + 0.5 * (i + 1) - time.monotonic()))
                # 撤完又灌齐就停
                if i % 4 == 3 and time.monotonic() - t0 > 5 and count() >= N + 2:
                    break
            lab.wait_until("又灌完", lambda: count() >= N + 2 + len(sent), 120, 0.5)
            r = heard(mon)
            if r:
                at_ = {e.net: e.at for e in reversed(r.events) if e.op != "del" and e.table == 3100}
                gone, back = ([e.at for e in r.events if e.net.startswith("20.") and (e.op == "del") == x] for x in (True, False))
                took.append((round(gone[-1] - gone[0], 1), round(back[-1] - back[0], 1)))
                for at, net in sent:
                    if gone[0] <= at <= gone[-1] and at < back[0]:
                        lag["撤的时候"].append(at_[net] - at)
                    elif back[0] <= at <= back[-1]:
                        lag["灌的时候"].append(at_[net] - at)
                z = time.time() - (time.monotonic() - t0)
                slow += [(at_[net] - at, f"第 {len(took)} 遍,断开后 {at - z:.2f} 秒放出、{at_[net] - z:.2f} 写进;内核里撤 {gone[0] - z:.2f} 到 {gone[-1] - z:.2f},灌 {back[0] - z:.2f} 到 {back[-1] - z:.2f}") for at, net in sent]
                print(f"  {WHO} 第 {len(took)} 遍负载级别 {lv.since(z, time.time())}", flush=True)
            for i in range(len(sent)):
                d(f"disable h{i}")
            time.sleep(2)
        for k, v in lag.items():
            print("原始 " + repr((WHO, "重灌", k, [round(x, 3) for x in v])), flush=True)
            print(f"{WHO} {k}:放出 /32 到写进内核 {say(v)}", flush=True)
        for x, text in sorted(slow, reverse=True)[:5]:
            print(f"  {WHO} 最慢的:{x:.3f} 秒,{text}", flush=True)
        lv.over = True
        print(f"{WHO} 作废 {len(bad)} 遍", flush=True)
        print(f"{WHO} 重灌 {N} 条 {len(took)} 遍,内核里撤、灌各用(秒) {took};enable 命令本身最长 {max(ask):.3f} 秒", flush=True)
        t.rec("重灌的遍数", len(took))
        d.stop()
        return
    # 灌的以外还有几条:静态的,加上 OSPF 自己的
    rest = count() - N
    if PART == "3":
        lv = Levels(d)
        out = {"只撤": [], "撤的同时放几万条静态": [], "放出一条": [], "放出几千条,最后一条": []}
        for k in range(ROUNDS):
            todo = ["只撤", "几万", "零散"]
            while todo:
                kind = todo[0]
                mon = routemon.Mon(a, tight=0.05)
                t0 = time.time()
                big("disable d")
                if kind == "几万":
                    d("enable many")
                if kind == "零散":
                    time.sleep(0.5)
                    at = time.time()
                    d(f"enable h{k}")
                    at2 = time.time()
                    d("enable few")
                extra = {"只撤": 0, "几万": MANY, "零散": 1 + FEW}[kind]
                lab.wait_until("撤完", lambda: abs(count() - rest - extra) <= 1, 200, 0.5)
                time.sleep(1)
                print(f"  {WHO} 第 {k} 遍 {kind}:负载级别 {lv.since(t0, time.time())}", flush=True)
                r = heard(mon)
                if r:
                    todo.pop(0)
                    gone = [e.at for e in r.events if e.op == "del" and e.net.startswith("20.")]
                    add = {e.net: e.at for e in reversed(r.events) if e.op != "del"}
                    assert len(gone) == N, f"撤了 {len(gone)} 条,应是 {N}"
                    if kind == "只撤":
                        out["只撤"].append(gone[-1] - t0)
                    elif kind == "几万":
                        out["撤的同时放几万条静态"].append(gone[-1] - t0)
                    else:
                        one, last = add[f"198.51.100.{k}/32"], max(v for x, v in add.items() if x.startswith("10.3."))
                        late = [x for x, v in (("一条", one), ("几千条", last)) if v > gone[-1]]
                        print(f"  {WHO} 第 {k} 遍:撤销从 {gone[0] - t0:.2f} 到 {gone[-1] - t0:.2f} 秒;一条 {one - at:.3f} 秒,几千条 {last - at2:.3f} 秒" + (f";{late}在撤完之后才写" if late else ""), flush=True)
                        out["放出一条"].append(one - at)
                        out["放出几千条,最后一条"].append(last - at2)
                for x in ("many", "few", f"h{k}"):
                    d(f"disable {x}")
                big("enable d")
                lab.wait_until("又灌完", lambda: abs(count() - N - rest) <= 1, 200, 0.5)
                time.sleep(2)
        lv.over = True
        print(f"{WHO} 作废 {len(bad)} 遍", flush=True)
        t.rec("每遍都撤干净,各几遍", {k: len(v) for k, v in out.items()})
        for name, v in out.items():
            print("原始 " + repr((WHO, "撤表", name, [round(x, 3) for x in v])), flush=True)
            print(f"{WHO} {name}:中位 {statistics.median(v):.3f} 秒,各遍 {[round(x, 3) for x in v]}", flush=True)
        d.stop()
        return
    # 二
    three = {"192.0.2.102/32": "OSPF 学来的", "192.0.2.202/32": "静态的", "192.0.2.103/32": "OSPF 优先、静态兜底的"}
    for name, gap, times in (("瞬断", "", 30), ("断 1 秒", "sleep 1;", 30), ("两条通知必然合并时", "", 15))[slice(None) if "GAP" not in os.environ else slice(int(os.environ["GAP"]), int(os.environ["GAP"]) + 1)]:
        out, firsts = {x: [] for x in three}, {x: [] for x in three}
        times = int(os.environ.get("TIMES", times))
        for _ in range(times):
            def have():
                o = a.sh(["ip", "-4", "route", "show", "table", "3100", "root", "192.0.2.0/24"])
                return every(three, lambda x: x[:-3] in o, 3)

            lab.wait_until("都在", have, 70, 0.2)
            n = len(d.log())
            # 停住进程,断开和恢复的通知就一定一起到:机器忙、被抢走时也会这样
            hold = (f"kill -STOP {d.pid()};", f"; sleep 0.05; kill -CONT {d.pid()}") if "合并" in name else ("", "")
            a.sh(["sh", "-c", f"{hold[0]} ip link set eth0 down; {gap} ip link set eth0 up{hold[1]}"])
            # 缺着的时间全加起来:先补上、随后又被撤掉的也算。都在了 5 秒、且至少看了 9 秒才停
            t0 = last = time.monotonic()
            miss, first, whole = dict.fromkeys(three, 0.0), {}, t0
            scene, seen, start = [], 0.0, time.time()
            while (now := time.monotonic()) < t0 + 70 and not (now - whole > 5 and now - t0 > 9):
                o = a.sh(["ip", "-4", "route", "show", "table", "3100", "root", "192.0.2.0/24"])
                at = time.monotonic()
                for x in three:
                    if x[:-3] in o:
                        first.setdefault(x, at - t0)
                    else:
                        miss[x] += at - last
                        whole = at
                last = at
                if at - seen >= 0.2:
                    # 现场:内核里有没有、去哪;我方表里选中谁的;写内核还欠多少
                    seen = at
                    k = next((y.split("192.0.2.103")[1].split(" metric")[0].strip() for y in o.split("\n") if "192.0.2.103" in y), "没有")
                    q = d("show route 192.0.2.103/32 primary").text
                    best = (re.search(r"\[(\w+) ", q) or [0, "没有"])[1]
                    owe = re.sub(r"\s+", " ", " ".join(re.findall(r"synced|behind.*|failed.*", d("show status kernel").text))) if WHO == "rbird" else ""
                    now_ = (k, {"o": "OSPF", "fb": "静态"}.get(best, best), owe[:80])
                    if not scene or scene[-1][1] != now_:
                        scene.append((round(at - t0, 1), now_))
                time.sleep(0.02)
            for x in three:
                out[x].append(miss[x])
                firsts[x].append(first.get(x, 70.0))
            log = d.log()[n:]
            if miss["192.0.2.103/32"] > 2:
                # 表里有而内核没有才是写内核的事;表里也没有,是协议自己还没重新送
                part = lambda who: sum(b[0] - a[0] for a, b in zip(scene, scene[1:] + [(last - t0, None)]) if a[1][0] == "没有" and a[1][1] == who)
                why = {"内核没有,表里是 OSPF": part("OSPF"), "内核没有,表里是静态": part("静态"), "表里也没有": part("没有")}
                print(f"  {WHO} {name} 第 {_} 次兜底那条缺 {miss['192.0.2.103/32']:.1f} 秒;{ {x: round(y, 1) for x, y in why.items()} };现场(秒, 内核, 表里选中, 欠) {scene[:14]}", flush=True)
                for ln in log.split("\n")[:60]:
                    print("    | " + ln[11:150], flush=True)
            print(f"  {WHO} {name}:OSPF 邻居变化 {len(re.findall('changed state', log))} 次,重算 {log.count('Starting routing table')} 次", flush=True)
            time.sleep(0.4 * _ % 1.7)
        for x, what in three.items():
            print("原始 " + repr((WHO, name, what, [round(y, 3) for y in out[x]])), flush=True)
            # 等满 70 秒还没有的记成 70
            assert max(firsts[x]) < 70, f"{name}:{what} /32 没有回来:{firsts[x]}"
            t.rec(f"{name}:{what} /32 每次都回来了", len(firsts[x]))
            print(f"{WHO} {name}:{what} /32,口恢复后总共缺 {say(out[x])};第一次补上 {say(firsts[x])}", flush=True)
    d.stop()
