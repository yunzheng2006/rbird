#!/usr/bin/env python3
"""首台形状下,去邻居的主机路由多久写进内核(KRN-027)。

  python3 -B compat/cases/load/firstkrt.py [--times 5] [--json 文件] bird 名字=程序 …
  python3 -B compat/cases/load/firstkrt.py --judge 文件 …          只按已有的数判

形状:被测连同全部线程绑在 0 号核,同一个核上另有每 100 毫秒忙 10 毫秒的旁路负载。一家上游两族各一路全表,几乎全是最优;
骨干 iBGP 若干条(--bone),每条只往外发十来条(--sent),其中两条是反射器,另送来几十万条落选的;还有 3 条会话一直连不上。整张表写进主表。
OSPF 邻居在另一个接口上。对端、旁听都在别的核。每遍每份程序重新搭一次,次序轮换。

每遍依次量:
  重灌    上游断开重连,其间每半秒放出一条静态 /32,从下命令到写进内核。只认内核正在写上游那张表时放出的
  撤销    关掉上游,半秒后放出一条、紧跟着放出 3000 条,各自(后者看最后一条)多久写进内核;上游的撤完之后才放出的不算
  瞬断    OSPF 那个接口关掉马上打开、隔 1 秒打开、停住进程让两条通知一起到,三条 /32 各缺多久。平时各 3 次;
          重灌和撤销刚开始 3 秒时,前两种各 1 次

判据(出自 docs/REQUIREMENTS.md KRN-027,跑前写死,出数后不改):
  重灌    中位、最长都不超过"1 秒"与"同场官方的 1.5 倍"中较大的
  撤销    中位、最长都不超过 1 秒,且中位不慢于同场官方;官方自己也超过 1 秒的不判,原始数报协调者
  瞬断    逐种、逐条路由:中位超过官方 1.5 倍且多出 0.5 秒以上,或超过 5 秒的次数单侧 Fisher p<0.05,算更差
作废重跑(只看环境,不看快慢):旁听丢过通知或落后超过 0.05 秒,上游多断过,旁路负载实得不到八成。
次数不够(重灌 30、撤销 5、平时瞬断 15、忙时瞬断 5)不给结论。
反证:--freeze 1.5 让 rbird 每 3 秒停住 1.5 秒,重灌或撤销必须不过。
退出码:0 过,1 不过,2 有要协调者定的,3 次数不够或作废太多。独占虚拟机,至少 4 个核、8 GB 内存。
"""
import argparse
import collections
import json
import math
import os
import re
import signal
import socket
import statistics
import struct
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
HOSTS, FEW = 240, 3000
BONE, SENT = 8, 10  # 骨干 iBGP 几条、每条往外发几条;--bone、--sent 可改
FLAPS = {"瞬断": "", "断 1 秒": "sleep 1;", "两条一起到": ""}
WHAT = {"192.0.2.102": "OSPF 学来的", "192.0.2.202": "静态的", "192.0.2.103": "OSPF 优先静态兜底"}
NEED = {"重灌": 30, "撤销": 5, "平时": 15, "忙时": 5}
SIDE = "import time\nn=time.monotonic()\nwhile 1:\n e=time.thread_time()+0.01\n while time.thread_time()<e: pass\n n=max(n+0.1,time.monotonic())\n time.sleep(max(0,n-time.monotonic()))\n"


def quiet(path):
    """旁听:除 /32 以外的路由最近一次变是什么时候。只用来知道该不该去整表核对,不拿它计时。"""
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
    s.setsockopt(socket.SOL_SOCKET, 33, 1 << 28)
    s.bind((0, 1 << 6 | 1 << 10))
    s.settimeout(0.05)
    last = told = time.monotonic()
    while True:
        try:
            b = s.recv(1 << 14)
            if len(b) > 28 and b[17] != 32:
                last = time.monotonic()
        except TimeoutError:
            pass
        except OSError:
            last = time.monotonic()
        if (now := time.monotonic()) - told > 0.1:
            told = now
            with open(path + ".new", "w") as f:
                f.write(repr(last))
            os.replace(path + ".new", path)


def config(o, head):
    t = "hold time 240; connect delay time 1; connect retry time 1; error wait time 1, 2;"
    bgp = lambda n, ip, asn, i4, i6, out: f"protocol bgp {n} {{ local 203.0.113.1 as 64500; neighbor {ip} as {asn}; {t} ipv4 {{ import {i4}; export {out}; }};" + (f" ipv6 {{ import {i6}; export none; }};" if i6 else "") + " }\n"
    ospf = 'protocol ospf v2 o { ipv4 { import all; export none; }; area 0 { interface "eth0" { type ptp; hello 1; dead 4; }; interface "lo0" { stub; }; }; }\n'
    # 落选的靠本地优先级压低
    low = "filter { bgp_local_pref = 50; accept; }"
    out = 'where proto = "own"'
    c = head(1) + "protocol kernel k4 { scan time 60; ipv4 { import none; export where source != RTS_DEVICE && proto != \"own\"; }; }\nprotocol kernel k6 { scan time 60; ipv6 { import none; export where source != RTS_DEVICE; }; }\n"
    c += "protocol static own { ipv4;\n" + "".join(f"route 100.64.{i}.0/24 unreachable;\n" for i in range(SENT)) + "}\n"
    c += "".join(f"protocol static h{i} {{ disabled; ipv4 {{ preference 250; }}; route 198.51.100.{i}/32 via 192.0.2.2; }}\n" for i in range(HOSTS))
    c += "protocol static few { disabled; ipv4 { preference 250; };\n" + "".join(f"route 10.3.{i >> 8}.{i & 255}/32 via 192.0.2.2;\n" for i in range(FEW)) + "}\n"
    c += "protocol static s { ipv4 { preference 250; }; route 192.0.2.202/32 via 192.0.2.2; }\nprotocol static fb { ipv4 { preference 140; }; route 192.0.2.103/32 via 192.0.2.2; }\n" + ospf
    c += bgp("up", "203.0.113.10", 64510, "all", "all", out)
    c += "".join(bgp(f"b{i}", f"203.0.113.{20 + i}", 64500, low if i < 2 else "all", low if i < 2 else "", out) for i in range(BONE))
    # 前两个地址上没有主机,第三个有主机但不听
    c += "".join(bgp(f"dead{i}", ip, 64600 + i, "all", "", out) for i, ip in enumerate(["203.0.113.200", "203.0.113.201", "203.0.113.90"]))
    return c, head(2) + ospf


def peers(o, head, nets, nets6):
    """骨干那 10 个,一个进程:前两个送落选的,其余只收。"""
    show = lambda b, af: f"{socket.inet_ntop(af, b[1:].ljust(4 if af == 2 else 16, bytes(1)))}/{b[0]}"
    c = head(3) + "protocol static r4 { ipv4;\n" + "".join(f"route {show(x, 2)} unreachable;\n" for x in nets(o.v4)[:o.refl]) + "}\n"
    c += "protocol static r6 { ipv6;\n" + "".join(f"route {show(x, socket.AF_INET6)} unreachable;\n" for x in nets6(o.v6)[:o.refl6]) + "}\n"
    for i in range(BONE):
        c += f"protocol bgp p{i} {{ local 203.0.113.{20 + i} as 64500; neighbor 203.0.113.1 as 64500; hold time 240; connect delay time 1; connect retry time 1; error wait time 1, 2; "
        c += 'ipv4 { import none; export where proto = "r4"; next hop self; }; ipv6 { import none; export where proto = "r6"; next hop self; }; }\n' if i < 2 else "ipv4 { import all; export none; }; }\n"
    return c


class Void(Exception):
    """环境不合格,这一遍重跑。"""


def once(o, impl, prog):
    import lab
    import routemon
    from common import head, link
    from swap import hop, hop6, nets, nets6, threads

    os.environ["RBIRD"] = prog
    whole = os.sched_getaffinity(0)
    mine, ear = {min(whole)}, {max(whole)}
    rest, me, swap = whole - mine - ear, os.path.abspath(__file__), os.path.join(HERE, "swap.py")
    out = {"重灌": [], "撤销一条": [], "撤销几千条": [], "瞬断": [], "段": []}
    os.sched_setaffinity(0, rest)
    try:
        with lab.Lab() as l:
            a, b, f = l.node("a"), l.node("b"), l.node("f")
            for n in (a, b, f):
                os.sched_setaffinity(n.p.pid, rest)
            link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"], 1)
            up = "203.0.113.10"
            up6 = str(hop6(up, 0))
            theirs = [up] + [f"203.0.113.{20 + i}" for i in range(BONE)] + ["203.0.113.90"]
            link(a, f, "eth1", "eth1", ["203.0.113.1/24", "2001:db8::1/64"], [x + "/24" for x in theirs] + [up6 + "/64", "2001:db8::20/64"], 2)
            a.dummy("lo0", "192.0.2.101/32")
            b.dummy("lo0", "192.0.2.102/32", "192.0.2.103/32")
            conf, near = config(o, head)
            b.daemon("bird", near)
            f.daemon("bird", peers(o, head, nets, nets6))
            feed, still = f"{f.dir}/up", f"{a.dir}/still"
            f.ask(op="spawn", argv=["python3", "-B", swap, "sender", up, "64510", "203.0.113.1", str(o.v4), feed, f"v6={o.v6}"], cwd="/", output=f"{f.dir}/erru")
            a.ask(op="spawn", argv=["python3", "-B", me, "quiet", still], cwd="/", output=f"{a.dir}/errq")
            lab.wait_until("旁听起来", lambda: os.path.exists(still), 10)
            d = a.daemon(impl, conf, start=False)
            os.sched_setaffinity(a.p.pid, mine)
            d.start()
            os.sched_setaffinity(a.p.pid, rest)
            pid = d.pid()
            if any(os.sched_getaffinity(int(x)) != mine for x in os.listdir(f"/proc/{pid}/task")):
                raise lab.Fail("被测没绑在那一个核上")

            def count(gw):
                return int(a.sh(["python3", "-B", swap, "fibcount", gw], timeout=90).split()[0])

            def settle(full, since, most=600):
                """静了 2 秒才整表核对一次,核对过才算完;整表倒会和写的抢锁。"""
                tried = 0.0

                def look():
                    nonlocal tried
                    last, now = float(open(still).read()), time.monotonic()
                    if now - max(last, since, tried) < 2:
                        return False
                    ok = [count(up), count(up6)] == ([o.v4, o.v6] if full else [0, 0])
                    tried = time.monotonic()
                    return ok

                lab.wait_until("内核写齐" if full else "内核撤完", look, most, 0.2)

            settle(True, time.monotonic(), 900)
            state = d("show protocols").text
            if len(re.findall(r"^b\d+ .*Established", state, re.M)) != BONE or re.search(r"^dead\d .*Established", state, re.M):
                raise lab.Fail("会话形状不对:\n" + "\n".join(x for x in state.split("\n") if re.match(r"(b|dead|up)\d* ", x)))
            drops = lambda: json.load(open(feed))["drops"]
            side = a.ask(op="spawn", argv=["taskset", "-c", str(min(whole)), "python3", "-c", SIDE], cwd="/", output="/dev/null")["pid"]
            time.sleep(3)
            down0, side0, begun, asked = drops(), sum(threads(side).values()), time.monotonic(), 0
            over = threading.Event()

            def freeze():
                while not over.wait(1.5):
                    os.kill(pid, signal.SIGSTOP)
                    time.sleep(o.freeze)
                    os.kill(pid, signal.SIGCONT)

            if o.freeze and impl == "rbird":
                threading.Thread(target=freeze, daemon=True).start()

            def listen():
                m = routemon.Mon(a, tight=0.05)
                os.sched_setaffinity(m.p.pid, ear)
                return m

            def heard(m):
                try:
                    return m.stop()
                except routemon.Invalid as e:
                    raise Void(str(e))

            isup = lambda e: e.op != "del" and any(x[1] in (up, up6) for x in e.hops)
            mass = lambda e: not e.net.endswith("/32")
            first = lambda r: {e.net: e.at for e in reversed(r.events) if e.op != "del" and not mass(e)}

            def back():
                t = time.monotonic()
                d("enable up")
                settle(True, t)
                time.sleep(2)

            try:
                # 重灌
                mon, sent, t0, done = listen(), [], time.monotonic(), threading.Event()
                d("restart up")
                asked += 1
                fail = []

                def waiter():
                    try:
                        time.sleep(5)
                        settle(True, t0)
                    except Exception as e:  # noqa: BLE001
                        fail.append(e)
                    done.set()

                w = threading.Thread(target=waiter)
                w.start()
                for i in range(HOSTS):
                    if done.wait(max(0, t0 + 0.5 * (i + 1) - time.monotonic())):
                        break
                    sent.append((time.time(), f"198.51.100.{i}/32"))
                    d(f"enable h{i}")
                w.join()
                if fail:
                    raise fail[0]
                time.sleep(1)
                r, z = heard(mon), time.time() - (time.monotonic() - t0)
                fill, at = [e.at for e in r.events if mass(e) and isup(e)], first(r)
                gone = [e.at for e in r.events if mass(e) and not isup(e)]
                lost = [n for _, n in sent if n not in at]
                if lost or not fill:
                    raise lab.Fail(f"没写进内核:{lost[:5]};灌了 {len(fill)} 条")
                out["重灌"] = [round(at[n] - t, 3) for t, n in sent if fill[0] <= t <= fill[-1]]
                out["段"].append({"重灌": [round(x - z, 2) for x in (fill[0], fill[-1])], "先撤": [round(x - z, 2) for x in (gone[0], gone[-1])] if gone else [], "撤灌之外": [round(at[n] - t, 3) for t, n in sent if not fill[0] <= t <= fill[-1]]})
                for i in range(len(sent)):
                    d(f"disable h{i}")
                time.sleep(2)
                # 撤销
                for _ in range(o.pulls):
                    mon, t0 = listen(), time.time()
                    m0 = time.monotonic()
                    d("disable up")
                    asked += 1
                    time.sleep(0.5)
                    t1 = time.time()
                    d("enable h0")
                    t2 = time.time()
                    d("enable few")
                    settle(False, m0)
                    time.sleep(1)
                    r = heard(mon)
                    left, at = {}, first(r)
                    for e in r.events:
                        if mass(e):
                            left[e.net] = e
                    if len(left) != o.v4 + o.v6 or any(isup(e) for e in left.values()):
                        raise lab.Fail(f"撤销后内核不对:动了 {len(left)} 条")
                    end, few = max(e.at for e in left.values()), [v for n, v in at.items() if n.startswith("10.3.")]
                    if len(few) != FEW:
                        raise lab.Fail(f"几千条只写进 {len(few)} 条")
                    out["段"].append({"撤销": [round(x - t0, 2) for x in (min(e.at for e in r.events if mass(e)), end)], "放一条": round(t1 - t0, 2), "放几千条": round(t2 - t0, 2)})
                    if t1 < end:
                        out["撤销一条"].append(round(at["198.51.100.0/32"] - t1, 3))
                    if t2 < end:
                        out["撤销几千条"].append(round(max(few) - t2, 3))
                    d("disable h0")
                    d("disable few")
                    back()

                # 瞬断
                def have():
                    q = "".join(f"route get fibmatch {x}\n" for x in WHAT)
                    s = a.sh(["sh", "-c", f"printf '{q}' | ip -4 -force -batch - 2>/dev/null"], check=False)
                    return {x for x in WHAT if re.search(rf"^{re.escape(x)}(/32)? via ", s, re.M)}

                def flap(when, how):
                    lab.wait_until("三条都在", lambda: len(have()) == 3, 90, 0.2)
                    stop = (f"kill -STOP {pid};", f"; sleep 0.05; kill -CONT {pid}") if how == "两条一起到" else ("", "")
                    a.sh(["sh", "-c", f"{stop[0]} ip link set eth0 down; {FLAPS[how]} ip link set eth0 up{stop[1]}"])
                    t = last = lacking = time.monotonic()
                    miss = dict.fromkeys(WHAT, 0.0)
                    while (now := time.monotonic()) < t + 90 and not (now - lacking > 5 and now - t > 9):
                        x, at_ = have(), time.monotonic()
                        for n in WHAT:
                            if n not in x:
                                miss[n] += at_ - last
                                lacking = at_
                        last = at_
                        time.sleep(0.02)
                    out["瞬断"].append([when, how, {n: round(v, 3) for n, v in miss.items()}])

                for _ in range(3):
                    for how in FLAPS:
                        flap("平时", how)
                for how in ("瞬断", "断 1 秒"):
                    t = time.monotonic()
                    d("restart up")
                    asked += 1
                    time.sleep(3)
                    flap("重灌", how)
                    settle(True, t)
                    t = time.monotonic()
                    d("disable up")
                    asked += 1
                    time.sleep(3)
                    flap("撤销", how)
                    settle(False, t)
                    back()
            finally:
                over.set()
                time.sleep(o.freeze and 2)
            got = (sum(threads(side).values()) - side0) / (time.monotonic() - begun) / 0.1
            out["旁路实得"] = round(got, 2)
            if got < 0.8:
                raise Void(f"旁路负载只得到该得的 {got:.0%}")
            if drops() - down0 != asked:
                raise Void(f"上游断了 {drops() - down0} 次,应是 {asked}")
            d.stop(timeout=120)
    finally:
        os.sched_setaffinity(0, whole)
    return out


def fisher(a, n, b, m):
    """单侧:a/n 不多于 b/m 的话,出现 a 或更多的概率。"""
    return sum(math.comb(n, i) * math.comb(m, a + b - i) for i in range(a, min(n, a + b) + 1)) / math.comb(n + m, a + b)


def judge(rows):
    """rows:[(名字, 是不是官方, 结果)]。返回 (退出码, 要印的行)。"""
    got, names, lines, codes = collections.defaultdict(list), [], [], []
    for n, official, r in rows:
        n = "官方" if official else n
        if n not in names:
            names.append(n)
        for k in ("重灌", "撤销一条", "撤销几千条"):
            got[n, k] += r[k]
        for when, how, miss in r["瞬断"]:
            for x, v in miss.items():
                got[n, (when, how, WHAT[x])] += [v]
    say = lambda v: f"{len(v)} 次,中位 {statistics.median(v):.3f}、最长 {max(v):.3f}" if v else "没有数"
    cells = [(w, h, x) for w in ("平时", "重灌", "撤销") for h in FLAPS if w == "平时" or h != "两条一起到" for x in WHAT.values()]
    for k in ["重灌", "撤销一条", "撤销几千条", *cells]:
        o = got["官方", k]
        flap = isinstance(k, tuple)
        need = NEED[("平时" if k[0] == "平时" else "忙时") if flap else k[:2]]
        lines.append(f"{' '.join(k) if flap else k}  官方 {say(o)}")
        for n in names:
            if n == "官方":
                continue
            v = got[n, k]
            if min(len(v), len(o)) < need:
                verdict, c = f"次数不够(要 {need}),不判", 3
            elif flap:
                m, mo = statistics.median(v), statistics.median(o)
                p = fisher(sum(x > 5 for x in v), len(v), sum(x > 5 for x in o), len(o))
                bad = m > 1.5 * mo and m - mo > 0.5 or p < 0.05
                verdict, c = ("不过" if bad else "过") + f"(超过 5 秒 {sum(x > 5 for x in v)} 对 {sum(x > 5 for x in o)} 次,p={p:.3f})", int(bad)
            elif k == "重灌":
                a, b = max(1, 1.5 * statistics.median(o)), max(1, 1.5 * max(o))
                bad = statistics.median(v) > a or max(v) > b
                verdict, c = ("不过" if bad else "过") + f"(线 {a:.2f} / {b:.2f})", int(bad)
            elif max(o) > 1:
                verdict, c = f"官方自己也超过 1 秒,报协调者定。官方 {o},{n} {v}", 2
            else:
                bad = max(v) > 1 or statistics.median(v) > statistics.median(o)
                verdict, c = ("不过" if bad else "过") + "(线:1 秒,且中位不慢于官方)", int(bad)
            codes.append(c)
            lines.append(f"  {n} {say(v)}:{verdict}")
    code = 1 if 1 in codes else 3 if 3 in codes or not codes else 2 if 2 in codes else 0
    return code, lines + [f"结论:{ {0: '过', 1: '不过', 2: '有要协调者定的', 3: '次数不够,不给结论'}[code]}"]


def main():
    global BONE, SENT
    ap = argparse.ArgumentParser()
    for k, v in (("v4", 1000000), ("v6", 220000), ("refl", 200000), ("refl6", 70000), ("bone", BONE), ("sent", SENT), ("times", 5), ("pulls", 2)):
        ap.add_argument("--" + k, type=int, default=v)
    ap.add_argument("--freeze", type=float, default=0, help="反证:rbird 每 3 秒停住这么多秒")
    ap.add_argument("--json", default="", help="每遍的数追加到这里")
    ap.add_argument("--judge", action="store_true")
    ap.add_argument("progs", nargs="+")
    o = ap.parse_args()
    if o.bone < 3 or o.sent < 1:
        ap.error("--bone 至少 3(头两条是反射器),--sent 至少 1")
    BONE, SENT = o.bone, o.sent
    if o.judge:
        rows = [json.loads(x) for p in o.progs for x in open(p)]
    else:
        sys.path[:0] = [HERE, os.path.join(HERE, "../../harness"), os.path.join(HERE, "..")]
        progs = [("官方", "") if x == "bird" else tuple(x.split("=", 1)) for x in o.progs]
        rows, void = [], 0
        for t in range(o.times):
            for n, p in progs[t % len(progs):] + progs[:t % len(progs)]:
                while True:
                    began = time.monotonic()
                    try:
                        r = once(o, "rbird" if p else "bird", p)
                        break
                    except Void as e:
                        void += 1
                        print(f"第 {t + 1} 遍 {n} 作废重跑:{e}", flush=True)
                        if void > 6:
                            print(f"作废 {void} 遍,查环境")
                            sys.exit(3)
                rows.append((n, not p, r))
                line = json.dumps(rows[-1], ensure_ascii=False)
                print(f"第 {t + 1} 遍 {n} 用时 {time.monotonic() - began:.0f} 秒 {line}", flush=True)
                if o.json:
                    with open(o.json, "a") as fh:
                        fh.write(line + "\n")
        print(f"有效 {len(rows)} 遍,作废 {void} 遍")
    code, lines = judge(rows)
    print("\n".join(lines))
    sys.exit(code)


if __name__ == "__main__":
    if sys.argv[1:2] == ["quiet"]:
        quiet(sys.argv[2])
    main()
