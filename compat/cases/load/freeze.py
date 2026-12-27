"""进程或整机停住一段时间再恢复:会话断不断、内核路由删了几条、多久恢复。对端始终是官方 bird。

  python3 -B compat/cases/load/freeze.py --out 目录 [--stall 8,60,130] [--reps 3] [--jobs 12]   全部组合,官方与被测各跑
  python3 -B compat/cases/load/freeze.py --one rbird,130,host,1 --out 目录                        只跑一次
proc:只有守护进程停住,对端的报文照样进套接字,醒来时有积压。
停 0 秒:本端不停,只看对端真断时多快断开。
host:整机停住(虚拟机被宿主抢占),期间收发全丢,醒来时没有积压。
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "../../harness"), os.path.join(HERE, "..")]
import lab  # noqa: E402
import routemon  # noqa: E402
from common import every, head, link  # noqa: E402

BFD = 'protocol bfd { interface "*" { min rx interval 250 ms; min tx interval 250 ms; multiplier 4; }; }\n'
DBG = "debug protocols { states, events };\n"
# 名字:对端保持时间、会话选项
KIND = {
    "h90": (90, ""),
    "h180": (180, ""),
    "gr90": (90, "graceful restart on;"),
    "gr180": (180, "graceful restart on;"),
    "bfdtwo": (180, "bfd on;"),
    "bfdgr": (180, "bfd on; graceful restart on;"),
    "bfdsoft": (180, "bfd graceful; graceful restart on;"),
    # 对端应答 BFD,但它的 BGP 不跟着断:停住期间对端不会先关连接,只看我方怎么对待积压里的 Down
    "bfdone": (240, "bfd on;"),
    "bfdonegr": (240, "bfd on; graceful restart on;"),
}
# 反例:停住期间对端真的没了(报文不通 / 进程被杀),恢复后必须断,不能一直等
GONE = {"cut": (240, "bfd on;"), "killed": (240, "bfd on;")}
ALL = {**KIND, **GONE}
ONE_SIDED = ("bfdone", "bfdonegr")
N = 40


def one(impl, stall, mode, rep, out):
    dut, peers = head(1) + DBG + BFD + "protocol static own { ipv4; route 203.0.113.0/24 unreachable; }\nprotocol kernel k { ipv4 { export where source != RTS_DEVICE; }; kernel table 3100; scan time 10; }\n", {}
    areas = ""
    for i, (n, (hold, opt)) in enumerate(ALL.items(), 1):
        a, b = f"10.0.{i}.1", f"10.0.{i}.2"
        dut += f'protocol bgp {n} {{ local {a} as 64500; neighbor {b} as {64500 + i}; {opt} ipv4 {{ import all; export where proto = "own"; }}; }}\n'
        many = " ".join(f"route 198.18.{i}.{x}/32 unreachable;" for x in range(N))
        bfd = BFD
        if n in ONE_SIDED:
            opt, bfd = opt.replace("bfd on;", ""), BFD.replace("}; }\n", f"}}; neighbor {a} dev \x22eth0\x22; }}\n")
        peers[n] = head(i + 1) + DBG + bfd + f"protocol static s {{ ipv4; {many} }}\n" + f'protocol bgp b {{ local {b} as {64500 + i}; neighbor {a} as 64500; hold time {hold}; {opt} ipv4 {{ import all; export where proto = "s"; }}; }}\n'
        if i < 3 or n in GONE:  # 前两条:没开 BFD、开 BFD;反例那两条:没开 BFD,看停顿期间真没了要多久撤
            o = f'interface "e{i}" {{ type ptp; hello 10; dead 40; {"bfd yes;" if i == 2 else ""} }};'
            areas += o
            peers[n] += f"protocol ospf v2 o {{ ipv4 {{ import none; export none; }}; area 0 {{ stubnet 198.19.0.{i}/32; {o.replace(chr(34) + 'e' + str(i), chr(34) + 'eth0')} }}; }}\n"
    dut += f"protocol ospf v2 o {{ ipv4 {{ import all; export none; }}; area 0 {{ {areas} }}; }}\n"
    if stall < 0:
        # 只查配置,不建网络
        for n, c in {"dut": dut, **peers}.items():
            with open(f"{out}/{n}.conf", "w") as f:
                f.write(c)
        return
    with lab.Lab() as l:
        r = l.node("r")
        ds = {}
        for i, n in enumerate(ALL, 1):
            p = l.node(n)
            link(r, p, f"e{i}", "eth0", [f"10.0.{i}.1/30"], [f"10.0.{i}.2/30"], i)
            ds[n] = p.daemon("bird", peers[n])
        d = r.daemon(impl, dut)
        # 反例那两条会话的路由单独看,不算进"是否恢复"
        lost = [f"198.18.{i}." for i, n in enumerate(ALL, 1) if n in GONE] + [f"198.19.0.{i}" for i, n in enumerate(ALL, 1) if n in GONE]
        nbr = lambda i, x: bool(re.search(rf"Full/.*\be{i}\b", x))
        kern = lambda: "\n".join(x for x in r.routes(3100).split("\n") if not any(y in x for y in lost))
        est = lambda n, s: bool(re.search(rf"^{n} .*Established", s, re.M))
        estab = lambda names: every(names, lambda n, s=d("show protocols").text: est(n, s), len(names))
        up = lambda: estab(KIND) and every((1, 2), lambda i, x=d("show ospf neighbors").text: nbr(i, x), 2)
        # 另有:自己的静态 1,两台的 stub 2,四条 OSPF 链路的网段 4
        whole = N * len(KIND) + 7
        good = lambda: up() and len(kern().splitlines()) == whole
        try:
            lab.wait_until("全部建立", lambda: good() and estab(GONE) and d("show ospf neighbors").text.count("Full/") == 4, 90, 0.3)
        except lab.Timeout:
            k = kern().splitlines()
            raise lab.Timeout("没有全部建立:\n" + d("show protocols").text + "\n" + d("show ospf neighbors").text + f"\n内核路由 {len(k)} 条,应有 {whole};不是 198.18 的:{[x for x in k if '198.18.' not in x]}") from None
        time.sleep(12)
        before = kern()
        mon = routemon.Mon(r)
        at, at_p = len(d.log()), {n: len(x.log()) for n, x in ds.items()}
        if mode == "host":
            r.sh(["nft", "add table inet z; add chain inet z i { type filter hook input priority 0; policy drop; }; add chain inet z o { type filter hook output priority 0; policy drop; }"])
        if stall:
            d.signal(signal.SIGSTOP)
        time.sleep(stall / 2)
        l.nodes["cut"].sh(["nft", "add table inet z; add chain inet z i { type filter hook input priority 0; policy drop; }; add chain inet z o { type filter hook output priority 0; policy drop; }"])
        ds["killed"].kill()
        time.sleep(stall / 2)
        if mode == "host":
            r.sh(["nft", "delete table inet z"])
        if stall:
            d.signal(signal.SIGCONT)
        t0, back = time.monotonic(), None
        wall = time.time()
        # 每条会话三段:最后一次不在 Established、路由没收全、内核没补齐,各是恢复后第几秒
        last, recv, inst, out_at = {}, {}, {}, {}
        while time.monotonic() - t0 < 240:
            now = time.monotonic() - t0
            k = kern()
            s = d("show protocols all").text
            for i, n in enumerate(KIND, 1):
                on = est(n, s)
                if not on:
                    last[n] = round(now, 1)
                part = s.split(f"\n{n} ", 1)[-1].split("Routes:", 1)[-1].split("\n", 1)[0]
                if not on or f" {N} imported" not in part:
                    recv[n] = round(now, 1)
                if k.count(f"198.18.{i}.") < N:
                    inst[n] = round(now, 1)
            on = d("show ospf neighbors").text
            for i, n in enumerate(ALL, 1):
                if n in GONE and f"{n}-ospf" not in out_at and not nbr(i, on):
                    out_at[f"{n}-ospf"] = round(now, 1)
            for n in GONE:
                if n not in out_at and not est(n, s):
                    out_at[n] = round(now, 1)
            if k == before and up():
                back = back or now
                if now - back > 30 and (len(out_at) == 2 * len(GONE) or now > 60):  # 稳住 30 秒才算恢复
                    break
            else:
                back = None
            time.sleep(0.2)
        heard = mon.stop()  # 听漏了就抛错,这次不算
        gone = list(heard.gone(table=3100).elements())
        # 最少剩几条按通知逐条推,不靠每 0.2 秒看一眼
        want = {n for af, tb, n, _ in heard.before if tb == 3100 and af == 4 and not any(n.startswith(y) for y in lost)}
        low = len(want) - heard.short(want, 3100)[0]
        # 恢复后 BFD 重新到 Up 用了几秒(最后一次);没掉过的不列
        bfd = {}
        for i, n in enumerate(ALL, 1):
            m = re.findall(rf"^(\S+ \S+) .*Session to 10\.0\.{i}\.2 changed state from \S+ to (\S+)", d.log()[at:], re.M)
            if m:
                bfd[n] = round(datetime.datetime.fromisoformat(m[-1][0]).timestamp() - wall, 1) if m[-1][1] == "Up" else "没回来"
        res = {
            "sha256": hashlib.sha256(open(d.bin, "rb").read()).hexdigest(), "gone": out_at, "bfd": bfd,
            "impl": impl, "stall": stall, "mode": mode, "rep": rep, "kernel_low": low, "back": back and round(back, 1),
            "del": {n: sum(x.startswith(f"198.18.{i}.") for x in gone) for i, n in enumerate(ALL, 1)},
            "del_ospf": sum(x.startswith("198.19.") for x in gone), "last_down": last, "recv": recv, "inst": inst, "resumed": wall, "same": kern() == before,
        }
        base = f"{out}/{impl}-{stall}-{mode}-{rep}"
        with open(base + ".log", "w") as f:
            f.write(d.log()[at:])
            for n, x in ds.items():
                f.write(f"\n=== 对端 {n}\n{x.log()[at_p[n]:]}")
        with open(base + ".json", "w") as f:
            json.dump(res, f)
        with open(base + ".mon", "w") as f:
            f.writelines(f"{e.at:.3f} {e.op} {e.table} {e.net} {sorted(e.hops)}\n" for e in heard.events)


def many(impl, stall, mode, count, out):
    """许多条 OSPF 链路(可读的套接字多于一轮能取的 64 个):停住再恢复,邻居掉了几个。"""
    ifs = lambda: "".join(f'interface "m{i}" {{ type ptp; hello 10; dead 40; }}; ' for i in range(count))
    cf = lambda n, x: head(n) + "debug protocols { states, events };\n" + f"protocol ospf v2 o {{ ipv4 {{ import all; export none; }}; area 0 {{ stubnet 198.19.0.{n}/32; {x} }}; }}\nprotocol kernel k {{ ipv4 {{ export all; }}; kernel table 3100; }}\n"
    with lab.Lab() as l:
        r, p = l.node("r"), l.node("p")
        for i in range(count):
            r.ip(f"link add m{i} type veth peer name m{i} netns {p.p.pid}")
            r.up(f"m{i}", f"10.1.{i}.1/30")
            p.up(f"m{i}", f"10.1.{i}.2/30")
        p.daemon("bird", cf(2, ifs()))
        d = r.daemon(impl, cf(1, ifs()))
        full = lambda: d("show ospf neighbors").text.count("Full/")
        lab.wait_until("全部 Full", lambda: full() == count, 120, 0.5)
        time.sleep(15)
        at = len(d.log())
        if mode == "host":
            r.sh(["nft", "add table inet z; add chain inet z i { type filter hook input priority 0; policy drop; }; add chain inet z o { type filter hook output priority 0; policy drop; }"])
        d.signal(signal.SIGSTOP)
        time.sleep(stall)
        if mode == "host":
            r.sh(["nft", "delete table inet z"])
        d.signal(signal.SIGCONT)
        t0, low, last = time.monotonic(), count, 0.0
        while time.monotonic() - t0 < 60:
            n = full()
            low = min(low, n)
            if n < count:
                last = time.monotonic() - t0
            elif time.monotonic() - t0 - last > 20:
                break
            time.sleep(0.2)
        log = d.log()[at:]
        print(impl, f"{count} 条链路,停 {stall} 秒,{mode}:最少剩 {low} 个 Full,最后一次不全在第 {last:.1f} 秒,失联日志", log.count("Inactivity timer expired"), flush=True)
        with open(f"{out}/many-{impl}-{stall}-{mode}.log", "w") as f:
            f.write(log)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--one")
    ap.add_argument("--stall", default="0,8,60,130")
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--first", type=int, default=0, help="从第几次编号起,接着上一批补")
    ap.add_argument("--jobs", type=int, default=12)
    ap.add_argument("--links", type=int, default=0, help="改做另一项:这么多条 OSPF 链路")
    o = ap.parse_args()
    os.makedirs(o.out, exist_ok=True)
    if o.links:
        for s in o.stall.split(","):
            for m in ("proc", "host"):
                for i in ("bird", "rbird"):
                    many(i, int(s), m, o.links, o.out)
        return
    if o.one:
        i, s, m, k = o.one.split(",")
        one(i, int(s), m, int(k), o.out)
        return
    todo = [(i, int(s), m, k) for k in range(o.first, o.first + o.reps) for s in o.stall.split(",") for m in (("proc", "host") if int(s) else ("proc",)) for i in ("bird", "rbird")]

    def go(c):
        time.sleep(todo.index(c) % o.jobs * 0.3)
        p = subprocess.run([sys.executable, "-B", os.path.abspath(__file__), "--out", o.out, "--one", ",".join(map(str, c))], capture_output=True, text=True)
        return c, p.returncode, p.stderr[-400:]

    with ThreadPoolExecutor(o.jobs) as ex:
        for c, rc, err in ex.map(go, todo):
            if rc:
                print("没跑成", c, err)
    rows = []
    for c in todo:
        try:
            with open(f"{o.out}/{'-'.join(map(str, c))}.json") as f:
                rows.append(json.load(f))
        except OSError:
            pass
    rows.sort(key=lambda r: (r["stall"], r["mode"], r["impl"], r["rep"]))
    print("停几秒 方式 实现 次 | 每条会话删的内核路由 " + "/".join(ALL) + " | OSPF 删 | 最少剩 | 多久全恢复 | 会话:重连/收全/内核补齐(秒,没断过的不列)")
    for r in rows:
        print(r["stall"], r["mode"], r["impl"], r["rep"], "|", "/".join(str(r["del"][n]) for n in ALL), "|", r["del_ospf"], "|", r["kernel_low"], "|", r["back"], "|", " ".join(f"{n}:{r['last_down'].get(n, 0)}/{r['recv'].get(n, 0)}/{r['inst'].get(n, 0)}" for n in KIND if n in r["last_down"] or n in r["recv"] or n in r["inst"]) or "都没断", "" if r["same"] else "最后内核路由与之前不同", "| BFD 重新 Up:", r["bfd"], "| 对端真没了,多久断:", {n: r["gone"].get(n, "没断") for g in GONE for n in (g, g + "-ospf")})
    for i in ("bird", "rbird"):
        print(i, "程序 sha256", {r["sha256"] for r in rows if r["impl"] == i})


main()
