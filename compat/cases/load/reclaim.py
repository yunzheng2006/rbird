#!/usr/bin/env python3
"""断线重连、撤掉一大片之后,空出来的内存还不还得回去:还多少、多久还、还的时候 BFD 与 OSPF 断不断、会不会一直还。

  python3 -B compat/cases/load/reclaim.py [--routes 500000] [--rounds 3]
两路灌表,每轮把一路断开重连;每轮之后静止 75 秒。--gone 时断开的那路隔一轮才连回来;--all 每轮改动一阵再全部重灌。BFD 50 毫秒 × 3、OSPF hello 1 秒 dead 4 秒一直开着。
官方同一套配置跑一遍,作常驻的对照。独占整台虚拟机跑。
"""
import argparse
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "../../harness"), os.path.join(HERE, "..")]
import lab  # noqa: E402
from common import head, link  # noqa: E402

BFD = 'protocol bfd b { interface "o0" { interval 50 ms; multiplier 3; }; }\n'


def ospf(rid):
    return f'protocol ospf v2 o {{ ipv4 {{ import all; export none; }}; area 0 {{ stubnet 198.18.255.{rid}/32 {{ cost 1; }}; interface "o0" {{ type ptp; cost 10; hello 1; dead 4; bfd yes; }}; }}; }}\n'


def heaps(pid):
    """各线程的堆(64 MB 对齐的匿名块)占着物理内存多少 MB,大的在前。堆顶那一整块不在归还之列,要靠线程自己缩。"""
    out, at = [], None
    for x in open(f"/proc/{pid}/smaps"):
        if m := re.match(r"([0-9a-f]+)-[0-9a-f]+ rw-p 00000000 00:00 0\s*(\S*)", x):
            at = int(m[1], 16) if not m[2] or m[2] == "[heap]" else None
            main_heap = m[2] == "[heap]"
        elif re.match(r"[0-9a-f]+-", x):
            at = None
        elif at is not None and x.startswith("Rss:") and (main_heap or at % (64 << 20) == 0):
            out.append(round(int(x.split()[1]) / 1024, 1))
    return [x for x in sorted(out, reverse=True) if x >= 1]


def huge(pid):
    """其中透明大页占的 MB:内核会把还掉的零碎页又合成大页,重新占上。"""
    return round(int(re.search(r"AnonHugePages: +(\d+)", open(f"/proc/{pid}/smaps_rollup").read())[1]) / 1024, 1)


def cpu(pid):
    v = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
    return round((int(v[11]) + int(v[12])) / os.sysconf("SC_CLK_TCK"), 2)


def once(o, impl):
    info = {"轮": []}
    with lab.Lab() as l:
        a, p, f = (l.node(x) for x in "apf")
        link(a, p, "o0", "o0", ["198.18.8.1/30"], ["198.18.8.2/30"], 1)
        link(a, f, "f0", "f0", ["192.0.2.1/24"], [f"192.0.2.{i + 10}/24" for i in range(o.peers)], 2)
        conf = head(1) + BFD + ospf(1) + "".join(f"protocol bgp s{i} {{ local 192.0.2.1 as 64500; neighbor 192.0.2.{i + 10} as {64510 + i}; hold time 90; error wait time 1, 2; connect delay time 1; connect retry time 1; ipv4 {{ import all; export none; }}; }}\n" for i in range(o.peers))
        d = a.daemon(impl, conf)
        n = p.daemon("bird", head(2) + "debug protocols { events, states };\n" + BFD + ospf(2))
        for i in range(o.peers):
            s = f"{f.dir}/inj{i}"
            with open(s + ".cmd", "w") as fh:
                fh.write("quiet")
            f.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "inject.py"), f"192.0.2.{i + 10}", str(64510 + i), "192.0.2.1", str(o.routes), s], cwd="/", output=f"{f.dir}/err{i}")
        lab.wait_until("邻居", lambda: "Full/" in n("show ospf neighbors").text and "Up" in n("show bfd sessions").text, 60)
        got = lambda: [int(x) for x in re.findall(r"Routes: +(\d+) imported", d("show protocols all").text)]
        full = lambda: sorted(got())[-o.peers:] == [o.routes] * o.peers
        lab.wait_until("灌完", full, 180, 0.5)
        up = lambda: (n.log().count("changed state from Full"), len(re.findall(r"Session to .* removed|changed state from Up", n.log())))
        info["灌完用 CPU 秒"] = cpu(d.pid())
        info["灌完时常驻 MB"] = round(d.rss_kb() / 1024, 1)
        for k in range(o.rounds + 1):
            if k and o.gone and k % 2:
                d("disable s1")
                lab.wait_until("撤干净", lambda: re.search(r"^0 of ", d("show route count protocol s1").text, re.M), 60, 0.2)
            elif k and o.all:
                for i in range(o.peers):
                    with open(f"{f.dir}/inj{i}.cmd", "w") as fh:
                        fh.write("churn")
                time.sleep(20)
                for i in range(o.peers):
                    with open(f"{f.dir}/inj{i}.cmd", "w") as fh:
                        fh.write("quiet")
                time.sleep(3)
                d('restart "s*"')
                time.sleep(3)
                lab.wait_until("又收齐", full, 180, 0.5)
            elif k:
                d("enable s1" if o.gone else "restart s1")
                time.sleep(2)
                lab.wait_until("又收齐", full, 180, 0.5)
            r = {"收齐时 MB": round(d.rss_kb() / 1024, 1), "收齐时线程堆 MB": heaps(d.pid()), "收齐时大页 MB": huge(d.pid())}
            t0, low = time.monotonic(), 1e9
            while time.monotonic() - t0 < 75:
                m = d.rss_kb() / 1024
                if m < low - 4:
                    low, r["降下来在第几秒"] = m, round(time.monotonic() - t0)
                time.sleep(1)
            r["静止 75 秒后 MB"] = round(d.rss_kb() / 1024, 1)
            if impl == "rbird":
                r["归还"] = d("show status load").text.split("Memory returned:")[-1].split("\n")[0].strip()
            r["线程堆 MB"], r["CPU 秒"], r["大页 MB"] = heaps(d.pid()), cpu(d.pid()), huge(d.pid())
            info["轮"].append(r)
        if o.long:
            # 还掉的页会不会自己又被填回来:什么也不做,看常驻和大页
            v, t0 = [], time.monotonic()
            while time.monotonic() - t0 < o.long:
                v.append((round(time.monotonic() - t0), round(d.rss_kb() / 1024, 1), huge(d.pid())))
                time.sleep(10)
            info["再静置(秒, 常驻 MB, 大页 MB)"] = v[::3] + v[-1:]
        info["OSPF、BFD 断过"] = up()
        d.stop(timeout=60)
    return info


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--routes", type=int, default=500000)
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--long", type=int, default=0, help="最后再静置这么多秒")
    ap.add_argument("--peers", type=int, default=2)
    ap.add_argument("--all", action="store_true", help="每轮先持续改动 20 秒,再全部断开重灌:像长跑那样把堆弄碎")
    ap.add_argument("--gone", action="store_true", help="单数轮把一路关掉不连回来,双数轮才连:一定会空出一大块,不会测不到")
    ap.add_argument("--alone", action="store_true", help="只跑 rbird、只看数,不判")
    o = ap.parse_args()
    if o.alone:
        print("rbird", json.dumps(once(o, "rbird"), ensure_ascii=False))
        return
    b, r = once(o, "bird"), once(o, "rbird")
    print("官方", json.dumps(b, ensure_ascii=False))
    print("rbird", json.dumps(r, ensure_ascii=False))
    end = [x["静止 75 秒后 MB"] for x in r["轮"]]
    last = re.search(r"(\d+) MB in (\d+) times, longest (\d+) us", r["轮"][-1]["归还"])
    ok = {
        "还过": bool(last),
        "静止后常驻不高于官方": all(x <= y["静止 75 秒后 MB"] for x, y in zip(end, b["轮"])),
        "一轮轮不往上爬": len(end) < 3 or max(end[2::2]) <= end[0 if o.gone else 1] * 1.03,
        "没有一直还": bool(last) and int(last[2]) <= o.rounds + 2,
        "还一次不超过 20 毫秒": bool(last) and int(last[3]) <= 20000,
        "OSPF、BFD 没断": tuple(r["OSPF、BFD 断过"]) == (0, 0),
    }
    # 一次也没还:没空出值得还的,与归还有关的几条等于没测到,不能算过,也不能算不过
    idle = {"还过", "没有一直还", "还一次不超过 20 毫秒"} if not last else set()
    for k, v in ok.items():
        print("没测到" if k in idle else "达标" if v else "不达标", k)
    sys.exit(1 if not all(v for k, v in ok.items() if k not in idle) else 3 if idle else 0)


if __name__ == "__main__":
    main()
