#!/usr/bin/env python3
"""断线重连、撤掉一大片之后,空出来的内存还不还得回去:还多少、多久还、还的时候 BFD 与 OSPF 断不断、会不会一直还。

  python3 -B compat/cases/load/reclaim.py [--routes 500000] [--rounds 3]
两路灌表,每轮把一路断开重连;每轮之后静止 75 秒。BFD 50 毫秒 × 3、OSPF hello 1 秒 dead 4 秒一直开着。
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


def once(o, impl):
    info = {"轮": []}
    with lab.Lab() as l:
        a, p, f = (l.node(x) for x in "apf")
        link(a, p, "o0", "o0", ["198.18.8.1/30"], ["198.18.8.2/30"], 1)
        link(a, f, "f0", "f0", ["192.0.2.1/24"], ["192.0.2.10/24", "192.0.2.11/24"], 2)
        conf = head(1) + BFD + ospf(1) + "".join(f"protocol bgp s{i} {{ local 192.0.2.1 as 64500; neighbor 192.0.2.{i + 10} as {64510 + i}; hold time 90; error wait time 1, 2; connect delay time 1; connect retry time 1; ipv4 {{ import all; export none; }}; }}\n" for i in (0, 1))
        d = a.daemon(impl, conf)
        n = p.daemon("bird", head(2) + "debug protocols { events, states };\n" + BFD + ospf(2))
        for i in (0, 1):
            s = f"{f.dir}/inj{i}"
            with open(s + ".cmd", "w") as fh:
                fh.write("quiet")
            f.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "inject.py"), f"192.0.2.{i + 10}", str(64510 + i), "192.0.2.1", str(o.routes), s], cwd="/", output=f"{f.dir}/err{i}")
        lab.wait_until("邻居", lambda: "Full/" in n("show ospf neighbors").text and "Up" in n("show bfd sessions").text, 60)
        got = lambda: [int(x) for x in re.findall(r"Routes: +(\d+) imported", d("show protocols all").text)]
        full = lambda: sorted(got())[-2:] == [o.routes] * 2
        lab.wait_until("灌完", full, 180, 0.5)
        up = lambda: (n.log().count("changed state from Full"), len(re.findall(r"Session to .* removed|changed state from Up", n.log())))
        info["灌完时常驻 MB"] = round(d.rss_kb() / 1024, 1)
        for k in range(o.rounds + 1):
            if k:
                d("restart s1")
                time.sleep(2)
                lab.wait_until("又收齐", full, 180, 0.5)
            r = {"收齐时 MB": round(d.rss_kb() / 1024, 1)}
            t0, low = time.monotonic(), 1e9
            while time.monotonic() - t0 < 75:
                m = d.rss_kb() / 1024
                if m < low - 4:
                    low, r["降下来在第几秒"] = m, round(time.monotonic() - t0)
                time.sleep(1)
            r["静止 75 秒后 MB"] = round(d.rss_kb() / 1024, 1)
            if impl == "rbird":
                r["归还"] = d("show status load").text.split("Memory returned:")[-1].split("\n")[0].strip()
            info["轮"].append(r)
        info["OSPF、BFD 断过"] = up()
        d.stop(timeout=60)
    return info


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--routes", type=int, default=500000)
    ap.add_argument("--rounds", type=int, default=3)
    o = ap.parse_args()
    b, r = once(o, "bird"), once(o, "rbird")
    print("官方", json.dumps(b, ensure_ascii=False))
    print("rbird", json.dumps(r, ensure_ascii=False))
    end = [x["静止 75 秒后 MB"] for x in r["轮"]]
    last = re.search(r"(\d+) MB in (\d+) times, longest (\d+) us", r["轮"][-1]["归还"])
    ok = {
        "还过": bool(last),
        "静止后常驻不高于官方": all(x <= y["静止 75 秒后 MB"] for x, y in zip(end, b["轮"])),
        "一轮轮不往上爬": len(end) < 3 or max(end[2:]) <= end[1] * 1.03,
        "没有一直还": bool(last) and int(last[2]) <= o.rounds + 2,
        "还一次不超过 20 毫秒": bool(last) and int(last[3]) <= 20000,
        "OSPF、BFD 没断": tuple(r["OSPF、BFD 断过"]) == (0, 0),
    }
    for k, v in ok.items():
        print("达标" if v else "不达标", k)
    sys.exit(0 if all(ok.values()) else 1)


if __name__ == "__main__":
    main()
