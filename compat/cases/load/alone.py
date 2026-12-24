#!/usr/bin/env python3
"""限速时只有一个会话在收:合计的份额全归它;途中又来一个,马上让出一半,新的不饿着。

  python3 -B compat/cases/load/alone.py [--routes 1300000]
上限在配置里划得很低,一直是危急(合计 4 MB/秒),整机内存宽裕。每条 UPDATE 一个前缀,线上每条约 80 字节,比真实全表略多。
"""
import argparse
import importlib.util
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "../../harness"), os.path.join(HERE, "..")]
import lab  # noqa: E402
from common import head, link  # noqa: E402

TOTAL = 4 << 20


def once(o, second):
    """second:第一个收到三成时才放第二个会话进来。"""
    info = {}
    with lab.Lab() as l:
        a, f = l.node("a"), l.node("f")
        link(a, f, "f0", "f0", ["192.0.2.1/24"], ["192.0.2.10/24", "192.0.2.11/24"], 1)
        conf = head(1) + "".join(f"protocol bgp s{i} {{ local 192.0.2.1 as 64500; neighbor 192.0.2.{i + 10} as {64510 + i}; hold time 90; ipv4 {{ import all; export none; }}; }}\n" for i in (0, 1))
        d = a.daemon("rbird", conf, start=False)
        with open(f"{d.dir}/rbird.limits", "a") as fh:
            fh.write("memory-limit = 4M\n")
        d.start()
        lab.wait_until("危急", lambda: "critical" in d("show status load").text.split("\n")[0], 20)

        def send(i):
            s = f"{f.dir}/inj{i}"
            with open(s + ".cmd", "w") as fh:
                fh.write("quiet")
            f.ask(op="spawn", argv=["env", "INJECT_GROUP=1", "python3", "-B", os.path.join(HERE, "inject.py"), f"192.0.2.{i + 10}", str(64510 + i), "192.0.2.1", str(o.routes), s], cwd="/", output=f"{f.dir}/err{i}")
            return s

        def got():
            n, at = {}, None
            for x in d("show protocols all").text.split("\n"):
                if m := re.match(r"(\S+) +BGP ", x):
                    at = m[1]
                elif at and (m := re.match(r"\s+Routes: +(\d+) imported", x)):
                    n[at] = int(m[1])
            return n.get("s0", 0), n.get("s1", 0)

        states = [send(0)]
        rows, begun = [], None
        lab.wait_until("开始收", lambda: got()[0] > 0, 120, 0.05)
        t0 = time.monotonic()
        while time.monotonic() - t0 < 300:
            n = got()
            rows.append((time.monotonic() - t0, *n))
            if second and len(states) == 1 and n[0] >= o.routes * 0.3:
                states.append(send(1))
            if begun is None and n[1]:
                begun = rows[-1][0]
            if n[0] >= o.routes and (not second or n[1] >= o.routes):
                break
            time.sleep(0.1)
        each = json.load(open(states[0]))["out_mb"] * 1e6 / o.routes
        info["每条路由字节"] = round(each, 1)
        info["收齐秒数"] = rows[-1][0] if rows[-1][1] >= o.routes and (not second or rows[-1][2] >= o.routes) else None
        # 只有它一个在收的那段
        solo = [r for r in rows if r[0] > 1 and r[1] < o.routes and (begun is None or r[0] < begun)]
        if len(solo) > 5:
            info["独自收时合计 KB/秒"] = round((solo[-1][1] - solo[0][1]) * each / (solo[-1][0] - solo[0][0]) / 1024)
        if second:
            # 新的开始收之后半秒起,三秒里两边各收了多少
            both = [r for r in rows if begun is not None and begun + 0.5 <= r[0] <= begun + 3.5 and r[1] < o.routes]
            if len(both) > 5:
                x, y = both[-1][1] - both[0][1], both[-1][2] - both[0][2]
                info["两个一起收:旧、新、合计 KB/秒"] = [round(v * each / (both[-1][0] - both[0][0]) / 1024) for v in (x, y, x + y)]
        info["会话断过"] = sum(json.load(open(s))["drops"] for s in states)
        info["日志提示"] = d.log().count("Low memory: reading")
        info["一直危急"] = "critical" in d("show status load").text.split("\n")[0]
        d.stop(timeout=60)
    return info


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--routes", type=int, default=1300000)
    o = ap.parse_args()
    one, two = once(o, False), once(o, True)
    print("一个", json.dumps(one, ensure_ascii=False))
    print("途中来第二个", json.dumps(two, ensure_ascii=False))
    kb = TOTAL / 1024
    rate, pair = one.get("独自收时合计 KB/秒", 0), two.get("两个一起收:旧、新、合计 KB/秒", [0, 0, 0])
    best = o.routes * one["每条路由字节"] / TOTAL
    ok = {
        "一个会话用得上全部份额": rate >= kb * 0.85,
        "没有超过合计": rate <= kb * 1.2 and pair[2] <= kb * 1.2,
        f"收齐接近 {best:.0f} 秒,不是四倍": bool(one["收齐秒数"]) and one["收齐秒数"] <= best * 1.3,
        "新的来了旧的马上让:新的不少于旧的八成": pair[1] >= pair[0] * 0.8 > 0,
        "让的时候合计没掉": pair[2] >= kb * 0.8,
        "都收齐、没断": bool(two["收齐秒数"]) and one["会话断过"] + two["会话断过"] == 0,
        "一直是危急": one["一直危急"] and two["一直危急"],
    }
    for k, v in ok.items():
        print("达标" if v else "不达标", k)
    sys.exit(0 if all(ok.values()) else 1)


if __name__ == "__main__":
    main()
