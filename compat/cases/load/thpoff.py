#!/usr/bin/env python3
"""验证 huge-pages = no 生效:启动后 THP_enabled 是 0,灌表后 AnonHugePages 是 0。

  python3 -B compat/cases/load/thpoff.py [--routes 1000000] [名字=程序]

分两轮:第一轮 huge-pages = no(limits 文件里写),第二轮不写(照系统默认)。
灌满 v4 写进内核后,各读 /proc/{pid}/status 和 /proc/{pid}/smaps_rollup。
名字写 bird 就跳过(官方启动时自己关)。

判据:
  huge-pages = no 时:THP_enabled 必须是 0,AnonHugePages 必须是 0。
  没写(照系统)时:只记数,不判;系统设成 never 时两个也都是 0。
"""
import argparse
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "../../harness"), os.path.join(HERE, "..")]
import lab  # noqa: E402
from common import head, link  # noqa: E402


CONF = head(1) + """
protocol kernel k4 { ipv4 { import none; export all; }; }
protocol bgp full {
  local 192.0.2.1 as 64500;
  neighbor 192.0.2.6 as 64501;
  hold time 240;
  connect retry time 1;
  connect delay time 1;
  ipv4 { import all; export none; };
}
"""


def thp_info(pid):
    """读进程的透明大页状态。"""
    with open(f"/proc/{pid}/status") as f:
        m = re.search(r"THP_enabled:\s+(\d)", f.read())
        enabled = int(m[1]) if m else None
    with open(f"/proc/{pid}/smaps_rollup") as f:
        m = re.search(r"AnonHugePages:\s+(\d+)\s+kB", f.read())
        anon_kb = int(m[1]) if m else None
    return {"THP_enabled": enabled, "AnonHugePages_kB": anon_kb}


def run_one(l, routes, limits_extra):
    """启动一次,灌表,读 THP 状态,停掉。返回字典。"""
    a, f = l.node("a"), l.node("f")
    link(a, f, "f0", "f0", ["192.0.2.1/24"], ["192.0.2.6/24"], 1)

    d = a.daemon("rbird", CONF, start=False)
    limits = f"state-dir = {d.dir}/state\n{limits_extra}"
    d.write(limits, "rbird.limits")
    d.start()

    # 灌表
    f.ask(
        op="spawn",
        argv=["python3", "-B", os.path.join(HERE, "inject.py"),
               "192.0.2.6", "64501", "192.0.2.5", str(routes), f"{f.dir}/inj"],
        cwd="/",
        output=f"{f.dir}/err",
    )
    lab.wait_until("灌完", lambda: d("show route protocol full count").text.startswith(f"{routes} of"), 200, 1)
    time.sleep(10)  # 让内核写完、后台合并大页跑完

    pid = d.pid()
    info = thp_info(pid) if pid else {"THP_enabled": None, "AnonHugePages_kB": None}
    info["rss_kb"] = d.rss_kb()
    info["limits"] = limits_extra.strip()
    d.stop(timeout=60)
    return info


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("impl", nargs="?", default="rbird", help="名字=程序路径,不给就用 PATH 里的 rbird")
    ap.add_argument("--routes", type=int, default=1000000)
    ap.add_argument("--json", default="", help="结果写到这个文件")
    o = ap.parse_args()

    name, _, prog = o.impl.partition("=")
    if prog:
        os.environ["RBIRD"] = prog

    results = {}
    for label, extra in [("关掉", "huge-pages = no\n"), ("照系统", "")]:
        print(f"\n{'='*50}")
        print(f"{name} / {label}")
        print(f"{'='*50}")
        with lab.Lab() as l:
            info = run_one(l, o.routes, extra)
        info["label"] = label
        results[label] = info
        print(json.dumps(info, ensure_ascii=False, indent=2))

    # 判定
    print(f"\n{'='*50}")
    print("判定")
    print(f"{'='*50}")
    ok = True
    off = results.get("关掉", {})
    on = results.get("照系统", {})
    print(f"  关掉: THP_enabled={off.get('THP_enabled')} "
          f"AnonHugePages={off.get('AnonHugePages_kB')} kB "
          f"RSS={off.get('rss_kb')} kB")
    print(f"  照系统: THP_enabled={on.get('THP_enabled')} "
          f"AnonHugePages={on.get('AnonHugePages_kB')} kB "
          f"RSS={on.get('rss_kb')} kB")
    if off.get("THP_enabled") != 0:
        print(f"  ** 不过: 关掉后 THP_enabled 应为 0,实际 {off.get('THP_enabled')}")
        ok = False
    if off.get("AnonHugePages_kB", -1) != 0:
        print(f"  ** 不过: 关掉后 AnonHugePages 应为 0 kB,实际 {off.get('AnonHugePages_kB')} kB")
        ok = False

    print(f"\n{'过' if ok else '不过'}")
    if o.json:
        with open(o.json, "w") as fh:
            json.dump(results, fh, ensure_ascii=False, indent=2)
        print(f"结果写到 {o.json}")

    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
