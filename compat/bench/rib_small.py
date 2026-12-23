#!/usr/bin/env python3
"""零散更新在路由表里花多少条指令:用 valgrind 数,与 rib_small.json 里记着的比。

  python3 compat/bench/rib_small.py [--save] [--by]     在仓库根目录跑,约 1 分钟
     VALGRIND=<valgrind 的路径>,默认从 PATH 里找;--save 把这次的记成新基线;--by 按函数列出

只有指令数,看不出缓存缺失和锁的争用;结论以整机的 steady.py 为准。同一份代码、同一个编译器,
每次的数相差不到千分之几。换了编译器要重记基线。
"""
import collections
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.join(HERE, "rib_small.json")
PARTS = {"cost_import": "导入", "cost_table": "入表选路", "cost_export": "取出"}
UPDATES = 2000  # 与 crates/rib/src/cost.rs 的 ROUND 相同
SLACK = 1.03


def build():
    c = ["cargo", "test", "--release", "-p", "rbird-rib", "--lib", "--no-run", "--message-format=json"]
    out = subprocess.run(c, capture_output=True, text=True)
    if out.returncode:
        sys.exit(out.stderr)
    exe = [json.loads(l).get("executable") for l in out.stdout.splitlines() if l.startswith("{")]
    return [e for e in exe if e][-1]


def count(exe, path):
    c = [os.environ.get("VALGRIND", "valgrind"), "--tool=callgrind", "--callgrind-out-file=" + path, "--collect-atstart=no"]
    c += [f"--toggle-collect=*{f}*" for f in PARTS]
    c += [exe, "small_updates", "--ignored", "--test-threads", "1"]
    r = subprocess.run(c, env=os.environ | {"ONCE": "1"}, capture_output=True, text=True)
    if r.returncode:
        sys.exit(r.stderr[-2000:])


def parse(path):
    """({(调用者, 被调用者): 含下级的指令数}, {函数: 自身})"""
    names, calls, own = {}, collections.Counter(), collections.Counter()
    fn = to = None
    inside = False

    def name(s):
        k, v = re.match(r"(\(\d+\))(?: (.*))?", s).groups()
        if v:
            names[k] = re.sub(r"\[[0-9a-f]{8,}\]|rbird_", "", v)
        return names[k]

    for l in open(path):
        if l.startswith("fn="):
            fn = name(l[3:])
        elif l.startswith("cfn="):
            to = name(l[4:])
        elif l.startswith("calls="):
            inside = True
        elif re.match(r"[0-9+*-]\S* \d+$", l):
            n = int(l.split()[1])
            if inside:
                calls[fn, to] += n
                inside = False
            else:
                own[fn] += n
    return calls, own


def main():
    path = os.path.join(os.environ.get("TMPDIR", "/tmp"), "rib_small.callgrind")
    count(build(), path)
    calls, own = parse(path)
    got = {v: round(sum(n for (_, to), n in calls.items() if to.endswith(f)) / UPDATES) for f, v in PARTS.items()}
    if "--by" in sys.argv:
        for f, n in own.most_common(40):
            print(f"{n / UPDATES:7.0f}  {f[:120]}")
    if "--save" in sys.argv or not os.path.exists(BASE):
        json.dump(got, open(BASE, "w"), ensure_ascii=False)
    base = json.load(open(BASE))
    bad = False
    for k, v in got.items():
        worse = v > base[k] * SLACK
        bad |= worse
        print(f"{k}:每条更新 {v} 条指令,基线 {base[k]}({v / base[k] - 1:+.1%}){' 变多了' if worse else ''}")
    sys.exit(bad)


main()
