#!/usr/bin/env python3
"""表内全部路由(含落选的)逐条对照:总条数、每条的来源、优先级、下一跳、全部属性,官方与 rbird 必须一致。只读。

  compat/allroutes.py dump 控制口 目录      存下一份
  compat/allroutes.py diff 目录一 目录二    比较;有任何不同就列出来并返回 1

一条路由一行,边读边写,排序交给 sort,百万条也不占多少内存。时间不比。同一前缀内落选路由的先后取决于到达次序,
单独数出来,不算不同;哪条是最优(`*`)算在内。目录里含真实配置的内容,不得进仓库。
"""
import itertools
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from bestdiff import ask  # noqa: E402

ROW = re.compile(r"(\S+)?\s+(unicast|unreachable|blackhole|prohibit|\S+) \[(\S+) ([^\]]*)\]( \*)?\s*(.*)$")
SEP = "\x1f"


def rows(lines):
    """(表, 前缀, 整条文字);文字里各行用 SEP 隔开。"""
    table = net = cur = None
    for x in lines:
        if m := re.fullmatch(r"Table (\S+):", x):
            if cur:
                yield table, net, SEP.join(cur)
            table, net, cur = m[1], None, None
        elif not x.startswith("\t") and (m := ROW.match(x)):
            if cur:
                yield table, net, SEP.join(cur)
            net = m[1] or net
            src = re.search(r"from \S+", m[4])
            cur = [f"{m[2]} [{m[3]}{' ' + src[0] if src else ''}]{m[5] or ''} {m[6].strip()}"]
        elif x.strip():
            if cur is None:
                raise SystemExit(f"看不懂:{x!r}")
            cur.append(x.strip())
    if cur:
        yield table, net, SEP.join(cur)


def main():
    a = sys.argv[1:]
    if len(a) == 3 and a[0] == "dump":
        os.makedirs(a[2], exist_ok=True)
        n = {}
        with open(f"{a[2]}/raw", "w") as f:
            for t, p, x in rows(ask(a[1], "show route table all all")):
                n[t] = n.get(t, 0) + 1
                f.write(f"{t} {p}{SEP}{x}\n")
        if not n:
            raise SystemExit("一条都没有,不能拿来比")
        # 与守护进程自己报的条数对上,才说明没有漏读
        said = {m[2]: int(m[1]) for x in ask(a[1], "show route table all count") if (m := re.match(r"(\d+) of \d+ routes .* in table (\S+)", x))}
        if {k: v for k, v in said.items() if v} != n:
            raise SystemExit(f"读到的条数与自报的不同:{n} / {said}")
        env = {**os.environ, "LC_ALL": "C"}
        subprocess.run(["sort", "-S", "256M", "-T", a[2], "-o", f"{a[2]}/all", f"{a[2]}/raw"], check=True, env=env)
        with open(f"{a[2]}/count", "w") as f:
            f.writelines(f"{t} {k}\n" for t, k in sorted(n.items()))
        print("条数(含落选):", n)
        return
    if len(a) != 3 or a[0] != "diff":
        raise SystemExit(__doc__)
    counts = [dict(x.split() for x in open(f"{d}/count")) for d in a[1:]]
    if not all(counts):
        raise SystemExit("有一边是空的,不能比")
    bad = 0
    for t in sorted(counts[0].keys() | counts[1].keys()):
        p, q = (c.get(t, "0") for c in counts)
        print(f"{t}:{p} / {q}{'' if p == q else '  条数不同'}")
        bad += p != q
    r = subprocess.Popen(["comm", "-3", f"{a[1]}/all", f"{a[2]}/all"], stdout=subprocess.PIPE, text=True, env={**os.environ, "LC_ALL": "C"})
    lines = 0
    for x in r.stdout:
        lines += 1
        if lines <= 200:
            print(("+ " if x.startswith("\t") else "- ") + x.strip().replace(SEP, "\n    "))
    if r.wait():
        raise SystemExit("comm 出错")
    order = sum(x != y for x, y in itertools.zip_longest(open(f"{a[1]}/raw"), open(f"{a[2]}/raw"))) if not lines else None
    print(f"共 {sum(map(int, counts[0].values()))} / {sum(map(int, counts[1].values()))} 条,不同的行 {lines}" + (f";逐行位置不同 {order}(只是先后,不算)" if order else ""))
    sys.exit(bool(bad or lines))


if __name__ == "__main__":
    main()
