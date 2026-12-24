#!/usr/bin/env python3
"""拿甲的真实更新流顶替乙的:乙有整表、没有更新流时用。

  python3 compat/bench/feedonly.py <乙的整表 x.4> <甲的更新流 y.4u> <写到 x.4u>

只留乙的整表里有的前缀;再去掉放了也等于没变的:属性与眼下相同的重复宣告、已经撤掉的再撤。
`mrt_feed` 循环放这份流,每圈属性里带圈号,所以换一圈就都算变了;这里照稳定后的一圈来算。
输出一行:各步剩多少条,撤销占多少。
"""
import itertools
import json
import sys


def load(p):
    # 一条是 [属性长 2 字节][属性][前缀串长 2 字节][前缀串],属性长 0 是撤销
    b, i, out = open(p, "rb").read(), 0, []
    while i < len(b):
        two = []
        for _ in (0, 1):
            n = int.from_bytes(b[i : i + 2], "big")
            two.append(b[i + 2 : i + 2 + n])
            i += 2 + n
        a, l = two
        j, net = 0, []
        while j < len(l):
            k = 1 + (l[j] + 7) // 8
            net.append(l[j : j + k])
            j += k
        out.append((a, net))
    return out


def main():
    table, feed, to = sys.argv[1:]
    have = {n for _, l in load(table) for n in l}
    all_ = [(a, n, i) for i, (a, l) in enumerate(load(feed)) for n in l]
    kept = [x for x in all_ if x[1] in have]
    # 先空放一圈,得到一圈放完时的样子;再放一圈,留下真变了的
    now = {n: (b"-", 0) for n in have}
    out = []
    for turn in (1, 2):
        out = []
        for a, n, i in kept:
            new = (a, turn) if a else None
            if new != now[n]:
                out.append((a, n, i))
            now[n] = new
    with open(to, "wb") as f:
        # 原来在一个报文里的还放一起:拆散了每条变化会变贵
        for _, g in itertools.groupby(out, lambda x: x[2]):
            g = list(g)
            a, l = g[0][0], b"".join(x[1] for x in g)
            f.write(len(a).to_bytes(2, "big") + a + len(l).to_bytes(2, "big") + l)
    gone = lambda x: round(sum(not y[0] for y in x) / (len(x) or 1), 4)
    print(json.dumps({"流": feed, "原有": len(all_), "表里没有": len(all_) - len(kept), "放了也没变": len(kept) - len(out), "留下": len(out), "撤销占比 原有": gone(all_), "撤销占比 留下": gone(out), "留下涉及前缀": len({x[1] for x in out}), "报文 原有": len({x[2] for x in all_}), "报文 留下": len({x[2] for x in out})}, ensure_ascii=False))


if __name__ == "__main__":
    main()
