#!/usr/bin/env python3
"""反复断线重灌之后常驻内存停不停得住(OVL-033),从 soak.py 的输出判。

  python3 compat/bench/plateau.py 名字=soak的输出 … [官方=soak的输出]     列每轮的数并判;不带参数是自检

取每轮静止末尾的常驻。至少 20 轮;不够只列数,对哪一份都不说停住了还是在涨。三条都过才算过:
1. 后 10 轮的斜率不到误差的 2 倍。
2. 最后 5 轮的最高值没有超出此前最高值 1% 以上。
3. (斜率 + 2 倍误差) × 10 轮 ≤ 后 10 轮均值的 5%。只看第 1 条的话,起伏越大越容易过。
1、2 有一条不过是"不过";只差第 3 条是"判不清",不算过,加轮数再判。

第 2 条的 1% 容差是 2026-12-24 加的,在正式那遍开跑之前就定死:没有趋势时,最高值落在最后 5 轮的机会本来就有
约五分之一(22 轮里的 5 轮),造出来的一条平曲线就这样被误判过(见自检)。慢慢涨的由 1、3 管,这两条没有放宽。
"""
import json
import random
import statistics
import sys


def fit(v):
    """按次序拟合直线,返回 (斜率, 误差)。"""
    n = len(v)
    f = statistics.linear_regression(range(n), v)
    mx = (n - 1) / 2
    err = sum((y - f.slope * x - f.intercept) ** 2 for x, y in enumerate(v)) / max(n - 2, 1) / sum((x - mx) ** 2 for x in range(n))
    return f.slope, err**0.5


def judge(v):
    """v:每轮静止末尾的常驻。返回 (结论, 各项原数)。"""
    if len(v) < 7:
        return "只列数", {"rounds": len(v)}
    w = v[-10:]
    b, s = fit(w)
    over, bound = (max(v[-5:]) / max(v[:-5]) - 1) * 100, (b + 2 * s) * 10 / statistics.mean(w) * 100
    out = {"rounds": len(v), "slope": round(b, 2), "err": round(s, 2), "over%": round(over, 2), "bound%": round(bound, 1)}
    if len(v) < 20:
        return "只列数", out
    if b > 0 and b >= 2 * s or over > 1:
        return "不过", out
    return "过" if bound <= 5 else "判不清", out


def read(path):
    """{轮: 静止末尾的采样},只要静止段走完了的。"""
    calm, done = {}, set()
    for line in open(path):
        try:
            x = json.loads(line)
        except ValueError:
            continue
        if x.get("phase") == "calm":
            calm[x["cycle"]] = x
        elif "phase" in x:
            done.add(x["cycle"])
    return {c: x for c, x in calm.items() if c in done}


def show(runs):
    """runs:{名字: read 的结果}。"""
    print("常驻、大页、组账是 MiB,其余 MB。空着:mallinfo 的 fordblks,含已经还给系统的页,偏大;没还:匿名常驻减没释放的,以它为准。")
    print("官方不全走 malloc,这两列留空。组账:被测单独的控制组占用。")
    top = {}
    for name, e in runs.items():
        off = name == "官方"
        print(f"{name}\n 轮    常驻  没释放    空着    没还  大页    组账")
        for c, x in sorted(e.items()):
            free = "       -       -" if off or "free" not in x else f"{x['free'] / 1e6:8.1f}{(x['anon'] * 1024 - x['live']) / 1e6:8.1f}"
            print(f"{c:3}{x['rss'] / 1024:8.1f}{x.get('live', 0) / 1e6:8.1f}{free}{x.get('huge', 0) / 1024:6.0f}" + (f"{x['cg'] / 1048576:8.1f}" if "cg" in x else "       -"))
        v = [x["rss"] / 1024 for _, x in sorted(e.items())]
        top[name] = max(v, default=0)
        print(name, *judge(v))
    for name in top:
        if top.get("官方") and name != "官方":
            print(f"{name}最高 {top[name]:.1f},官方最高 {top['官方']:.1f},{top[name] / top['官方']:.2f} 倍")


def selftest():
    q = random.Random(1)
    made = lambda f, n=22: [f(c) + q.uniform(-1, 1) for c in range(n)]
    flat = made(lambda c: 200)
    # 这条平曲线的最高值正好落在最后 5 轮:没有容差就会误判
    assert max(flat[-5:]) > max(flat[:-5])
    for what, v, want in (
        ("平", flat, "过"),
        ("先涨后停", made(lambda c: 150 + min(c, 8) * 5), "过"),
        ("一直涨", made(lambda c: 150 + 3 * c), "不过"),
        ("一轮涨千分之六", made(lambda c: 200 + 1.2 * c), "不过"),
        ("末尾又创新高", made(lambda c: 215 if c == 21 else 200), "不过"),
        ("大起大落", made(lambda c: 195 if c % 4 == 2 else 150 if c % 3 == 0 else 170), "判不清"),
        ("只有 19 轮", made(lambda c: 200, 19), "只列数"),
    ):
        got = judge(v)
        print(what, *got)
        assert got[0] == want, (what, got, want)


if __name__ == "__main__":
    a = dict(x.split("=", 1) for x in sys.argv[1:])
    show({k: read(p) for k, p in a.items()}) if a else selftest()
