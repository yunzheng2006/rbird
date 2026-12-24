#!/usr/bin/env python3
"""验 judge.py:拿官方对官方的真实轮次重采样,造出整批场次文件,走同一条解析路。

  judge_check.py <批数> <turns.py 的输出…>      每份输出里要有 bird、bird2 两份,都是官方

甲的 CPU 时间、周期乘上假定的倍数。各种该作废、该拒收的情形也各造一份。有一条不符就退出 1。
"""
import json
import random
import sys

import judge

OFF, NEW = {"甲": "0" * 64, "乙": "0" * 64}, {"甲": "1" * 64, "乙": "0" * 64}


def rounds(files):
    """{段: [(甲, 乙) …]}:同一轮挨着跑的两段绑在一起取。"""
    out = {"A": [], "P": []}
    for f in files:
        seg = [json.loads(l) for l in open(f) if l.startswith('{"rate"')]
        for g, v in out.items():
            v += zip(*([x for x in seg if x["group"] == g and x["dut"] == n] for n in ("bird", "bird2")))
    return out


def fake(rnd, pool, p, times, sha, busy=3.0, steal=0.0, thp="madvise", idle=185, gap=False):
    """一场的正文与宿主采样。两份都是官方,谁当甲随机,免得把原来那几场的偏向带进来。"""
    t0 = 1000000
    t = t0 + idle + 80
    env = lambda what, at: json.dumps({"环境": what, "时刻": at, "enabled": "always", "defrag": thp, "stat": [0, 0, 0, at * 800, 0, 0, 0, 0], "程序": sha}, ensure_ascii=False)
    out = [env("空闲前", t0), env("开跑前", t0 + idle)]
    out += [json.dumps({"load": n}, ensure_ascii=False) for n in ("甲乙" if p["先装"] == "甲" else "乙甲")]
    for _ in range(judge.ROUNDS):
        for g in "AP":
            two = list(rnd.choice(pool[g]))
            rnd.shuffle(two)
            for n, x in zip("甲乙", two):
                k = times if n == "甲" else 1
                x = {q: v * k if q in ("CPU 微秒", "cycles:u", "cycles:k") else v for q, v in x.items() if q != "by"}
                out.append(json.dumps({**x, "dut": n, "起止": [t, t + 13.5], "被拿走": steal * 1e6 / x["rate"]}, ensure_ascii=False))
                t += 14
    out += [json.dumps({"计时之后": {}}, ensure_ascii=False), '{"drops_proved": 1}', env("跑完后", t + 61), "退出码 0 "]
    host = [json.dumps([x, [round((x - t0) * 100 * busy)], []]) for x in range(t0, t + 63) if not (gap and t0 + 400 < x < t0 + 420)]
    return "\n".join(out), "\n".join(host)


def batch(rnd, pool, order, rb=1.0, ct=1.0, blocks=7, **odd):
    """整批文件;`odd` 按场名给特别的条件。"""
    fs = {}
    for p in order:
        if p["区组"] <= blocks:
            r = p["组"] == "rbird"
            fs[f"{p['场']}.1.txt"], fs[f"{p['场']}.1.host"] = fake(rnd, pool, p, rb if r else ct, NEW if r else OFF, **odd.get(p["场"], {}))
    return fs


def run(order, fs):
    try:
        return judge.judge(order, fs.__getitem__, [n for n in fs if n.endswith(".txt")])
    except judge.Refuse as e:
        return 3, [f"拒收:{e}"]


def main():
    n, files = int(sys.argv[1]), sys.argv[2:]
    pool, rnd, order, bad = rounds(files), random.Random(7), judge.plan(1), []
    print(f"真实轮次 A {len(pool['A'])}、P {len(pool['P'])}")

    def want(what, fs, code, word):
        c, out = run(order, fs)
        ok = c == code and any(word in x for x in out)
        print(f"{'对' if ok else '错'} {what}:退出码 {c},{out[-1]}")
        ok or bad.append(what)

    for times in (0.99, 1.0, 1.02, 1.05):
        c = {"过": 0, "不过": 0, "未定": 0}
        for _ in range(n):
            fs = batch(rnd, pool, order, times)
            code, out = run(order, fs)
            if code == 4:  # 接着往下跑,前 7 个区组不动
                more = batch(rnd, pool, order, times, blocks=14)
                code, out = run(order, {**more, **fs})
            assert code in (0, 1, 2), out[-1]
            c["过" if code == 0 else "不过" if code == 1 else "未定"] += 1
        print(f"甲是乙的 {times} 倍,{n} 批:", ", ".join(f"{k} {v / n:.1%}" for k, v in c.items()))
        if times == 1.02 and c["过"] > 0.05 * n or times == 1.05 and c["过"] or times == 1.0 and c["不过"] > 0.05 * n:
            bad.append(f"{times} 倍的结论分布")
    good = batch(rnd, pool, order, 0.9)
    want("快一成", good, 0, "过:不比官方差")
    want("慢两成", batch(rnd, pool, order, 1.2), 1, "不过")
    want("对照组偏高", batch(rnd, pool, order, 0.9, 1.2), 3, "整批作废")
    want("对照组偏低", batch(rnd, pool, order, 0.9, 0.8), 3, "整批作废")
    want("第一次已过还加场", batch(rnd, pool, order, 0.9, blocks=14), 3, "不该加场")
    want("少一场", {k: v for k, v in good.items() if not k.startswith(order[27]["场"])}, 4, "不印比值")
    want("中间缺一场", {k: v for k, v in good.items() if not k.startswith(order[5]["场"])}, 3, "还没合格就往下跑")
    want("合格后重跑", {**good, **{k.replace(".1.", ".2."): v for k, v in good.items() if k.startswith(order[3]["场"])}}, 3, "不该再跑")
    turned = [{**order[0], "先装": "乙" if order[0]["先装"] == "甲" else "甲"}, *order[1:]]
    want("装载次序不对", batch(rnd, pool, turned, 0.9), 3, "装载次序")
    mixed = dict(good)
    r = next(p for p in order if p["组"] == "rbird")
    mixed[f"{r['场']}.1.txt"] = mixed[f"{r['场']}.1.txt"].replace("1" * 64, "2" * 64)
    want("混进另一份程序", mixed, 3, "指纹")
    last = order[27]["场"]
    for what, odd, word in (
        ("宿主太忙", {"busy": 12.0}, "宿主别家"),
        ("被拿走太多", {"steal": 0.01}, "被拿走"),
        ("大页设置不对", {"thp": "always"}, "大页设置"),
        ("没空闲够", {"idle": 100}, "空闲不足"),
        ("宿主采样断了", {"gap": True}, "采样有缺"),
    ):
        want(what, batch(rnd, pool, order, 0.9, **{last: odd}), 4, word)
    many = {}
    for k in range(1, 8):
        many |= {n.replace(".1.", f".{k}."): v for n, v in batch(rnd, pool, order[:1], 0.9, **{order[0]["场"]: {"busy": 12.0}}).items()}
    want("作废太多", many, 3, "停下查环境")
    print("不符:" + "、".join(bad) if bad else "全部相符")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
