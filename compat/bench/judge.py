#!/usr/bin/env python3
"""每条变化的 CPU 是不是"不比官方差 2% 以上":排场次、收场次、下结论。规则都写死在这里,看到 rbird 的数之后不改。

  judge.py plan <种子>                 排出全部 14 个区组(56 场),逐行一个 JSON
  judge.py judge <排程文件> <目录>      目录里是 <场>.<第几次>.txt 与同名 .host(宿主采样)
  judge.py scene <场文件>              只查一场的环境够不够格,不看比值

规则
- 判线:P 段(不挂计数器)的 CPU 时间、A 段(挂计数器)的周期,rbird 比官方的倍数,两个的单侧上界都不超过 1.02 才算过。
  原线是 1.00,因测量噪声在看正式数之前改为 1.02,改的人是主线;通过也只写"不比官方差 2% 以上"。此线不再放宽。
- 一场装两份:甲是被测,乙是官方;各 8 轮,逐轮求甲比乙的对数,一场取中位(偶有一轮离群,中位比均值稳)。
- 两场为一对,一场甲先装、一场乙先装,取平均,抵掉装载次序;以"对"为单位算标准误。
- 对照组(官方对官方)与 rbird 组穿插:每个区组各一对,谁先谁后、对内哪场先都随机,种子定死。
- 只在 7 对、14 对时各看一次,每次单侧 97.5%(t 为 2.4469、2.1604),两次合起来误判不超过 5%。
  7 对:过就停;有一个指标下界超过 1.02 就不过;否则加到 14 对。14 对还定不了就是"未定",不再加。
- 对照组任一指标的下界超过 1.02,或上界低于 1/1.02:整批作废,先于其他结论。对照组只是没定下来的,照写,不影响 rbird 组。
- 指令数只列不判。
- 不到看数的时候不印比值。每场只认第一次合格的那次,合格之后又重跑的整批拒收。

退出码:0 过,1 不过,2 未定,3 作废或拒收,4 还没跑够或该加场
"""
import glob
import json
import math
import os
import random
import statistics as st
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path += [os.path.join(HERE, "../cases"), os.path.join(HERE, "../harness")]
from common import every  # noqa: E402

LINE = math.log(1.02)
T = {7: 2.4469, 14: 2.1604}
ROUNDS = 8
# 环境上限:在有 rbird 的数之前,参照 6 场官方对官方定的(别家占核 30 秒平均,四场不超过 7.6,两场到 11.9 与 12.7)
BEFORE = AFTER = 8.0  # 开跑前 120 秒、跑完后 60 秒,宿主上除本虚拟机外平均占几个核
DURING = 10.0  # 计时中任意 30 秒
STEAL_SEG, STEAL_AVG = 0.005, 0.001  # 被测那个核被宿主拿走的时间占比:单段、全场平均
STEAL_VM = 0.005  # 整台虚拟机,从空闲开始到跑完
VOIDS = 6  # 每看一次数之前,作废超过这么多场就停下查环境
METRICS = {
    "CPU 时间": ("P", lambda x: x["CPU 微秒"]),
    "周期": ("A", lambda x: x["cycles:u"] + x["cycles:k"]),
    "指令数(只列)": ("A", lambda x: x["instructions:u"] + x["instructions:k"]),
}
GATE = ("CPU 时间", "周期")


class Refuse(Exception):
    """场次不合排程,不能算。"""


def plan(seed):
    rnd, out = random.Random(seed), []
    for b in range(1, 15):
        for g in rnd.sample(["rbird", "对照"], 2):
            for k, first in enumerate(rnd.sample(["甲", "乙"], 2), 1):
                out.append({"场": f"{b:02d}-{'r' if g == 'rbird' else 'c'}{k}", "区组": b, "组": g, "先装": first})
    return out


def lines(text):
    return [json.loads(l) for l in text.splitlines() if l.startswith("{")]


def others(host, a, b):
    """宿主在 [a, b] 里除本虚拟机外平均占几个核;采样盖不住就是 None。"""
    h = [x for x in host if a <= x[0] <= b]
    if len(h) < 2 or h[0][0] - a > 5 or b - h[-1][0] > 5 or any(y[0] - x[0] > 5 for x, y in zip(h, h[1:])):
        return None
    busy = sum(h[-1][1]) - sum(h[0][1]) - sum(v[1] for v in h[-1][2]) + sum(v[1] for v in h[0][2])
    return busy / 100 / (h[-1][0] - h[0][0])


def fit(text, host):
    """这一场的环境合不合格,返回不合格的理由。只看环境和跑没跑完,不看比值。"""
    d = lines(text)
    seg = [x for x in d if "rate" in x]
    env = {x["环境"]: x for x in d if "环境" in x}
    why = []
    if not any(l.startswith("退出码 0 ") for l in text.splitlines()) or not any("drops_proved" in x for x in d):
        return ["没跑完或掉过线"]
    if set(env) != {"空闲前", "开跑前", "跑完后"}:
        return ["缺环境记录"]
    if env["开跑前"]["时刻"] - env["空闲前"]["时刻"] < 180:
        why.append("空闲不足 3 分钟")
    for e in env.values():
        if (e["enabled"], e["defrag"]) != ("always", "madvise"):
            why.append(f"大页设置不对:{e['enabled']}/{e['defrag']}")
    a, b = env["空闲前"]["stat"], env["跑完后"]["stat"]
    if (v := (b[7] - a[7]) / (sum(b[:8]) - sum(a[:8]))) > STEAL_VM:
        why.append(f"整机被拿走 {v:.2%}")
    took = [x["被拿走"] * x["rate"] / 1e6 for x in seg]
    if max(took) > STEAL_SEG or st.mean(took) > STEAL_AVG:
        why.append(f"被拿走最多 {max(took):.2%}、平均 {st.mean(took):.2%}")
    h = [json.loads(l) for l in host.splitlines() if l.startswith("[")]
    t, a, b = env["开跑前"]["时刻"], seg[0]["起止"][0], seg[-1]["起止"][1]
    end = env["跑完后"]["时刻"]
    for what, top, v in (("开跑前", BEFORE, others(h, t - 120, t)), ("跑完后", AFTER, others(h, end - 60, end))):
        if v is None or v > top:
            why.append(f"{what}宿主别家占 {v if v is None else round(v, 1)} 核")
    win = [others(h, x, x + 30) for x in range(int(a), int(b) - 30, 5)]
    if None in win or max(win) > DURING:
        why.append("计时中宿主采样有缺" if None in win else f"计时中宿主别家 30 秒平均到 {max(win):.1f} 核")
    return why


def scene(text, p):
    """核对这一场和排程一致,返回各指标的对数比值(甲比乙)、大页、程序指纹。"""
    d = lines(text)
    load = [x["load"] for x in d if "load" in x]
    if load != (["甲", "乙"] if p["先装"] == "甲" else ["乙", "甲"]):
        raise Refuse(f"{p['场']} 装载次序是 {load}")
    sha = next(x for x in d if x.get("环境") == "空闲前")["程序"]
    out = {}
    for m, (g, f) in METRICS.items():
        a, b = ([f(x) for x in d if x.get("group") == g and x["dut"] == n] for n in "甲乙")
        if len(a) != ROUNDS or len(b) != ROUNDS:
            raise Refuse(f"{p['场']} {g} 段有 {len(a)}、{len(b)} 轮,要 {ROUNDS}")
        out[m] = st.median(math.log(x / y) for x, y in zip(a, b))
    return out, next(x for x in d if "计时之后" in x)["计时之后"], sha


def bound(v):
    m, h = st.fmean(v), T[len(v)] * st.stdev(v) / math.sqrt(len(v))
    return m - h, m, m + h


def look(pairs, n):
    """前 n 对的结论。返回 (结论, 要印的行)。"""
    out, b = [], {}
    for g in ("rbird", "对照"):
        for m in METRICS:
            b[g, m] = bound([x[m] for x in pairs[g][:n]])
            lo, mid, hi = map(math.exp, b[g, m])
            out.append(f"  {g} {m}:{mid:.4f},下界 {lo:.4f},上界 {hi:.4f};各对 {[round(math.exp(x[m]), 3) for x in pairs[g][:n]]}")
    if off := [m for m in GATE if b["对照", m][0] > LINE or b["对照", m][2] < -LINE]:
        return "作废", out + [f"对照组偏了:{off}。整批作废,查环境"]
    if any(b["对照", m][2] > LINE for m in GATE):
        out.append("对照组自己没定下来(上界超过 1.02),只说明精度,不影响 rbird 组的结论")
    if every(GATE, lambda m: b["rbird", m][2] <= LINE, 2):
        return "过", out
    if any(b["rbird", m][0] > LINE for m in GATE):
        return "不过", out
    return "未定", out


def judge(order, read, names):
    """`read(文件名)` 给正文,`names` 是目录里有的场文件名。返回 (退出码, 要印的行)。"""
    out, got, pages, shas, voids = [], {}, {}, {}, {}
    known = {p["场"] for p in order}
    if stray := [n for n in names if n.split(".")[0] not in known]:
        raise Refuse(f"排程里没有:{stray}")
    ended = False
    for p in order:
        ks = sorted(int(n.split(".")[1]) for n in names if n.split(".")[0] == p["场"])
        if ks and ended:
            raise Refuse(f"{p['场']} 之前有场次还没合格就往下跑了")
        if ks != list(range(1, len(ks) + 1)):
            raise Refuse(f"{p['场']} 的次数不连续:{ks}")
        for k in ks:
            if p["场"] in got:
                raise Refuse(f"{p['场']} 第 {k - 1} 次已合格,不该再跑")
            text = read(f"{p['场']}.{k}.txt")
            if why := fit(text, read(f"{p['场']}.{k}.host")):
                voids.setdefault(1 if p["区组"] <= 7 else 2, []).append(f"{p['场']} 第 {k} 次:{';'.join(why)}")
                continue
            got[p["场"]], pages[p["场"]], sha = scene(text, p)
            shas.setdefault((p["组"], "甲"), set()).add(sha["甲"])
            shas.setdefault(("官方", "乙"), set()).add(sha["乙"])
        ended |= p["场"] not in got
    official = shas.get(("官方", "乙"), set()) | shas.get(("对照", "甲"), set())
    if len(official) > 1 or len(shas.get(("rbird", "甲"), ())) > 1 or official & shas.get(("rbird", "甲"), set()):
        raise Refuse(f"程序指纹对不上:{shas}")
    out.append(f"合格 {len(got)} 场;作废 {sum(map(len, voids.values()))} 场")
    out += [f"  作废 {x}" for v in voids.values() for x in v]
    if any(len(v) > VOIDS for v in voids.values()):
        return 3, out + [f"作废超过 {VOIDS} 场,停下查环境"]
    if len(got) not in (28, 56):
        return 4, out + [f"还没到看数的时候(28 场、56 场各看一次),不印比值"]
    pairs = {"rbird": [], "对照": []}
    for b in range(1, len(got) // 4 + 1):
        for g in pairs:
            two = [got[p["场"]] for p in order if (p["区组"], p["组"]) == (b, g)]
            pairs[g].append({m: st.fmean(x[m] for x in two) for m in METRICS})
    out += [f"程序指纹:{ {' '.join(k): sorted(v) for k, v in shas.items()} }", "各场跑完时的大页(MiB):"]
    out += [f"  {p['场']} {p['组']} 先装{p['先装']} {json.dumps(pages[p['场']], ensure_ascii=False)}" for p in order if p["场"] in got]
    r, more = look(pairs, 7)
    out += ["第一次看(7 对):", *more]
    if len(got) == 56:
        if r != "未定":
            raise Refuse(f"第一次看已是「{r}」,不该加场")
        r, more = look(pairs, 14)
        out += ["第二次看(14 对):", *more]
    elif r == "未定":
        return 4, out + ["结论:第一次看定不了,加到 14 对"]
    say = {"过": "过:不比官方差 2% 以上", "不过": "不过", "未定": "未定,不再加场", "作废": "作废"}[r]
    return {"过": 0, "不过": 1, "未定": 2, "作废": 3}[r], out + [f"结论:{say}"]


def main():
    what, *a = sys.argv[1:]
    if what == "plan":
        for p in plan(int(a[0])):
            print(json.dumps(p, ensure_ascii=False))
        return 0
    if what == "scene":
        why = fit(open(a[0]).read(), open(a[0][: -len(".txt")] + ".host").read())
        print("作废:" + ";".join(why) if why else "合格")
        return 3 if why else 0
    order = [json.loads(l) for l in open(a[0])]
    try:
        code, out = judge(order, lambda n: open(os.path.join(a[1], n)).read(), [os.path.basename(f) for f in glob.glob(os.path.join(a[1], "*.txt"))])
    except (Refuse, OSError) as e:
        print(f"拒收:{e}")
        return 3
    print("\n".join(out))
    return code


if __name__ == "__main__":
    sys.exit(main())
