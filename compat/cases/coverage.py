#!/usr/bin/env python3
"""按用例与运行结果更新 docs/REQUIREMENTS.md 的"用例""状态"两列和开头的统计。

用例列:compat/cases/**/*.case.py 顶部 COVERS 里写了该编号,且在 results.json 的 bird 里为 pass(官方 bird 两遍一致)的用例。
状态列(见 state):
  不一致    有一个用例不过,或手工记了"不一致"(已知的毛病,旧的自动结果盖不掉它;修好后删掉那条手工记录)
  待核      写在 suspect 里:用例没有真正验到要求,过了也不算;纯手工的条目记了"待核";
            第一台的挡路项(first.txt)另有两种:用例里还有裸写的 all(…)(lint.py),或跑测与改程序同组、验收还没复核
  未测      有用例还没跑出有效结果(没跑、只有一部分跑了、或记录里有空值"look"),或没有用例
  旧版结果  都过了,但不是 candidate 那个程序跑的,或没记是哪个程序
  通过      都过了,而且全是 candidate 那个程序跑的
有自动用例的条目不看手工记的"通过"。只有纯手工的才看,也要写明是哪个程序。

results.json 里 rbird、bird 每条是 {"result", "sha256", "commit", "date", "vm"},由 run.py --record 写、用 --take 收进来,不要手抄。
null 是当时没有记录,不补猜的值。只跑 rbird 的用例(*.only.py,bird 没有对应功能)在用例列标"(专有)",不计入"官方 bird 已跑通"。
只看已加入 git 的用例。

用法: coverage.py [--check]          --check 只检查文档是否最新、编号是否有误,不改文件
      coverage.py --take 文件…       把 run.py --record 写的结果收进 results.json;同一个程序有一遍不过就算不过
"""
import ast
import json
import pathlib
import re
import subprocess
import sys

import lint

HERE = pathlib.Path(__file__).resolve().parent
DOC = HERE.parent.parent / "docs" / "REQUIREMENTS.md"
RES = HERE / "results.json"
EDGE = DOC.parent / "EDGE.md"
ROW = re.compile(r"^\| ([A-Z0-9]+-[A-Za-z0-9-]+) \|")


def split(line):
    return [c.strip() for c in re.split(r"(?<!\\)\|", line.strip())[1:-1]]


def covers(f):
    for n in ast.parse(f.read_text()).body:
        if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", None) == "COVERS":
            return ast.literal_eval(n.value)
    sys.exit(f"{f}: 没有写 COVERS")


def tools(names, how):
    """一条挡路项用到的文件:覆盖它的用例,加测法里点名的整机脚本(xx.py)。"""
    fs = [HERE / (n + (".py" if n.endswith(".only") else ".case.py")) for n in names]
    for n in re.findall(r"(\w+)\.py", how):
        some = [f for d in ("cases/load", "bench") if (f := HERE.parent / d / f"{n}.py").exists()]
        fs += some or sys.exit(f"first.txt: 没有脚本 {n}.py")
    return fs


def loose(fs):
    """这些文件里还有裸写 all(…) 的:没量到东西也会算过。"""
    return [f for f in fs if any(r[1] == "all" for r in lint.scan(f))]


def verdict(x):
    """(结果, 程序 sha256)。以前的记录只有一个词,没有程序。"""
    return (x, None) if x is None or isinstance(x, str) else (x["result"], x.get("sha256"))


def state(i, names, rbird, manual, suspect, cand, hold=False):
    """一条要求的状态。names:覆盖它的全部用例,官方还没跑通的也在内。hold:过了也要先等复核或清用例。"""
    hand, by = verdict(manual.get(i))
    got = [verdict(rbird.get("cases/" + n)) for n in names]
    if hand == "不一致" or any(r in ("fail", "error") for r, _ in got):
        return "不一致"
    if i in suspect:
        return "待核"
    if names:
        if any(r != "pass" for r, _ in got):
            return "未测"
        fresh = cand and {h for _, h in got} == {cand}
    elif hand == "通过":
        fresh = cand and by == cand
    else:
        return hand or "未测"
    return "旧版结果" if not fresh else "待核" if hold else "通过"


def first():
    """第一台换装的挡路项:{编号: (跑测, 改程序, 测法)}。"""
    return {x[0]: tuple(x[1:]) for l in (HERE / "first.txt").read_text().split("\n") if l.strip() and not l.startswith("#") for x in [l.split(" ", 3)]}


def take(results, files):
    """收 run.py --record 写的文件。缺字段的不收;同一个程序记过不过的,不许被后来的一遍通过盖掉。"""
    for f in files:
        for side, some in json.loads(pathlib.Path(f).read_text()).items():
            if side not in ("bird", "rbird"):
                sys.exit(f"{f}: 看不懂 {side}")
            for name, new in some.items():
                if lack := [k for k in ("result", "sha256", "commit", "date", "vm") if not new.get(k)]:
                    sys.exit(f"{f}: {name} 缺 {lack}")
                was, by = verdict(results.setdefault(side, {}).get(name))
                if by == new["sha256"] and was != "pass" and new["result"] == "pass":
                    print(f"{name}: 这个程序记过 {was},保留;查清后手工删掉那条再收")
                    continue
                results[side][name] = new


def dump(results):
    """每条一行,差异好读。"""
    j = lambda x: json.dumps(x, ensure_ascii=False)
    out = []
    for k, v in results.items():
        some = isinstance(v, dict) and k != "candidate"
        out.append(f" {j(k)}: " + ("{\n" + ",\n".join(f"  {j(a)}: {j(b)}" for a, b in v.items()) + "\n }" if some else j(v)))
    return "{\n" + ",\n".join(out) + "\n}\n"


def edge_doc(rows, ids, plan):
    """docs/EDGE.md:边缘节点上线必需的子集。不需要的列在 edge.txt,其余都必需。"""
    skip = {}
    for l in (HERE / "edge.txt").read_text().split("\n"):
        if not l.strip() or l.startswith("#"):
            continue
        k, why = l.split(" ", 1)
        m = re.fullmatch(r"([A-Z]+-)(\d+)(?:\.\.(\d+))?", k) or sys.exit(f"edge.txt: 看不懂 {k}")
        for n in range(int(m[2]), int(m[3] or m[2]) + 1):
            i = f"{m[1]}{n:03d}"
            if i in ids:
                skip[i] = why
            elif not m[3]:
                sys.exit(f"edge.txt: 没有编号 {i}")
    owner = {}
    for l in (HERE / "owner.txt").read_text().split("\n"):
        if l.strip() and not l.startswith("#"):
            who, *some = l.split()
            for i in some:
                if i not in ids or i in owner:
                    sys.exit(f"owner.txt: 没有编号或写了两次 {i}")
                owner[i] = who
    if wrong := [i for i in plan if i not in ids or i in owner]:
        sys.exit(f"first.txt: 没有编号,或 owner.txt 里也写了:{wrong}")
    owner |= {i: x[1] for i, x in plan.items()}
    need = [c for c in rows if c[0] not in skip]
    by = lambda st: [c for c in need if c[7] == st]
    ok, bad, pend = by("通过"), by("不一致"), by("待核")
    old = by("旧版结果")
    un = [c for c in need if c[7] not in ("通过", "不一致", "待核", "旧版结果")]
    none = [c for c in un if c[6] == "—"]
    some = [c for c in un if c[6] != "—"]
    assert len(ok) + len(bad) + len(pend) + len(old) + len(some) + len(none) == len(need)
    short = lambda x: x if len(x) <= 90 else x[:90].rsplit("`", 1)[0] + "…" if x[:90].count("`") % 2 else x[:90] + "…"
    out = ["# 边缘节点上线必需的条目", "",
           "由 `compat/cases/coverage.py` 生成,不要手改。边缘节点:多上游全表 eBGP、iBGP 反射、OSPF v2/v3 加 BFD、RPKI、多张内核表。",
           "里程碑 1–4 里不需要的列在 `compat/cases/edge.txt` 并写明理由,其余都必需。", "",
           f"**必需 {len(need)} 条:绿 {len(ok)},红 {len(bad)},待核 {len(pend)},旧版结果 {len(old)},有用例无有效结果 {len(some)},没有用例 {len(none)}**。全绿才可以上线。\"绿\"只算当前候选程序跑出来的;以前别的程序过的、没记是哪个程序的,都算\"旧版结果\"。", "",
           "另有逐台门槛:替换某一台之前,用它的真实配置分别跑官方与 rbird,`compat/bestdiff.py` 逐条比各表最优与内核表,有任何不同就不上;`compat/bestdiff.py check` 报出阻断的警告(BGP-051)也不上。", ""]
    ours = [c for c in rows if c[0] in plan]
    assert len(ours) == len(plan)
    tell = lambda c: "没有用例" if c[7] == "未测" and c[6] == "—" else "没有有效结果" if c[7] == "未测" else c[7]
    count = {}
    for c in ours:
        count[tell(c)] = count.get(tell(c), 0) + 1
    out += [f"## 第一台换装的挡路项({len(plan)})", "", "全绿才可以换第一台:" + ",".join(f"{k} {v}" for k, v in sorted(count.items())) + "。",
            "跑测的人和改程序的人不能是同一个;带 † 的是同一组,验收要重跑一遍或核过原始数据才能绿。只有定稿候选跑出来的算数,之前的只当预跑。", "",
            "| 编号 | 现状 | 跑测 | 改程序 | 怎么测 |", "|---|---|---|---|---|"]
    out += [f"| {c[0]} | {tell(c)}{'(有条件不要)' if c[0] in skip else ''} | {plan[c[0]][0]}{' †' if plan[c[0]][0] == plan[c[0]][1] else ''} | {plan[c[0]][1]} | {plan[c[0]][2]} |" for c in ours] + [""]
    for name, rs in (("红", bad), ("待核", pend), ("有用例,还没有有效结果", some), ("没有用例", none)):
        out += [f"## {name}({len(rs)})", ""] + (["| 编号 | 归谁 | 要求 | 用例 |", "|---|---|---|---|"] + [f"| {c[0]} | {owner.get(c[0], c[5])} | {short(c[2])} | {c[6]} |" for c in rs] if rs else ["无。"]) + [""]
    out += [f"## 旧版结果({len(old)})", "", "以前过了,要用当前候选重跑:" + ("、".join(c[0] for c in old) or "无") + "。", ""]
    after = {i: w.removeprefix("后续:") for i, w in skip.items() if w.startswith("后续:")}
    text = {c[0]: c for c in rows}
    out += [f"## 第一台不挡、第七批要做的({len(after)})", "", "| 编号 | 归谁 | 要求 | 什么时候 | 现状 |", "|---|---|---|---|---|"]
    out += [f"| {i} | {owner.get(i, text[i][5])} | {text[i][2]} | {w} | {text[i][7]} |" for i, w in after.items()] + [""]
    skip = {i: w for i, w in skip.items() if i not in after}
    out += [f"## 不需要的({len(skip)})", "", "| 编号 | 理由 |", "|---|---|"] + [f"| {i} | {w} |" for i, w in skip.items()]
    return "\n".join(out) + "\n"


def main():
    check = "--check" in sys.argv
    results = json.loads(RES.read_text()) if RES.exists() else {}
    if "--take" in sys.argv:
        take(results, sys.argv[sys.argv.index("--take") + 1:])
        RES.write_text(dump(results))
    rbird, manual, suspect = results.get("rbird", {}), results.get("manual", {}), results.get("suspect", {})
    cand = results.get("candidate", {}).get("sha256")
    lane = results.get("lane", {})
    if wrong := [k for k, v in lane.items() if v not in ("共用", "独占") or (k not in rbird and k not in manual)]:
        sys.exit(f"results.json 的 lane 不对:{wrong}")
    text = DOC.read_text()
    ids = [m[1] for l in text.split("\n") if (m := ROW.match(l))]
    if wrong := [i for i in (*manual, *suspect) if i not in ids]:
        sys.exit(f"results.json 里没有这些编号:{wrong}")
    dup = {i for i in ids if ids.count(i) > 1}
    if dup:
        sys.exit(f"编号重复: {sorted(dup)}")
    bird, ncase = results.get("bird", {}), 0
    plan, review = first(), results.get("review", {})
    cover, waiting, pending, special = {}, {}, [], set()
    tracked = subprocess.run(["git", "ls-files", "."], cwd=HERE, capture_output=True, text=True, check=True).stdout.split("\n")
    for f in sorted(HERE / x for x in tracked if x.endswith((".case.py", ".only.py"))):
        only = f.name.endswith(".only.py")
        name = "cases/" + str(f.relative_to(HERE)).removesuffix(".case.py").removesuffix(".py")
        bad = [c for c in covers(f) if c not in ids]
        if bad:
            sys.exit(f"{name}: COVERS 里没有这些编号 {bad}")
        if only:
            for c in covers(f):
                cover.setdefault(c, []).append(name.removeprefix("cases/"))
                special.add(c)
            continue
        if verdict(bird.get(name))[0] != "pass":
            pending.append(name)
            for c in covers(f):
                waiting.setdefault(c, []).append(name.removeprefix("cases/"))
            continue
        ncase += 1
        for c in covers(f):
            cover.setdefault(c, []).append(name.removeprefix("cases/"))

    stat, out = {}, []
    for l in text.split("\n"):
        m = ROW.match(l)
        if m:
            c = split(l)
            if len(c) != 8:
                sys.exit(f"{m[1]}: 这一行有 {len(c)} 列,应为 8 列;正文里的 | 要写成 \\|")
            names = cover.get(m[1], []) + waiting.get(m[1], [])
            hold = m[1] in plan and (plan[m[1]][0] == plan[m[1]][1] and review.get(m[1]) != cand or loose(tools(names, plan[m[1]][2])))
            st = state(m[1], names, rbird, manual, suspect, cand, hold)
            c[6], c[7] = "<br>".join(x + ("(专有)" if x.endswith(".only") else "") for x in cover.get(m[1], [])) or "—", st
            if m[1] in waiting:
                c[6] = "<br>".join([c[6]] * (c[6] != "—") + [x + "(官方未跑通)" for x in waiting[m[1]]])
            l = "| " + " | ".join(c) + " |"
            s = stat.setdefault(c[1], dict(n=0, cased=0, own=0, ok=0, old=0, bad=0))
            s["n"] += 1
            s["cased"] += m[1] in cover and m[1] not in special
            s["own"] += m[1] in special
            s["ok"] += st == "通过"
            s["old"] += st == "旧版结果"
            s["bad"] += st == "不一致"
        out.append(l)
    tbl = ["| 里程碑 | 条数 | 有用例(官方 bird 已跑通) | 有用例(rbird 专有) | rbird 通过(当前候选) | 旧版结果 | 不一致 |", "|---|---|---|---|---|---|---|"]
    tot = dict(n=0, cased=0, own=0, ok=0, old=0, bad=0)
    must = dict(tot)
    for k in sorted(stat):
        s = stat[k]
        tbl.append(f"| {k} | {s['n']} | {s['cased']} | {s['own']} | {s['ok']} | {s['old']} | {s['bad']} |")
        for x in tot:
            tot[x] += s[x]
            must[x] += s[x] if k in "1234" else 0
    for name, t in (("**1–4 合计(替换前必须全绿)**", must), ("全部", tot)):
        pct = f"({100 * t['cased'] / t['n']:.0f}%)"
        tbl.append(f"| {name} | {t['n']} | {t['cased']} {pct} | {t['own']} | {t['ok']} | {t['old']} | {t['bad']} |")
    tbl.append(f"\n用例 {ncase} 个已在官方 bird 上跑通且两遍一致" + (f",{len(pending)} 个还没有:{'、'.join(pending)}" if pending else "") + "。")
    edge = edge_doc([c for l in out if (m := ROW.match(l)) and (c := split(l))[1] in "1234"], ids, plan)
    new = re.sub(r"(<!-- 统计开始 -->\n).*?(<!-- 统计结束 -->)", lambda m: m[1] + "\n".join(tbl) + "\n" + m[2], "\n".join(out), flags=re.S)
    if check:
        if new != text:
            sys.exit("docs/REQUIREMENTS.md 不是最新的,请运行 compat/cases/coverage.py")
        if not EDGE.exists() or EDGE.read_text() != edge:
            sys.exit("docs/EDGE.md 不是最新的,请运行 compat/cases/coverage.py")
        return
    DOC.write_text(new)
    EDGE.write_text(edge)
    print("\n".join(tbl))


if __name__ == "__main__":
    main()
