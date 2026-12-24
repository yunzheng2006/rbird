#!/usr/bin/env python3
"""按用例与运行结果更新 docs/REQUIREMENTS.md 的"用例""状态"两列和开头的统计。

用例列:compat/cases/**/*.case.py 顶部 COVERS 里写了该编号,且在 results.json 的 bird 里为 pass(官方 bird 两遍一致)的用例。
状态列:compat/cases/results.json 里 rbird 的结果 —— 该编号的用例全过为"通过",有一个不过为"不一致",否则"未测"。
只跑 rbird 的用例(*.only.py,bird 没有对应功能)在用例列标"(专有)",不计入"官方 bird 已跑通"。
只看已加入 git 的用例。手工判定(不能自动跑的)写在 results.json 的 manual 里。

用法: coverage.py [--check]    --check 只检查文档是否最新、编号是否有误,不改文件
"""
import ast
import json
import pathlib
import re
import subprocess
import sys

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


def edge_doc(rows, ids):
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
    need = [c for c in rows if c[0] not in skip]
    by = lambda st: [c for c in need if c[7] == st]
    ok, bad, un = by("通过"), by("不一致"), [c for c in need if c[7] not in ("通过", "不一致")]
    short = lambda x: x if len(x) <= 90 else x[:90].rsplit("`", 1)[0] + "…" if x[:90].count("`") % 2 else x[:90] + "…"
    out = ["# 边缘节点上线必需的条目", "",
           "由 `compat/cases/coverage.py` 生成,不要手改。边缘节点:多上游全表 eBGP、iBGP 反射、OSPF v2/v3 加 BFD、RPKI、多张内核表。",
           "里程碑 1–4 里不需要的列在 `compat/cases/edge.txt` 并写明理由,其余都必需。", "",
           f"**必需 {len(need)} 条:绿 {len(ok)},红 {len(bad)},未测 {len(un)}**(其中没有用例 {sum(c[6] == '—' for c in un)})。全绿才可以上线。", "",
           "另有逐台门槛:替换某一台之前,用它的真实配置分别跑官方与 rbird,`compat/bestdiff.py` 逐条比各表最优与内核表,有任何不同就不上;`compat/bestdiff.py check` 报出阻断的警告(BGP-051)也不上。", ""]
    for name, rs in (("红", bad), ("有用例,还没有有效结果", [c for c in un if c[6] != "—"]), ("没有用例", [c for c in un if c[6] == "—"])):
        out += [f"## {name}({len(rs)})", ""] + (["| 编号 | 归谁 | 要求 | 用例 |", "|---|---|---|---|"] + [f"| {c[0]} | {owner.get(c[0], c[5])} | {short(c[2])} | {c[6]} |" for c in rs] if rs else ["无。"]) + [""]
    out += [f"## 不需要的({len(skip)})", "", "| 编号 | 理由 |", "|---|---|"] + [f"| {i} | {w} |" for i, w in skip.items()]
    return "\n".join(out) + "\n"


def main():
    check = "--check" in sys.argv
    results = json.loads(RES.read_text()) if RES.exists() else {}
    rbird, manual = results.get("rbird", {}), results.get("manual", {})
    lane = results.get("lane", {})
    if wrong := [k for k, v in lane.items() if v not in ("共用", "独占") or (k not in rbird and k not in manual)]:
        sys.exit(f"results.json 的 lane 不对:{wrong}")
    text = DOC.read_text()
    ids = [m[1] for l in text.split("\n") if (m := ROW.match(l))]
    dup = {i for i in ids if ids.count(i) > 1}
    if dup:
        sys.exit(f"编号重复: {sorted(dup)}")
    bird, ncase = results.get("bird", {}), 0
    cover, pending, special = {}, [], set()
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
        if bird.get(name) != "pass":
            pending.append(name)
            continue
        ncase += 1
        for c in covers(f):
            cover.setdefault(c, []).append(name.removeprefix("cases/"))

    def state(i):
        if i in manual:
            return manual[i]
        got = [rbird.get("cases/" + n) for n in cover.get(i, [])]
        if "fail" in got or "error" in got:
            return "不一致"
        return "通过" if got and all(g == "pass" for g in got) else "未测"

    stat, out = {}, []
    for l in text.split("\n"):
        m = ROW.match(l)
        if m:
            c = split(l)
            if len(c) != 8:
                sys.exit(f"{m[1]}: 这一行有 {len(c)} 列,应为 8 列;正文里的 | 要写成 \\|")
            st = state(m[1])
            c[6], c[7] = "<br>".join(x + ("(专有)" if x.endswith(".only") else "") for x in cover.get(m[1], [])) or "—", st
            l = "| " + " | ".join(c) + " |"
            s = stat.setdefault(c[1], dict(n=0, cased=0, own=0, ok=0, bad=0))
            s["n"] += 1
            s["cased"] += m[1] in cover and m[1] not in special
            s["own"] += m[1] in special
            s["ok"] += st == "通过"
            s["bad"] += st == "不一致"
        out.append(l)
    tbl = ["| 里程碑 | 条数 | 有用例(官方 bird 已跑通) | 有用例(rbird 专有) | rbird 通过 | 不一致 |", "|---|---|---|---|---|---|"]
    tot = dict(n=0, cased=0, own=0, ok=0, bad=0)
    must = dict(tot)
    for k in sorted(stat):
        s = stat[k]
        tbl.append(f"| {k} | {s['n']} | {s['cased']} | {s['own']} | {s['ok']} | {s['bad']} |")
        for x in tot:
            tot[x] += s[x]
            must[x] += s[x] if k in "1234" else 0
    for name, t in (("**1–4 合计(替换前必须全绿)**", must), ("全部", tot)):
        pct = f"({100 * t['cased'] / t['n']:.0f}%)"
        tbl.append(f"| {name} | {t['n']} | {t['cased']} {pct} | {t['own']} | {t['ok']} | {t['bad']} |")
    tbl.append(f"\n用例 {ncase} 个已在官方 bird 上跑通且两遍一致" + (f",{len(pending)} 个还没有:{'、'.join(pending)}" if pending else "") + "。")
    edge = edge_doc([c for l in out if (m := ROW.match(l)) and (c := split(l))[1] in "1234"], ids)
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


main()
