#!/usr/bin/env python3
"""按用例与运行结果更新 docs/REQUIREMENTS.md 的"用例""状态"两列和开头的统计。

用例列:compat/cases/**/case.toml 里 covers 写了该编号、且已有标准答案(expected.txt)的用例。
状态列:compat/cases/results.json 里 rbird 的结果 —— 该编号的用例全过为"通过",有一个不过为"不一致",否则"未测"。
手工判定(不能自动跑的)写在 results.json 的 manual 里。

用法: coverage.py [--check]    --check 只检查文档是否最新、编号是否有误,不改文件
"""
import json
import pathlib
import re
import sys
import tomllib

HERE = pathlib.Path(__file__).resolve().parent
DOC = HERE.parent.parent / "docs" / "REQUIREMENTS.md"
RES = HERE / "results.json"
ROW = re.compile(r"^\| ([A-Z0-9]+-[A-Za-z0-9-]+) \|")


def split(line):
    return [c.strip() for c in re.split(r"(?<!\\)\|", line.strip())[1:-1]]


def main():
    check = "--check" in sys.argv
    results = json.loads(RES.read_text()) if RES.exists() else {}
    rbird, manual = results.get("rbird", {}), results.get("manual", {})
    text = DOC.read_text()
    ids = [m[1] for l in text.split("\n") if (m := ROW.match(l))]
    dup = {i for i in ids if ids.count(i) > 1}
    if dup:
        sys.exit(f"编号重复: {sorted(dup)}")
    cover, pending = {}, []
    for f in sorted(HERE.glob("**/case.toml")):
        name = str(f.parent.relative_to(HERE))
        meta = tomllib.loads(f.read_text())
        bad = [c for c in meta["covers"] if c not in ids]
        if bad:
            sys.exit(f"{name}: covers 里没有这些编号 {bad}")
        if not (f.parent / "expected.txt").exists():
            pending.append(name)
            continue
        for c in meta["covers"]:
            cover.setdefault(c, []).append(name)

    def state(i):
        if i in manual:
            return manual[i]
        got = [rbird.get(n) for n in cover.get(i, [])]
        if "fail" in got:
            return "不一致"
        return "通过" if got and all(g == "pass" for g in got) else "未测"

    stat, out = {}, []
    for l in text.split("\n"):
        m = ROW.match(l)
        if m:
            c = split(l)
            st = state(m[1])
            c[6], c[7] = "<br>".join(cover.get(m[1], [])) or "—", st
            l = "| " + " | ".join(c) + " |"
            s = stat.setdefault(c[1], dict(n=0, cased=0, ok=0, bad=0))
            s["n"] += 1
            s["cased"] += m[1] in cover
            s["ok"] += st == "通过"
            s["bad"] += st == "不一致"
        out.append(l)
    tbl = ["| 里程碑 | 条数 | 有用例(官方 bird 已跑通) | rbird 通过 | 不一致 |", "|---|---|---|---|---|"]
    tot = dict(n=0, cased=0, ok=0, bad=0)
    must = dict(tot)
    for k in sorted(stat):
        s = stat[k]
        tbl.append(f"| {k} | {s['n']} | {s['cased']} | {s['ok']} | {s['bad']} |")
        for x in tot:
            tot[x] += s[x]
            must[x] += s[x] if k in "1234" else 0
    for name, t in (("**1–4 合计(替换前必须全绿)**", must), ("全部", tot)):
        pct = f"({100 * t['cased'] / t['n']:.0f}%)"
        tbl.append(f"| {name} | {t['n']} | {t['cased']} {pct} | {t['ok']} | {t['bad']} |")
    ncase = len(list(HERE.glob("**/expected.txt")))
    tbl.append(f"\n用例 {ncase} 个已有标准答案" + (f",{len(pending)} 个还没有:{'、'.join(pending)}" if pending else "") + "。")
    new = re.sub(r"(<!-- 统计开始 -->\n).*?(<!-- 统计结束 -->)", lambda m: m[1] + "\n".join(tbl) + "\n" + m[2], "\n".join(out), flags=re.S)
    if check:
        if new != text:
            sys.exit("docs/REQUIREMENTS.md 不是最新的,请运行 compat/cases/coverage.py")
        return
    DOC.write_text(new)
    print("\n".join(tbl))


main()
