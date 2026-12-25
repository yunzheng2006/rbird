#!/usr/bin/env python3
"""验 coverage.py 怎么定状态:旧的、不全的、手工记的"通过"都不能变绿。"""
import json
import pathlib
import sys
import tempfile

import coverage as cov

NOW, OLD = "a" * 64, "b" * 64
r = lambda result, sha=NOW: {"result": result, "sha256": sha, "commit": "c", "date": "2026-01-01", "vm": "VM1"}
# 说明、覆盖它的用例、自动结果、手工记录、在不在 suspect、该是什么
CASES = [
    ("全过,当前候选", "a b", {"a": r("pass"), "b": r("pass")}, None, False, "通过"),
    ("过了,旧程序", "a", {"a": r("pass", OLD)}, None, False, "旧版结果"),
    ("过了,没记程序", "a", {"a": r("pass", None)}, None, False, "旧版结果"),
    ("过了,以前只有一个词的记法", "a", {"a": "pass"}, None, False, "旧版结果"),
    ("一个新一个旧", "a b", {"a": r("pass"), "b": r("pass", OLD)}, None, False, "旧版结果"),
    ("look,手工写通过", "a", {"a": r("look")}, "通过", False, "未测"),
    ("没跑,手工写通过", "a", {}, "通过", False, "未测"),
    ("一部分没跑,手工写通过", "a b", {"a": r("pass")}, "通过", False, "未测"),
    ("一个过一个 look", "a b", {"a": r("pass"), "b": r("look")}, "通过", False, "未测"),
    ("不过,手工写通过", "a", {"a": r("fail")}, "通过", False, "不一致"),
    ("出错", "a b", {"a": r("pass"), "b": r("error")}, None, False, "不一致"),
    ("过了,手工记着不一致", "a", {"a": r("pass")}, "不一致", False, "不一致"),
    ("过了,手工写待核", "a", {"a": r("pass")}, "待核", False, "通过"),
    ("过了,但用例没验到", "a", {"a": r("pass")}, None, True, "待核"),
    ("没过,用例也没验到", "a", {"a": r("fail")}, None, True, "不一致"),
    ("纯手工通过,没写程序", "", {}, "通过", False, "旧版结果"),
    ("纯手工通过,旧程序", "", {}, r("通过", OLD), False, "旧版结果"),
    ("纯手工通过,当前候选", "", {}, r("通过"), False, "通过"),
    ("纯手工待核", "", {}, "待核", False, "待核"),
    ("什么都没有", "", {}, None, False, "未测"),
]


def main():
    bad = 0
    for what, names, auto, hand, sus, want in CASES:
        got = cov.state("X-1", names.split(), {"cases/" + k: v for k, v in auto.items()}, {"X-1": hand} if hand else {}, {"X-1": ""} if sus else {}, NOW)
        if got != want:
            bad += 1
            print(f"不对 {what}:应为 {want},得到 {got}")
    if (got := cov.state("X-1", ["a"], {"cases/a": r("pass", None)}, {}, {}, None)) != "旧版结果":
        bad += 1
        print(f"不对 没定候选:得到 {got}")

    for what, auto, want in [("过了但等复核", r("pass"), "待核"), ("旧程序的,等复核", r("pass", OLD), "旧版结果"), ("不过,等复核", r("fail"), "不一致")]:
        if (got := cov.state("X-1", ["a"], {"cases/a": auto}, {}, {}, NOW, True)) != want:
            bad += 1
            print(f"不对 {what}:应为 {want},得到 {got}")

    def take(have, new):
        with tempfile.TemporaryDirectory() as d:
            f = pathlib.Path(d) / "x.json"
            f.write_text(json.dumps({"rbird": {"cases/a": new}}))
            res = {"rbird": {"cases/a": have} if have else {}}
            try:
                cov.take(res, [f])
            except SystemExit:
                return "拒收"
            return res["rbird"]["cases/a"]

    for what, got, want in [
        ("新程序的通过盖掉旧程序的不过", take(r("fail", OLD), r("pass")), r("pass")),
        ("同一个程序不过,再过一遍", take(r("fail"), r("pass")), r("fail")),
        ("同一个程序过了,再不过", take(r("pass"), r("fail")), r("fail")),
        ("缺 sha256", take(None, r("pass", None)), "拒收"),
    ]:
        if got != want:
            bad += 1
            print(f"不对 收结果,{what}:得到 {got}")
    print(f"{len(CASES) + 8} 种情形,{bad} 种不对")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
