#!/usr/bin/env python3
"""验 run.py 的判定:没量到东西的一律不能算过。不起守护进程,不用实验机。

  run_check.py [别的 run.py]      给了路径就验那一份:拿改动前的来验,应当判不过(证明这些情形真能查出毛病)
"""
import argparse
import contextlib
import importlib.util
import io
import os
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "harness"))
A, B, C = [("x", "1")], [("x", "2")], [("x", "1"), ("y", "2")]
TIMEOUT, SHORT, FAIL = "Timeout", "Short", "Fail"
CLOCK = lambda: [("x", time.strftime("%H:%M:%S"))]
# 说明、选项、是否专有用例、依次每一份记下的东西(字符串是抛出的异常,函数当场调)、该判什么
CASES = [
    ("两边一致", {}, False, [A, A], "pass"),
    ("两边不同", {}, False, [A, B], "fail"),
    ("条数不同", {}, False, [A, C], "fail"),
    ("双边都空", {}, False, [[], []], "error"),
    ("官方那边空", {}, False, [[], A], "error"),
    ("rbird 那边空", {}, False, [A, []], "error"),
    ("只跑 rbird,空", {"impl": "rbird"}, False, [[]], "error"),
    ("只跑 bird,空", {"impl": "bird"}, False, [[]], "error"),
    ("只跑 rbird,有记录", {"impl": "rbird"}, False, [A], "pass"),
    ("官方两遍都空", {"twice": True}, False, [[], []], "error"),
    ("专有用例空", {}, True, [[]], "error"),
    ("专有用例单跑,空", {"impl": "rbird"}, True, [[]], "error"),
    ("专有用例有记录", {}, True, [A], "pass"),
    ("专有用例记了假", {}, True, [[("x", "False")]], "fail"),
    ("专有用例单跑,记了假", {"impl": "rbird"}, True, [A + [("y", "False")]], "fail"),
    ("对照用例两边都是假", {}, False, [[("x", "False")], [("x", "False")]], "pass"),
    ("改坏后两份都空", {"mutate": True}, False, [[], []], "error"),
    ("改坏后那份空", {"mutate": True}, False, [A, []], "error"),
    ("改坏时原样就空", {"mutate": True}, False, [[], A], "error"),
    ("改坏时原样就空,改坏后等不到", {"mutate": True}, False, [[], TIMEOUT], "error"),
    ("改坏后比出差别", {"mutate": True}, False, [A, B], "pass"),
    ("改坏后比不出差别", {"mutate": True}, False, [A, A], "fail"),
    ("改坏后等不到", {"mutate": True}, False, [A, TIMEOUT], "pass"),
    ("改坏后不够数", {"mutate": True}, False, [A, SHORT], "pass"),
    ("改坏后环境出错", {"mutate": True}, False, [A, FAIL], "error"),
    ("没写 MUTATE", {"mutate": True}, False, [A, None], None),
    ("记了没规整的时刻,隔开跑", {"gap": 1.1}, False, [CLOCK, CLOCK], "fail"),
    ("记录项是空字符串", {}, False, [[("x", "")], [("x", "")]], "look"),
    ("记录项里有空列表", {}, False, [[("x", "[1, []]")], [("x", "[1, []]")]], "look"),
]


def load(path):
    spec = importlib.util.spec_from_file_location("run_under_check", path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def main():
    run = load(sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "run.py"))
    if not hasattr(run, "judge"):
        sys.exit("这份 run.py 里没有 judge,不能验")
    bad = 0
    with tempfile.TemporaryDirectory() as d:
        for what, opt, only, gives, want in CASES:
            p = os.path.join(d, "x.only.py" if only else "x.case.py")
            with open(p, "w") as f:
                f.write("COVERS = []\n")
            left = iter(gives)

            def one(*_):
                g = next(left)
                if isinstance(g, str):
                    raise getattr(run.lab, g)("造的")
                return g() if callable(g) else g

            run.one = one
            o = argparse.Namespace(**{"impl": "both", "twice": False, "mutate": False, "v": False, "gap": 0, **opt})
            said = io.StringIO()
            try:
                with contextlib.redirect_stdout(said):
                    got = run.judge(p, "x", o)
            except Exception as e:
                got = f"抛出 {e!r}"
            if got != want:
                bad += 1
                print(f"不对 {what}:应判 {want},判成 {got}")
    print(f"{len(CASES)} 种情形,{bad} 种不对")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
