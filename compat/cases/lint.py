#!/usr/bin/env python3
"""找出用例里"没量到东西也会算过"的写法。

  lint.py                 列出全部:组、文件:行、哪类、在哪种地方、原文(制表符分隔)
  lint.py --gate [基线]   有裸写的 all(…) 就退出 1;给了基线(如 origin/main)只看相对它新增的行

各类:
  all     all(…) 的内容是推导或变量:空的恒为真。改用 common.every(序列, 条件, 至少几条)
  notany  not any(…):空的恒为真。先断言序列够数
  count   len / sum / count 的结果只有上限,或拿来等于 0
  default max / min 带 default:没有数据时悄悄给了个合格的值
  range   差值、用时只比上限:没发生的事用时也短
  loop    for 循环里断言、记录:循环零次就什么也没查
  absent  找不到就当没有:not re.search、== []、not in 日志。先证明真有时找得到
在哪种地方:等待(wait_until / settle 里)、记录(t.rec 里)、断言、其他
"""
import ast
import pathlib
import re
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
# 目录 → 组;拿不准的按维护它的模块
TEAM = {"bgp": "bgp", "ix": "bgp", "interop": "bgp", "ospf": "igp", "bfd": "igp", "edge": "igp", "kernel": "sys", "daemon": "sys", "static": "rib", "rib": "rib", "pipe": "rib",
        "rpki": "conf", "conf": "conf", "cli": "conf", "filter": "conf", "reconf": "conf", "commit": "conf", "mrt": "conf", "bmp": "conf", "load": "conf"}
LOAD = {"rib": "feed ask busy steady swap refilter", "sys": "ceiling oom kernmem restart stress", "igp": "freeze holdstat", "bgp": "broadcast firstmem flap idle inject sink thpoff"}


def name(n):
    return getattr(n.func, "id", getattr(n.func, "attr", "")) if isinstance(n, ast.Call) else ""


def shown(n):
    """写死的列表、元组不会是空的。"""
    return isinstance(n, (ast.List, ast.Tuple, ast.Set)) and n.elts and not any(isinstance(x, ast.Starred) for x in n.elts)


def fixed(n):
    """all 的参数条数写死:逐项列出,或对写死的一列做推导(没有筛选)。"""
    return shown(n) or isinstance(n, (ast.GeneratorExp, ast.ListComp)) and all([shown(g.iter) and not g.ifs for g in n.generators])


def counting(n):
    return any(name(x) in ("len", "sum", "count") for x in ast.walk(n))


def scan(path):
    src = path.read_text()
    tree = ast.parse(src)
    out = []

    def add(n, kind, where):
        out.append((n.lineno, kind, where, re.sub(r"\s+", " ", ast.get_source_segment(src, n) or "")[:150]))

    def walk(n, where):
        k = name(n)
        if k in ("wait_until", "settle", "wait"):
            where = "等待"
        elif k in ("rec", "times", "routes") and where != "等待":
            where = "记录"
        elif isinstance(n, (ast.Assert, ast.Raise)):
            where = "断言"
        if k == "all" and isinstance(n.func, ast.Name) and n.args and not fixed(n.args[0]):
            add(n, "all", where)
        if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.Not):
            if name(n.operand) == "any" and not fixed(n.operand.args[0]):
                add(n, "notany", where)
            elif name(n.operand) in ("search", "match", "findall"):
                add(n, "absent", where)
        if k in ("max", "min") and any(a.arg == "default" for a in n.keywords):
            add(n, "default", where)
        if isinstance(n, ast.Compare) and where != "等待":
            ops, right = n.ops, n.comparators
            zero = lambda x: isinstance(x, ast.Constant) and x.value in (0, None) and x.value is not False or isinstance(x, (ast.List, ast.Dict)) and not getattr(x, "elts", getattr(x, "keys", 1))
            upper = len(ops) == 1 and isinstance(ops[0], (ast.Lt, ast.LtE))
            plain = isinstance(n.left, ast.Name) or isinstance(n.left, ast.BinOp) and isinstance(n.left.op, ast.Mod)
            if len(ops) == 1 and isinstance(ops[0], ast.Eq) and zero(right[0]) and not plain:
                add(n, "count" if counting(n.left) else "absent", where)
            elif upper and counting(n.left):
                add(n, "count", where)
            elif upper and where in ("记录", "断言"):
                add(n, "range", where)
            elif isinstance(ops[0], ast.NotIn) and where in ("记录", "断言"):
                add(n, "absent", where)
        if isinstance(n, (ast.For, ast.While)) and not (isinstance(n, ast.For) and shown(n.iter)):
            if isinstance(n, ast.For) and any(isinstance(x, (ast.Assert, ast.Raise)) or name(x) in ("rec", "times", "routes") for x in ast.walk(n)):
                out.append((n.lineno, "loop", "循环", f"for {ast.unparse(n.target)} in {ast.unparse(n.iter)}"[:150]))
        # `if 不对: raise` 的条件也算断言
        if isinstance(n, ast.If) and any(isinstance(x, ast.Raise) for x in n.body):
            walk(n.test, "断言")
            for c in n.body + n.orelse:
                walk(c, where)
            return
        for c in ast.iter_child_nodes(n):
            walk(c, where)

    walk(tree, "其他")
    return sorted(set(out))


def owner(p):
    """归哪个组。公用的和 smoke/ 归管框架的 bgp。"""
    d = p.relative_to(ROOT).parts
    if d[1] == "load":
        return next((t for t, x in LOAD.items() if p.name.split(".")[0] in x.split()), "conf")
    return TEAM.get(d[1], {"ospfnet.py": "igp", "igpnet.py": "igp", "edgenet.py": "igp"}.get(p.name, "bgp"))


def files():
    return sorted([p for d in ("cases", "smoke", "bench") for p in (ROOT / d).rglob("*.py") if p.name != "lint.py"])


def main():
    a = sys.argv[1:]
    rows = [(owner(p), p, *r) for p in files() for r in scan(p)]
    if a[:1] != ["--gate"]:
        for team, p, line, kind, where, text in rows:
            print(team, f"{p.relative_to(ROOT)}:{line}", kind, where, text, sep="\t")
        return 0
    bad = [r for r in rows if r[3] == "all" and not (r[1].name == "common.py" and "ok(x)" in r[5])]
    if len(a) > 1:
        d = subprocess.run(["git", "diff", "-U0", a[1], "--", str(ROOT)], capture_output=True, text=True, check=True, cwd=ROOT).stdout
        new, f = set(), None
        for x in d.split("\n"):
            if x.startswith("+++ "):
                f = ROOT.parent / x[6:]
            elif m := re.match(r"@@ -\S+ \+(\d+)(?:,(\d+))?", x):
                new |= {(f, int(m[1]) + i) for i in range(int(m[2] or 1))}
        # 还没加进 git 的整份都算新的
        loose = subprocess.run(["git", "ls-files", "-o", "--exclude-standard", "--full-name", str(ROOT)], capture_output=True, text=True, check=True, cwd=ROOT).stdout.split()
        bad = [r for r in bad if (r[1], r[2]) in new or str(r[1].relative_to(ROOT.parent)) in loose]
    for team, p, line, _, _, text in bad:
        print(f"{p.relative_to(ROOT)}:{line} 裸写 all(…),改用 common.every(序列, 条件, 至少几条):{text}")
    print(f"裸写的 all {len(bad)} 处" + (f"(相对 {a[1]} 新增的)" if len(a) > 1 else ""))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
