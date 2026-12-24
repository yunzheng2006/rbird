#!/usr/bin/env python3
"""规范清单:从需求表和用例文件直接生成每个条目的状态。

用法:
  python3 -B catalog.py --reqs docs/REQUIREMENTS.md --edge compat/cases/edge.txt \
      --owners compat/cases/owner.txt --cases compat/cases

输出(标准输出): TSV 表,每条一行。
输出(标准错误): 按组x分类交叉表,含断言。

分类:
  ok          - 有用例且有 t.rec()
  no-test     - 完全没有用例
  no-rec      - 有用例但没有 t.rec()(会产生 0 项)
  assert-only - 有用例但只靠断言/退出码,没有 t.rec()
  excluded    - edge.txt 排除
"""
import argparse
import ast
import hashlib
import pathlib
import re
import sys


def expand_edge_txt(path):
    excluded = set()
    for line in open(path):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^([A-Z]+)-(\d+)\.\.(\d+)", line)
        if m:
            prefix, start, end = m.group(1), int(m.group(2)), int(m.group(3))
            for i in range(start, end + 1):
                excluded.add(f"{prefix}-{i:03d}")
            continue
        m = re.match(r"^([A-Z]+-\d+)", line)
        if m:
            excluded.add(m.group(1))
    return excluded


def load_items(path):
    items = {}
    for line in open(path):
        m = re.match(r"^\| ([A-Z]+-\d+) \| (\d+) \|", line)
        if m:
            items[m.group(1)] = int(m.group(2))
    return items


def load_owners(path):
    owners = {}
    try:
        for line in open(path):
            if line.startswith("#") or not line.strip():
                continue
            parts = line.strip().split()
            if len(parts) >= 2:
                for item_id in parts[1:]:
                    owners[item_id] = parts[0]
    except FileNotFoundError:
        pass
    return owners


GROUP_MAP = {
    "BGP": "bgp", "BFD": "igp", "CMD": "conf", "CFG": "conf",
    "CMT": "conf", "EXC": "sys", "FLT": "conf", "KRN": "sys",
    "LIFE": "sys", "LOG": "sys", "OVL": "sys", "OSPF": "igp",
    "RIB": "rib", "SW": "conf", "RPKI": "bgp", "RCF": "conf",
}

CATS = ("ok", "no-test", "no-rec", "assert-only")


def guess_group(item_id):
    return GROUP_MAP.get(item_id.split("-")[0], "?")


def scan_cases(cases_dir):
    cases_path = pathlib.Path(cases_dir)

    # 第一遍:找出含 >= 2 处 t.rec() 的辅助模块(测试框架,不是偶尔一处的工具模块)
    rec_modules = set()
    for f in sorted(cases_path.rglob("*.py")):
        if "harness" in str(f) or "__pycache__" in str(f):
            continue
        if f.name.endswith(".case.py") or f.name.endswith(".only.py"):
            continue
        text = f.read_text()
        if text.count("t.rec(") >= 2:
            rec_modules.add(f.stem)

    # 第二遍:扫描 case/only 文件
    cover_map = {}
    for f in sorted(cases_path.rglob("*.py")):
        if "harness" in str(f) or "__pycache__" in str(f):
            continue
        name = f.name
        if name.endswith(".case.py"):
            ftype = "case"
        elif name.endswith(".only.py"):
            ftype = "only"
        else:
            continue
        text = f.read_text()
        has_rec = "t.rec(" in text or "t.routes(" in text or "t.times(" in text
        # 跟进 import:如果本文件导入了含 t.rec() 的辅助模块,也算有 rec
        if not has_rec:
            try:
                tree = ast.parse(text)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            if alias.name.split(".")[0] in rec_modules:
                                has_rec = True
                    elif isinstance(node, ast.ImportFrom):
                        if node.module and node.module.split(".")[0] in rec_modules:
                            has_rec = True
            except Exception:
                pass
        has_assert = "assert " in text or "raise " in text
        try:
            tree = ast.parse(text)
            for node in tree.body:
                if (isinstance(node, ast.Assign)
                        and getattr(node.targets[0], "id", None) == "COVERS"):
                    for item in ast.literal_eval(node.value):
                        cover_map.setdefault(item, []).append({
                            "file": str(f),
                            "type": ftype,
                            "has_rec": has_rec,
                            "has_assert": has_assert,
                        })
        except Exception:
            pass
    return cover_map


def classify(covers):
    if not covers:
        return "no-test"
    if any(c["has_rec"] for c in covers):
        return "ok"
    if any(c["has_assert"] for c in covers):
        return "assert-only"
    return "no-rec"


def main():
    ap = argparse.ArgumentParser(description="规范清单")
    ap.add_argument("--reqs", required=True, help="REQUIREMENTS.md 路径")
    ap.add_argument("--edge", required=True, help="edge.txt 路径")
    ap.add_argument("--owners", required=True, help="owner.txt 路径")
    ap.add_argument("--cases", required=True, help="用例目录路径")
    args = ap.parse_args()

    items = load_items(args.reqs)
    excluded = expand_edge_txt(args.edge)
    owners = load_owners(args.owners)
    cover_map = scan_cases(args.cases)

    # 计算需求表 sha256
    reqs_sha = hashlib.sha256(open(args.reqs, "rb").read()).hexdigest()[:12]

    # TSV 表头
    print("编号\t里程碑\t必需\t用例文件\t有t.rec\t归属\t分类")

    # 交叉表数据
    cross = {}  # (group, cat) → count
    rows = []

    for item_id in sorted(items.keys()):
        ms = items[item_id]
        is_required = ms <= 4 and item_id not in excluded
        covers = cover_map.get(item_id, [])
        group = owners.get(item_id, guess_group(item_id))
        cat = classify(covers) if is_required else "excluded"

        files = "; ".join(pathlib.Path(c["file"]).name for c in covers) if covers else "-"
        has_rec = "yes" if any(c["has_rec"] for c in covers) else "no"
        req_str = "yes" if is_required else "no"

        print(f"{item_id}\t{ms}\t{req_str}\t{files}\t{has_rec}\t{group}\t{cat}")

        if is_required:
            cross[(group, cat)] = cross.get((group, cat), 0) + 1

    # 交叉表输出到 stderr
    err = sys.stderr
    groups = sorted(set(g for g, _ in cross.keys()))
    ms14_total = sum(1 for m in items.values() if m <= 4)
    ms14_excluded = len({i for i in excluded & set(items.keys()) if items.get(i, 99) <= 4})
    required_total = ms14_total - ms14_excluded

    err.write(f"\n# catalog.py 交叉表\n")
    err.write(f"# 需求表: {args.reqs} sha256={reqs_sha}\n")
    err.write(f"# 时间: {__import__('datetime').datetime.now(__import__('datetime').timezone.utc).isoformat()}\n")
    err.write(f"# 里程碑 1-4: {ms14_total}, 排除: {ms14_excluded}, 必需: {required_total}\n\n")

    # 表头
    header = f"{'组':<8}" + "".join(f"{c:<14}" for c in CATS) + f"{'合计':<8}"
    err.write(header + "\n")
    err.write("-" * len(header) + "\n")

    grand = {c: 0 for c in CATS}
    for g in groups:
        row_total = 0
        line = f"{g:<8}"
        for c in CATS:
            n = cross.get((g, c), 0)
            grand[c] += n
            row_total += n
            line += f"{n:<14}"
        line += f"{row_total:<8}"
        err.write(line + "\n")

    # 合计行
    err.write("-" * len(header) + "\n")
    gt = sum(grand.values())
    line = f"{'合计':<8}" + "".join(f"{grand[c]:<14}" for c in CATS) + f"{gt:<8}"
    err.write(line + "\n\n")

    # 断言
    if gt != required_total:
        err.write(f"ERROR: 交叉表合计 {gt} != 必需总数 {required_total}\n")
        sys.exit(2)
    err.write(f"OK: 交叉表合计 = 必需总数 = {required_total}\n")


if __name__ == "__main__":
    main()
