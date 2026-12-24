#!/usr/bin/env python3
"""总表生成器:从 verdict 结果文件自动生成 364 项的绿/红/未测状态。

用法:
  python3 -B compat/scoreboard.py [--verdicts DIR] [--program SHA256]

输出:
  - 按条目编号排序的总表(标准输出)
  - 每个条目的状态只能是:绿(所有覆盖用例的有效结果都是 pass)、红(有不过的)、未测(没有有效结果)
  - 任何人不能手改状态;没有结果文件的一律未测

选项:
  --verdicts DIR    结果文件目录(默认 compat/verdicts)
  --program SHA256  只认这个程序的结果(12 位以上前缀即可)
  --edge            只显示边缘必需的 364 项
  --summary         只输出汇总数字
"""
import argparse
import json
import pathlib
import re
import sys


def load_verdicts(vdir, program_prefix=None):
    """读取所有 verdict JSON 文件。"""
    verdicts = []
    vdir = pathlib.Path(vdir)
    if not vdir.exists():
        return verdicts
    for f in sorted(vdir.glob("*.json")):
        try:
            v = json.loads(f.read_text())
        except (json.JSONDecodeError, OSError):
            continue
        if program_prefix:
            sha = v.get("rbird_sha256") or ""
            if not sha.startswith(program_prefix):
                continue
        verdicts.append(v)
    return verdicts


def load_edge_items():
    """从 docs/EDGE.md 读出必需的条目编号。"""
    edge = pathlib.Path("docs/EDGE.md")
    if not edge.exists():
        return set()
    items = set()
    in_skip = False
    for line in edge.read_text().split("\n"):
        m = re.match(r"^\| ([A-Z]+-\d+) \|", line)
        if m:
            items.add(m.group(1))
        if "不需要的" in line:
            in_skip = True
        if in_skip and m:
            items.discard(m.group(1))
    return items


def load_all_items():
    """从 docs/REQUIREMENTS.md 读出所有条目编号和里程碑。"""
    req = pathlib.Path("docs/REQUIREMENTS.md")
    if not req.exists():
        return {}
    items = {}
    ms = 0
    for line in req.read_text().split("\n"):
        m = re.match(r"^## .*里程碑\s*(\d+)", line)
        if m:
            ms = int(m.group(1))
        m = re.match(r"^\| ([A-Z]+-\d+) \|(.+)\|", line)
        if m:
            items[m.group(1)] = {"milestone": ms, "row": m.group(0)}
    return items


def build_scoreboard(verdicts, items_filter=None):
    """每个条目 → 状态。有一遍红就是红,不许只取最后一遍。"""
    # 按条目聚合有效的 verdict
    by_item = {}
    for v in verdicts:
        if not v.get("valid", False):
            continue
        for item_id in v.get("items", []):
            by_item.setdefault(item_id, []).append(v)

    board = {}
    disputed = {}  # 有红又有绿的条目
    for item_id in sorted(items_filter or by_item.keys()):
        vs = by_item.get(item_id, [])
        if not vs:
            board[item_id] = "未测"
        else:
            has_pass = any(v["exit_meaning"] == "pass" for v in vs)
            has_fail = any(v["exit_meaning"] != "pass" for v in vs)
            if has_fail:
                board[item_id] = "红"
                if has_pass:
                    # 有红又重跑变绿 → 仍然红,但单独记录
                    disputed[item_id] = {
                        "red_runs": [v for v in vs if v["exit_meaning"] != "pass"],
                        "green_runs": [v for v in vs if v["exit_meaning"] == "pass"],
                    }
            else:
                board[item_id] = "绿"

    # 确保所有 filter 里的项都有状态
    if items_filter:
        for item_id in items_filter:
            if item_id not in board:
                board[item_id] = "未测"

    return board, disputed


def main():
    ap = argparse.ArgumentParser(description="总表生成器")
    ap.add_argument("--verdicts", default="compat/verdicts")
    ap.add_argument("--program", default=None, help="只认这个程序 sha256 前缀")
    ap.add_argument("--edge", action="store_true", help="只显示边缘必需项")
    ap.add_argument("--summary", action="store_true", help="只输出汇总")
    args = ap.parse_args()

    verdicts = load_verdicts(args.verdicts, args.program)

    if args.edge:
        items_filter = load_edge_items()
        label = "边缘必需"
    else:
        all_items = load_all_items()
        items_filter = set(all_items.keys()) if all_items else None
        label = "全部"

    board, disputed = build_scoreboard(verdicts, items_filter)

    green = sum(1 for s in board.values() if s == "绿")
    red = sum(1 for s in board.values() if s == "红")
    untested = sum(1 for s in board.values() if s == "未测")
    total = len(board)

    # 统计作废的
    void_count = sum(1 for v in verdicts if not v.get("valid", False))
    valid_count = sum(1 for v in verdicts if v.get("valid", False))

    print(f"# 总表({label})")
    print(f"")
    print(f"结果文件: {len(verdicts)} 份(有效 {valid_count},作废 {void_count})")
    if args.program:
        print(f"程序: {args.program}")
    print(f"")
    print(f"| 状态 | 数量 |")
    print(f"|---|---|")
    print(f"| 绿 | {green} |")
    print(f"| 红 | {red} |")
    print(f"| 未测 | {untested} |")
    print(f"| **合计** | **{total}** |")

    if not args.summary:
        print(f"")
        print(f"| 编号 | 状态 | 有效场次 | 最近结果 |")
        print(f"|---|---|---|---|")
        for item_id in sorted(board.keys()):
            status = board[item_id]
            # 找这个条目的有效 verdict
            item_verdicts = [v for v in verdicts
                           if v.get("valid") and item_id in v.get("items", [])]
            n_valid = len(item_verdicts)
            last = ""
            if item_verdicts:
                latest = item_verdicts[-1]
                last = f"{latest.get('exit_meaning', '?')} {latest.get('duration_s', '?')}s"
            print(f"| {item_id} | {status} | {n_valid} | {last} |")

    # 有红又重跑变绿的条目(仍然红,但单独列出)
    if disputed:
        print(f"")
        print(f"## 争议({len(disputed)} 项:有红又有绿,按规则仍为红)")
        print(f"")
        print(f"| 编号 | 红遍数 | 绿遍数 |")
        print(f"|---|---|---|")
        for item_id in sorted(disputed.keys()):
            d = disputed[item_id]
            print(f"| {item_id} | {len(d['red_runs'])} | {len(d['green_runs'])} |")

    # 原为红、人工改作废的置顶
    overridden = [v for v in verdicts
                  if not v.get("valid") and v.get("original_exit_meaning")
                  and v["original_exit_meaning"] not in ("pass", "void")]
    if overridden:
        print(f"")
        print(f"## 原为红,人工改作废({len(overridden)} 份)")
        print(f"")
        print(f"| 时间 | 条目 | 原判定 | 退出码 | 作废原因 |")
        print(f"|---|---|---|---|---|")
        for v in overridden:
            ts = v.get("start_utc", "?")[:19]
            items_str = ", ".join(v.get("items", []))[:30] or "(无)"
            orig = v.get("original_exit_meaning", "?")
            rc = v.get("exit_code", "?")
            reason = v.get("void_reason", "?")
            print(f"| {ts} | {items_str} | {orig} | {rc} | {reason} |")

    # 作废的 verdict 列表,按条目聚合
    void_verdicts = [v for v in verdicts if not v.get("valid", False)]
    if void_verdicts:
        print(f"")
        print(f"## 作废({len(void_verdicts)} 份)")
        print(f"")
        # 按条目统计作废次数
        void_by_item = {}
        for v in void_verdicts:
            for item_id in v.get("items", []):
                void_by_item.setdefault(item_id, []).append(v)
        multi_void = {k: v for k, v in void_by_item.items() if len(v) >= 2}
        if multi_void:
            print(f"**同一条作废 2 次以上(需查清):**")
            for item_id in sorted(multi_void.keys()):
                reasons = set(v.get("void_reason", "?") for v in multi_void[item_id])
                print(f"  {item_id}: {len(multi_void[item_id])} 次, 原因: {'; '.join(reasons)}")
            print()
        print(f"| 时间 | 条目 | 原因 |")
        print(f"|---|---|---|")
        for v in void_verdicts:
            ts = v.get("start_utc", "?")[:19]
            items_str = ", ".join(v.get("items", []))[:30] or "(无)"
            reason = v.get("void_reason", "?")
            print(f"| {ts} | {items_str} | {reason} |")


if __name__ == "__main__":
    main()
