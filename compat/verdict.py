#!/usr/bin/env python3
"""统一外壳:包裹每场测试,自动生成结果文件。

用法(在虚拟机的源码目录下):
  python3 -B compat/verdict.py [选项] <用例命令…>

例:
  python3 -B compat/verdict.py python3 -B compat/run.py -j 3 cases/bgp/session
  python3 -B compat/verdict.py python3 -B compat/cases/load/edgeload.py --times 5 bird cand=...

选项:
  --rbird PATH     rbird 路径(默认 $RBIRD 或 target/release/rbird)
  --bird PATH      bird 路径(默认 /usr/local/sbin/bird)
  --out DIR        结果文件目录(默认 compat/verdicts)
  --machine NAME   机器名(默认 $HOSTNAME)
  --exclusive      标记为独占(默认按 run.py 自己判)
  --tag TAG        附加标记(如 "rerun-batch6")

结果文件格式(JSON):
{
  "items": ["BGP-001", ...],     // 覆盖的条目,从用例的 COVERS 读
  "rbird_sha256": "...",
  "bird_sha256": "...",
  "commit": "...",               // git rev-parse HEAD
  "machine": "...",
  "start_utc": "2026-12-25T...",
  "end_utc": "2026-12-25T...",
  "duration_s": 123.4,
  "exit_code": 0,
  "exit_meaning": "pass",        // pass / fail / error / void / crash
  "valid": true,                 // false = 作废
  "void_reason": null,           // 作废原因
  "n_items_recorded": 12,        // t.rec() 记录了几项
  "output_path": "...",
  "output_sha256": "...",
  "command": ["python3", ...],
  "tag": "...",
  "wrapper_version": 1
}

规则:
- exit_code == 0, n_items > 0 → pass, valid=true
- exit_code == 0, n_items == 0 → void("0 项"), valid=false
- exit_code 1-127 → fail, valid=true(rbird 崩溃/超时/不过都算红,不作废)
- exit_code >= 128 → crash(信号), valid=true(rbird 被信号杀死=红)
- --void-reason 强制作废(操作员判定环境或参数错,须附原因)
- --expect-sha 预检:sha256 不符则不跑,直接 void
- 结果文件名: <时间戳>-<用例简称>.json
"""
import argparse
import datetime
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import time


def sha256_file(path):
    """计算文件的 sha256。"""
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 16), b""):
                h.update(chunk)
        return h.hexdigest()
    except FileNotFoundError:
        return None


def find_covers(cmd_args):
    """从命令行参数里找用例文件,读它们的 COVERS。"""
    import ast as _ast
    covers = []
    for a in cmd_args:
        p = pathlib.Path(a)
        if p.suffix in (".py",) and p.exists():
            try:
                tree = _ast.parse(p.read_text())
                for node in tree.body:
                    if (isinstance(node, _ast.Assign)
                            and getattr(node.targets[0], "id", None) == "COVERS"):
                        covers.extend(_ast.literal_eval(node.value))
            except Exception:
                pass
        # 也检查 cases/ 目录下的匹配
        if not p.suffix and not p.exists():
            for suffix in (".case.py", ".only.py"):
                for base in ("compat/cases/", ""):
                    cand = pathlib.Path(f"{base}{a}{suffix}")
                    if cand.exists():
                        try:
                            tree = _ast.parse(cand.read_text())
                            for node in tree.body:
                                if (isinstance(node, _ast.Assign)
                                        and getattr(node.targets[0], "id", None) == "COVERS"):
                                    covers.extend(_ast.literal_eval(node.value))
                        except Exception:
                            pass
    return sorted(set(covers))


def count_items_in_output(output_path):
    """从输出文件里数'跑完 N 项'或类似的行。"""
    try:
        text = pathlib.Path(output_path).read_text(errors="replace")
    except FileNotFoundError:
        return None
    # run.py 输出格式: "一致 N 项" 或 "跑完 N 项"
    m = re.search(r"(?:一致|跑完)\s+(\d+)\s+项", text)
    if m:
        return int(m.group(1))
    # 也查 "N 项 M.M 秒" 格式
    m = re.search(r"(\d+)\s+项\s+[\d.]+\s+秒", text)
    if m:
        return int(m.group(1))
    return None


def git_commit():
    """当前 HEAD 的短提交号。"""
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "--short=12", "HEAD"],
            stderr=subprocess.DEVNULL, text=True
        ).strip()
    except Exception:
        return "unknown"


def main():
    ap = argparse.ArgumentParser(description="统一外壳")
    ap.add_argument("--rbird", default=os.environ.get("RBIRD", "target/release/rbird"))
    ap.add_argument("--bird", default="/usr/local/sbin/bird")
    ap.add_argument("--out", default="compat/verdicts")
    ap.add_argument("--machine", default=os.environ.get("HOSTNAME", "unknown"))
    ap.add_argument("--exclusive", action="store_true")
    ap.add_argument("--tag", default="")
    ap.add_argument("--void-reason", default=None,
                    help="强制作废并附原因(仅限能证明是环境/参数错时)")
    ap.add_argument("--expect-sha", default=None,
                    help="预检 rbird sha256(前 12 位以上);不符则不跑")
    ap.add_argument("--timeout", type=int, default=None,
                    help="总时限(秒);超时则被测判 crash")
    ap.add_argument("command", nargs=argparse.REMAINDER)
    args = ap.parse_args()

    if not args.command:
        ap.error("没有给命令")
    # 去掉 -- 分隔符
    if args.command and args.command[0] == "--":
        args.command = args.command[1:]

    out_dir = pathlib.Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    # 收集信息
    rbird_sha = sha256_file(args.rbird)
    bird_sha = sha256_file(args.bird)
    commit = git_commit()
    items = find_covers(args.command)
    machine = args.machine

    # 预检:--expect-sha 不符则不跑
    if args.expect_sha and rbird_sha:
        if not rbird_sha.startswith(args.expect_sha):
            print(f"verdict: rbird sha256 不符", file=sys.stderr)
            print(f"  期望: {args.expect_sha}...", file=sys.stderr)
            print(f"  实际: {rbird_sha[:24]}...", file=sys.stderr)
            # 写一份 void 结果就退出
            ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            slug = "sha-mismatch"
            result = {
                "items": items, "rbird_sha256": rbird_sha, "bird_sha256": bird_sha,
                "commit": commit, "machine": machine,
                "start_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "end_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "duration_s": 0, "exit_code": -1, "exit_meaning": "void",
                "valid": False,
                "void_reason": f"sha256 不符: 期望 {args.expect_sha}, 实际 {rbird_sha[:24]}",
                "n_items_recorded": None, "output_path": None, "output_sha256": None,
                "command": args.command, "exclusive": args.exclusive,
                "tag": args.tag, "wrapper_version": 2,
            }
            json_file = out_dir / f"{ts}-{slug}.json"
            with open(json_file, "w") as f:
                json.dump(result, f, indent=2, ensure_ascii=False)
                f.write("\n")
            print(f"结果文件: {json_file}")
            sys.exit(1)
    elif not rbird_sha:
        print(f"verdict: rbird 文件不存在: {args.rbird}", file=sys.stderr)

    # 输出文件路径
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    # 用例简称:取命令里最后一个 .py 文件的名字
    slug = "unknown"
    for a in reversed(args.command):
        if a.endswith(".py"):
            slug = pathlib.Path(a).stem.replace(".case", "").replace(".only", "")
            break
    output_file = out_dir / f"{ts}-{slug}.txt"

    start = time.monotonic()
    start_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()

    # 在输出文件开头打印程序 sha256(协调方要求)
    with open(output_file, "w") as hdr:
        hdr.write(f"# verdict wrapper v2\n")
        hdr.write(f"# rbird: {rbird_sha}\n")
        hdr.write(f"# bird:  {bird_sha}\n")
        hdr.write(f"# commit: {commit}\n")
        hdr.write(f"# machine: {machine}\n")
        hdr.write(f"# start: {start_utc}\n")
        hdr.write(f"# command: {' '.join(args.command)}\n")
        hdr.write(f"# items: {', '.join(items) if items else '(none found)'}\n")
        hdr.write(f"---\n")
        hdr.flush()

    # 跑命令,追加输出;用进程组确保超时时杀干净所有子进程
    timed_out = False
    with open(output_file, "a") as out:
        try:
            proc = subprocess.Popen(
                args.command, stdout=out, stderr=subprocess.STDOUT,
                start_new_session=True,  # 新进程组,超时时整组杀
            )
            timeout_s = args.timeout
            rc = proc.wait(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            # 杀整个进程组(包括 rbird、官方 bird、喂路由的程序)
            import signal
            pgid = os.getpgid(proc.pid)
            os.killpg(pgid, signal.SIGKILL)
            proc.wait()
            rc = 137  # SIGKILL
            timed_out = True
            out.write(f"\n# verdict: 总时限 {timeout_s} 秒超时,已杀进程组 {pgid}\n")

    end = time.monotonic()
    end_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
    duration = end - start

    # 数输出里的记录项数
    n_items = count_items_in_output(output_file)
    output_sha = sha256_file(str(output_file))

    # 判定: 默认按退出码, rbird 崩溃/超时/不过都是红(fail), 不作废
    valid = True
    void_reason = None

    if rc < 0:
        # Python 返回负值表示被信号杀死(-SIGNUM): rbird 崩溃或 OOM → 红
        exit_meaning = "crash"
        rc = 128 + abs(rc)  # 转换为 shell 惯例(128+信号号)
    elif rc == 0:
        exit_meaning = "pass"
    elif rc >= 128:
        # 信号杀死(128+N): rbird 崩溃或 OOM → 红
        exit_meaning = "crash"
    else:
        # rc 1-127: 测试报告不过 → 红
        exit_meaning = "fail"

    # 唯一自动作废: 0 项或无法确定项数 + rc==0 (用例跑完但没调 t.rec)
    if (n_items is None or n_items == 0) and rc == 0:
        valid = False
        void_reason = "0 项: 退出 0 但没有记录任何比较项"
        exit_meaning = "void"
    # 0 项 + rc!=0: 仍然是 fail, 不作废 (rbird 可能崩在记录前)

    # 超时标记
    if timed_out:
        exit_meaning = "crash"

    # 记录原始判定(给 --void-reason 保底用)
    original_exit_meaning = exit_meaning
    original_valid = valid

    # 操作员强制作废(须附原因, 只用于能证明是环境或参数错时)
    # 原判定和退出码保留在结果文件里
    void_reason_arg = getattr(args, 'void_reason', None)
    if void_reason_arg:
        valid = False
        void_reason = void_reason_arg
        exit_meaning = "void"

    # 写结果 JSON
    result = {
        "items": items,
        "rbird_sha256": rbird_sha,
        "bird_sha256": bird_sha,
        "commit": commit,
        "machine": machine,
        "start_utc": start_utc,
        "end_utc": end_utc,
        "duration_s": round(duration, 1),
        "exit_code": rc,
        "exit_meaning": exit_meaning,
        "valid": valid,
        "void_reason": void_reason,
        "n_items_recorded": n_items,
        "output_path": str(output_file),
        "output_sha256": output_sha,
        "command": args.command,
        "timeout_exceeded": timed_out,
        "original_exit_meaning": original_exit_meaning,
        "original_valid": original_valid,
        "exclusive": args.exclusive,
        "tag": args.tag,
        "wrapper_version": 2,
    }

    json_file = out_dir / f"{ts}-{slug}.json"
    with open(json_file, "w") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)
        f.write("\n")

    # 打印摘要
    status = "有效" if valid else f"作废({void_reason})"
    print(f"\n--- verdict ---")
    print(f"条目: {', '.join(items) if items else '(无)'}")
    print(f"程序: rbird {(rbird_sha or '?')[:12]}, bird {(bird_sha or '?')[:12]}")
    print(f"提交: {commit}")
    print(f"机器: {machine}")
    print(f"时长: {duration:.1f} 秒")
    print(f"退出码: {rc} ({exit_meaning})")
    print(f"记录项数: {n_items}")
    print(f"状态: {status}")
    print(f"结果文件: {json_file}")
    print(f"输出文件: {output_file}")

    sys.exit(rc)


if __name__ == "__main__":
    main()
