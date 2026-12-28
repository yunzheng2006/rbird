#!/usr/bin/env python3
"""对拍:同一个用例先用官方 bird 跑、再用 rbird 跑,逐项比较记录下来的内容。

用法:
  compat/run.py [选项] [用例路径或名字片段 …]
    --impl bird|rbird|both   只跑一种;默认 both
    --twice                  官方 bird 跑两遍,互相比较,证明用例本身稳定
    --mutate                 官方 bird 跑两遍,第二遍按 MUTATE 改坏被测配置,必须比出差异
    --gap 秒                 第二份晚这么多秒再跑:记下的东西里有没规整的时刻时,同一秒跑完会碰巧一致,隔开就露馅。新写的用例都要这样跑一次
    --json 文件              写出每个用例的结果:pass / fail / error
    -j N                     同时跑 N 个用例
    -v                       打印全部记录
  KEEP=1 失败时保留现场目录

用例放 compat/cases/(某个模块专用的可以放 crates/<模块>/tests/interop/),文件名以 .case.py 结尾。官方 bird 没有对应功能的写成 .only.py:
只用 rbird 跑,不符合就抛异常;--impl bird、--twice、--mutate 时跳过。顶部可以写:
  COVERS = ["CMD-030", …]        覆盖的需求编号(给 cases/coverage.py)
  MUTATE = ("原文", "替换")       --mutate 时对被测配置做的改动(只改启动时那份;中途重写的要自己跟上,见 t.mutate)
  EMPTY_OK = {"记录项": "为什么空的是对的"}   记下来是空的、或里头有 0 条的记录项,不写在这里就判"待看",不算过;名字末尾可以用 *
里面有 `run(t)`:
  t.lab        实验网(harness/lab.py 的 Lab)
  t.dut(node, conf, …)   起被测守护进程(官方 bird 或 rbird,由运行器决定)
  t.peer(node, conf, …)  起对端,永远是官方 bird
  t.rec("名字", 文字)     记录一项,参加比较;t.times / t.routes 先规整再记录
  t.cmd(d, "show …")     执行并记录原始应答(编号 + 文字)
"""
import argparse
import ast
import concurrent.futures
import datetime
import difflib
import glob
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "harness"))
import guard  # noqa: E402
import lab  # noqa: E402
import norm  # noqa: E402


class T:
    def __init__(self, impl, l, mutate=None):
        self.impl, self.lab, self.items = impl, l, []
        self.mutate, self.mutated = mutate, False

    def dut(self, node, conf, **kw):
        if self.mutate:
            old, new = self.mutate
            files = kw.get("files") or {}
            if old in conf or any(old in x for x in files.values()):
                conf = conf.replace(old, new)
                kw["files"] = {k: x.replace(old, new) for k, x in files.items()}
                self.mutated = True
        return node.daemon(self.impl, conf, **kw)

    def peer(self, node, conf, **kw):
        return node.daemon("bird", conf, **kw)

    def rec(self, name, text):
        self.items.append((name, str(text)))

    def times(self, name, text):
        self.rec(name, norm.times(str(text)))

    def routes(self, name, text):
        self.rec(name, norm.routes(norm.times(str(text))))

    def cmd(self, d, cmd, routes=None):
        """`show route` 自动忽略不同前缀之间的先后。返回应答供用例继续判断。"""
        r = d(cmd)
        if routes is None:
            routes = cmd.startswith("show route")
        (self.routes if routes else self.times)(cmd, norm.own(r.raw).replace(d.dir, "<目录>"))
        return r


def one(path, impl, mutate=False):
    spec = importlib.util.spec_from_file_location("case", path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    if mutate and not getattr(m, "MUTATE", None):
        return None
    with lab.Lab() as l:
        t = T(impl, l, m.MUTATE if mutate else None)
        try:
            m.run(t)
        except Exception:
            for n in l.nodes.values():
                for d in n.daemons:
                    if d.spawned and not mutate:
                        print(f"--- {n.name} {d.impl} 的输出\n{d.stderr()[-3000:]}")
            raise
        # 用例都是小配置:判成过载多半是误判,列出来(不影响结论)
        for n in l.nodes.values():
            for d in n.daemons:
                if d.impl == "rbird" and os.path.exists(d.log_path):
                    for x in d.log().split("\n"):
                        if "Load level" in x:
                            print(f"过载记录 {title(path)}:{x}")
        if mutate and not t.mutated:
            raise lab.Fail("MUTATE 的原文没有出现在被测配置里")
        return t.items


def compare(a, b, names):
    """返回不一致的说明;空表示一致。两边都空、或一边空另一边非空,都报错(不算一致)。"""
    if not a and not b:
        return ["两边都没有记录项:用例没有调 t.rec"]
    if not a:
        return [f"{names[0]} 没有记录项,{names[1]} 有 {len(b)} 项"]
    if not b:
        return [f"{names[1]} 没有记录项,{names[0]} 有 {len(a)} 项"]
    out = []
    if [n for n, _ in a] != [n for n, _ in b]:
        out.append(f"记录项不同:{[n for n, _ in a]} / {[n for n, _ in b]}")
    for (n, x), (_, y) in zip(a, b):
        if x != y:
            d = difflib.unified_diff(
                x.split("\n"), y.split("\n"), names[0], names[1], lineterm="", n=2
            )
            out.append(f"[{n}]\n" + "\n".join(d))
    return out


def find(args):
    every = sorted(
        p
        for k in ("smoke/*.py", "cases/**/*.case.py", "cases/**/*.only.py", "../crates/*/tests/interop/*.case.py")
        for p in glob.glob(f"{HERE}/{k}", recursive=True)
    )
    if not args:
        return every
    r, miss = [], []
    for a in args:
        got = [a] if os.path.isfile(a) else [p for p in every if a in p]
        r += got
        if not got:
            miss.append(a)
    # 写错一个名字就整场不跑:只要别的还匹配得上就照常退出 0 的话,漏跑了也看不出来
    if miss:
        sys.exit("没有匹配的用例:" + " ".join(miss))
    return r


def hollow(text):
    """记录的值是空的,或是列表、元组、字典而里头(任意一层)有空的或 0:多半是没量到东西,两边一样也说明不了什么。"""
    x = text.strip()
    if x in ("", "0", "None"):
        return True
    if x[0] not in "([{":
        return False
    try:
        v = ast.literal_eval(x)
    except (ValueError, SyntaxError):
        return False

    def bad(v):
        if isinstance(v, bool):
            return False
        if v is None or v == 0 or isinstance(v, (str, list, tuple, dict, set)) and not v:
            return True
        return any(map(bad, v.values() if isinstance(v, dict) else v)) if isinstance(v, (list, tuple, dict, set)) else False

    return bad(v)


def empties(p, items):
    """用例没交代过为什么会空的那些记录项。"""
    ok = {}
    with open(p) as f:
        for n in ast.parse(f.read()).body:
            if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", None) == "EMPTY_OK":
                ok = ast.literal_eval(n.value)
    fine = lambda n: any(n == k or k.endswith("*") and n.startswith(k[:-1]) for k in ok)
    return [(n, x) for n, x in items if hollow(x) and not fine(n)]


def title(p):
    return os.path.relpath(p, HERE).removesuffix(".py").removesuffix(".case")


def flag(p, name):
    """用例顶部的开关。ALONE:用到整台机器的东西(systemd、系统时间),等别的跑完再逐个跑。PAIR:要比的两遍同时跑。"""
    with open(p) as f:
        return re.search(rf"^{name} = True", f.read(), re.M) is not None


def alone(p):
    return flag(p, "ALONE")


# 对时间敏感,或要用整台机器的:与别的任务同机跑会受影响,排队时归独占
TIMED = re.compile(r"cases/(bfd|load|interop)/|cases/bgp/(graceful|faults|combo|limitrush|limitgone|roarush|slowpeer|recover|handover)|cases/ospf/(restart|garbage|linkloss|loaddr)|cases/edge/change|cases/rpki/life"
                   r"|cases/kernel/(overrun|restart|settled|stall)|cases/cli/slow|smoke/(gr|bfdsrc|sync|limitfeed|bigquery|queryflood|kernellock|clients|slowread|load|burst|stuck|trim)")


def exclusive(p):
    return alone(p) or TIMED.search(os.path.abspath(p)) is not None


def child(p, argv):
    """另起一个进程只跑这一个用例,返回 (结果, 输出)。"""
    fd, out = tempfile.mkstemp(suffix=".json")
    os.close(fd)
    try:
        r = subprocess.run([sys.executable, "-B", os.path.abspath(__file__), *argv, "--json", out, p], stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", env={**os.environ, "COMPAT_CHILD": "1"})
        text = "".join(x for x in r.stdout.splitlines(True) if not x.startswith("共 1 个"))
        with open(out) as f:
            got = f.read()
        if not got:
            return "error", f"出错 {p}:子进程退出 {r.returncode},没有结果\n{text}"
        return next(iter(json.loads(got).values()), None), text
    finally:
        os.unlink(out)


def later(wait, *a):
    time.sleep(wait)
    return one(*a)


def judge(p, name, o):
    impls = ["bird", "bird"] if o.twice or o.mutate else ["bird", "rbird"] if o.impl == "both" else [o.impl]
    only = p.endswith(".only.py")
    if only and (o.impl == "bird" or o.twice or o.mutate):
        print(f"跳过 {name}:官方 bird 没有这个功能")
        return None
    t0 = time.monotonic()
    got = []
    try:
        if flag(p, "PAIR") and len(impls) == 2 and not only:
            # 单遍就要十来分钟、又不占 CPU 的:两遍各用各的节点,同时跑
            with concurrent.futures.ThreadPoolExecutor(2) as ex:
                for f in [ex.submit(later, k and o.gap, p, i, o.mutate and k == 1) for k, i in enumerate(impls)]:
                    got.append(f.result())
        else:
            for k, i in enumerate(["rbird"] if only else impls):
                got.append(later(k and o.gap, p, i, o.mutate and k == 1))
    except Exception as e:
        # 原样能跑通、改坏之后等不到该有的状态:算比出了差异。环境错误不算
        # 原样那遍一项都没记录的,坏了也证明不了什么
        if o.mutate and len(got) == 1 and got[0] and isinstance(e, (lab.Timeout, lab.Short)):
            print(f"有效 {name}:{e}")
            return "pass"
        print(f"出错 {name}\n{traceback.format_exc()}")
        return "error"
    if got[-1] is None:
        print(f"跳过 {name}:没有写 MUTATE")
        return None
    who = ["原样", "改坏"] if o.mutate else ["rbird"] if only else impls
    if none := [w for w, g in zip(who, got) if not g]:
        # 不分跑几份:只跑一份时没有对照,更不能当跑完
        print(f"出错 {name}:{'、'.join(none)} 一项都没有记录(共跑 {len(got)} 份),用例没有量到东西")
        return "error"
    if o.v:
        for n, x in got[-1]:
            print(f"[{n}]\n{x}")
    diff = compare(got[0], got[1], impls) if len(got) == 2 else []
    if only:
        # 没有对照,记下"假"没有谁会来比:当场判不过
        diff = [f"  [{n}] 记的是假" for n, x in got[0] if x.strip() == "False"]
    took = f"({len(got[0])} 项,{time.monotonic() - t0:.1f} 秒)"
    if o.mutate:
        print(f"{'有效' if diff else '无效:改坏了也比不出来'} {name}{took}")
        return "pass" if diff else "fail"
    what = "不一致" if diff else "一致" if len(got) == 2 else "跑完"
    print(f"{what} {name}{took}")
    for d in diff:
        print(d)
    empty = empties(p, got[0])
    for n, x in empty:
        print(f"空值待看 {name} [{n}]:{x.strip()[:120] or '(空)'}")
    return "fail" if diff else "look" if empty else "pass"


def digest(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--impl", default="both", choices=["bird", "rbird", "both"])
    ap.add_argument("--twice", action="store_true")
    ap.add_argument("--mutate", action="store_true")
    ap.add_argument("--gap", type=float, default=0, metavar="秒")
    ap.add_argument("--json")
    ap.add_argument("--record", help="把结果连同程序 sha256、提交、日期、虚拟机写进这个文件,给 cases/coverage.py --take 收。要给 --commit、--vm")
    ap.add_argument("--commit", help="被测程序是哪个提交编的")
    ap.add_argument("--vm", help="在哪台虚拟机上跑的")
    ap.add_argument("-j", type=int, default=1)
    ap.add_argument("-v", action="store_true")
    ap.add_argument("cases", nargs="*")
    o = ap.parse_args()
    if o.record and (o.mutate or o.impl != "both" or not o.commit or not o.vm):
        ap.error("--record 只用于两边对照或 --twice,并且要写 --commit、--vm")
    try:
        guard.need_lab()
    except guard.Refused as e:
        sys.exit(str(e))
    cases, result, times = find(o.cases), {}, {}
    if not cases:
        sys.exit("没有匹配的用例")
    left = []
    if os.environ.get("Q_LANE") == "shared" and not os.environ.get("COMPAT_CHILD"):
        left = [p for p in cases if exclusive(p)]
        cases = [p for p in cases if p not in left]
    if "rbird" in o.impl or o.impl == "both" and not (o.twice or o.mutate):
        lab.rbird_path()  # 找不到就在这里退出,不要等到子进程里

    prog = lab.BIRD if o.twice else lab.rbird_path() if o.record else None
    sha = digest(prog) if o.record else None

    def note(p, r):
        if r:
            # 同一个用例可以写多遍(查偶发);有一次不过就算不过
            name = title(p)
            times[r] = times.get(r, 0) + 1
            if result.get(name, "pass") in ("pass", "look") and r != "pass" or name not in result:
                result[name] = r

    if os.environ.get("COMPAT_CHILD"):
        lab.die_with_parent()
    if o.j > 1 and len(cases) > 1:
        argv = ["--impl", o.impl] + [f"--{k}" for k in ("twice", "mutate") if getattr(o, k)] + ["-v"] * o.v + ["--gap", str(o.gap)]
        with concurrent.futures.ThreadPoolExecutor(o.j) as ex:
            todo = {ex.submit(child, p, argv): p for p in cases if not alone(p)}
            for f in concurrent.futures.as_completed(todo):
                r, text = f.result()
                print(text, end="", flush=True)
                note(todo[f], r)
        for p in filter(alone, cases):
            r, text = child(p, argv)
            print(text, end="", flush=True)
            note(p, r)
    else:
        for p in cases:
            note(p, judge(p, title(p), o))
            sys.stdout.flush()
    bad = sum(v != "pass" for v in result.values())
    look = sum(v == "look" for v in result.values())
    bad -= look
    if look:
        print(f"待看 {look} 个:有记录项是空的,不算过。确实该空的在用例里写 EMPTY_OK 说明原因,否则是没量到东西")
    print(f"共 {len(cases)} 个,{bad} 个有问题" + (f";逐次:{times}" if len(set(cases)) < len(cases) else ""))
    if o.json:
        with open(o.json, "w") as f:
            json.dump(result, f, ensure_ascii=False, indent=1)
    if o.record:
        if digest(prog) != sha:
            sys.exit(f"{prog} 在跑的途中被换过,这一场的结果不能登记")
        day = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
        with open(o.record, "w") as f:
            json.dump({"bird" if o.twice else "rbird": {k: {"result": v, "sha256": sha, "commit": o.commit, "date": day, "vm": o.vm} for k, v in result.items()}}, f, ensure_ascii=False, indent=1)
    if left:
        print("没跑(要独占,请用独占档另跑):", *map(title, left))
    if bad and os.environ.get("Q_LANE") == "shared" and not os.environ.get("COMPAT_CHILD"):
        print("共享档里没过的,先用独占档单独重跑再判:", *(k for k, v in result.items() if v != "pass"))
    sys.exit(1 if bad else 5 if look else 4 if left else 0)


if __name__ == "__main__":
    main()
