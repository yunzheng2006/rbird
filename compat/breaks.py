#!/usr/bin/env python3
"""针对性破坏:用例里的 BREAKS = [(该红的条目, 原文, 改坏[, 原文, 改坏 …]), …],每处单独改坏被测配置跑一遍官方 bird,
与原样跑的一遍比,列出红了哪些条目;指名的那条不红就算无效。重新下发的配置(d.write)也一并改坏。

  breaks.py [-k 起:止] 用例.case.py …   -k 只跑第几到第几处(共享锁有时限,慢的用例分批)      退出码:0 全部有效,1 有无效的,3 环境或用例出错
"""
import importlib.util
import sys
import traceback

sys.path.insert(0, __file__.rsplit("/", 1)[0])
import run  # noqa: E402
import lab  # noqa: E402


class Broken(run.T):
    def dut(self, node, conf, **kw):
        pairs = list(zip(self.mutate[::2], self.mutate[1::2])) if self.mutate else []

        def bad(x):
            for old, new in pairs:
                if old in x:
                    x, self.mutated = x.replace(old, new), True
            return x
        d = node.daemon(self.impl, bad(conf), **kw)
        write = d.write
        d.write = lambda text, name="bird.conf": write(bad(text), name)
        return d


def one(path, pairs):
    spec = importlib.util.spec_from_file_location("case", path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    with lab.Lab() as l:
        t = Broken("bird", l, pairs)
        m.run(t)
        if pairs and not t.mutated:
            raise lab.Fail("原文没有出现在被测配置里")
        return dict(t.items), m.BREAKS


argv, part = sys.argv[1:], slice(None)
if argv[:1] == ["-k"]:
    part, argv = slice(*(int(x) if x else None for x in argv[1].split(":"))), argv[2:]
bad = err = 0
for p in argv:
    try:
        base, breaks = one(p, None)
    except Exception:
        # 不能以 1 退出:那是"破坏无效"
        print(f"出错 {run.title(p)}:原样那遍没跑通\n{traceback.format_exc()}", flush=True)
        sys.exit(3)
    print(f"== {run.title(p)}:原样 {len(base)} 项", flush=True)
    for item, *pairs in breaks[part]:
        if item not in base:
            print(f"没有这个条目:{item}", flush=True)
            sys.exit(3)
        try:
            got, _ = one(p, pairs)
        except Exception:
            err += 1
            print(f"出错 [{item}]\n{traceback.format_exc()}", flush=True)
            continue
        red = [n for n in base if got.get(n) != base[n]]
        ok = item in red
        bad += not ok
        print(f"{'有效' if ok else '无效'} [{item}] {pairs[0].strip()!r} → {pairs[1].strip()!r}\n    该条:{base[item]!r} → {got.get(item)!r}\n    共红 {len(red)} 项:{red}", flush=True)
sys.exit(3 if err else 1 if bad else 0)
