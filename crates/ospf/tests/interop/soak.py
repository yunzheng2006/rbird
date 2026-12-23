#!/usr/bin/env python3
"""长时间运行:用 run.py 的混合拓扑,看 LSA 会不会泄漏、反复刷新,内存涨不涨。

用法:soak.py <秒数>。要跨过 30 分钟的刷新,秒数取 2400 以上。
"""
import ctypes, re, sys, time
from lab import *

argv, sys.argv = sys.argv, ["run.py", ""]
import run as R


def lsas(n, inst):
    """{(段, 类型, 编号, 路由器): 序号}"""
    r, sect = {}, ""
    for l in n.cmd(f"show ospf lsadb {inst}").splitlines():
        m = re.match(r" ([0-9a-f]{4})  (\S+) +(\S+) +([0-9a-f]{8}) ", l)
        if m:
            r[sect, m[1], m[2], m[3]] = int(m[4], 16)
        elif l and not l.startswith(" "):
            sect = l
    return r


def rss(n):
    """匿名内存。总 RSS 含程序文件的映射,会随页缓存成块地跳,看不出泄漏。"""
    if n.kind == "bird":
        return 0
    return int(re.search(r"RssAnon:\s+(\d+)", open(f"/proc/{n.pid}/status").read())[1])


def main():
    secs = int(argv[1])
    # 关掉透明大页(子进程继承):否则内核随时可能把小块并成 2 MiB,看着像泄漏
    PR_SET_THP_DISABLE = 41
    assert ctypes.CDLL(None).prctl(PR_SET_THP_DISABLE, 1, 0, 0, 0) == 0
    c = R.Mesh()
    kinds = ["rbird" if i % 2 == 0 else "bird" for i in range(c.n)]
    lab = Lab(kinds, c.insts)
    bad = 0
    try:
        c.build(lab)
        for i, n in lab.n.items():
            # 开事件日志,好数中途掉过几次邻居
            n.start("log stderr all;\n" + re.sub(r"(protocol ospf \S+ \S+ \{)", r"\1 debug { events };", c.conf(i)))
            n.pid = n.p.pid
        time.sleep(60)
        snap = lambda: {(i, x): lsas(n, x) for i, n in lab.n.items() for x in c.insts}
        runs = lambda t: [int(x) for x in re.findall(r"计算 (\d+) 次", t)]
        stat = lambda n: runs(n.cmd("stats"))
        a, ra = snap(), {i: n.routes() for i, n in lab.n.items()}
        m = {i: rss(n) for i, n in lab.n.items()}
        s = {i: stat(n) for i, n in lab.n.items() if n.kind == "rbird"}
        pos = {i: os.path.getsize(f"{n.d}/log") for i, n in lab.n.items()}
        t0 = time.monotonic()
        while time.monotonic() - t0 < secs:
            time.sleep(min(300, secs))
            g = [sum(len(x) for (j, _), x in snap().items() if j == i) for i in lab.n]
            f = [fulls(n) for n in lab.n.values()]
            print(f"{time.monotonic() - t0:.0f} 秒:LSA {g} Full {f} 内存 {[rss(n) for n in lab.n.values()]} KiB", flush=True)
        b = snap()
        up = secs // 1800 + 1
        for k in a:
            if set(a[k]) != set(b[k]):
                bad += 1
                print(f"n{k[0]} {k[1]} 的 LSA 变了:{set(a[k]) ^ set(b[k])}")
            d = [b[k][x] - a[k][x] for x in a[k] if x in b[k]]
            if max(d) > up:
                bad += 1
                print(f"n{k[0]} {k[1]} 有 LSA 更新了 {max(d)} 次,刷新应当不超过 {up} 次")
        print("各 LSA 序号增加:", sorted({b[k][x] - a[k][x] for k in a for x in a[k] if x in b[k]}))
        if ra != {i: n.routes() for i, n in lab.n.items()}:
            bad += 1
            print("路由变了")
        logs = {i: open(f"{n.d}/log").read() for i, n in lab.n.items()}
        # 反证:启动阶段必然有邻居进入 Full 的记录,没有就说明日志没开、下面的计数无效
        assert all("to Full" in l[:pos[i]] for i, l in logs.items()), "没有邻居状态日志"
        drops = {i: l[pos[i]:].count("changed state from Full") for i, l in logs.items()}
        print("期间掉邻居次数", drops)
        bad += any(drops.values())
        for i, x in s.items():
            n = lab.n[i]
            # 取一次就清零迟到统计,只能取一次
            text = n.cmd("stats")
            y = runs(text)
            print(f"n{i} 期间路由计算 {[q - p for p, q in zip(x, y)]} 次,内存 {m[i]} → {rss(n)} KiB")
            print("  " + text.replace("\n", "\n  ").rstrip())
            if x != y:
                bad += 1
            if rss(n) - m[i] > 256:
                bad += 1
                print("  内存涨了 256 KiB 以上")
    finally:
        lab.close()
    print("没有泄漏或反复刷新" if not bad else f"{bad} 处异常")
    sys.exit(bool(bad))


main()
