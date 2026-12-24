"""配置存档换过格式之后,前后两版程序都要能用。只跑 rbird。

- 早先格式(`rbird-config 1`)的存档:列得出、能退回(不指定和指定编号都行),启动时要用存档的那几种情况也认;写坏的列为不能用。
- 设了 RBIRD_OLD(只认早先格式的程序)时,再试换回旧程序:带着新程序写的存档必须能启动、按磁盘上的配置跑、路由不缺,
  新文件一字不动;换回新程序后还能用。没设就明说没跑。
"""
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from commitlib import BASE, MARK2, MARK3, V2, V3, C, need  # noqa: E402

COVERS = ["CMT-023", "CMT-024", "CMT-037"]
NEW, OLD = b"rbird-config 2\n", b"rbird-config 1\n"


def fnv(b):
    h = 0xCBF29CE484222325
    for c in b:
        h = ((h ^ c) * 0x100000001B3) & (2**64 - 1)
    return h.to_bytes(8, "big")


def to_old(p):
    """把一个新格式的版本文件改写成早先的格式。"""
    b = open(p, "rb").read()
    need(b.startswith(NEW), f"{p} 不是新格式:{b[:20]}")
    n = 8 + 8 + int.from_bytes(b[len(NEW) + 8:len(NEW) + 16], "big")
    head, body = b[len(NEW):len(NEW) + n], b[len(NEW) + n + 16:]
    o = OLD + head + fnv(body) + body
    with open(p, "wb") as f:
        f.write(o + fnv(o))


def files(c):
    return {f: open(f"{c.state}/{f}", "rb").read() for f in os.listdir(c.state) if f.isdigit()}


def old_archive(t):
    c = C(t, t.lab.node("a"), BASE)
    c.commit(V2, confirm=True)
    c.commit(V3, confirm=True)
    c.crash()
    for f in files(c):
        to_old(f"{c.state}/{f}")
    was = files(c)
    c.d.start()
    c.running(v3=True)
    h = dict(c.history())
    need(set(was) <= set(h) and not any("cannot be used" in x for x in h.values()), f"旧格式的版本没有都列出来:{h}")
    c.ask("configure rollback")
    c.running(v2=True)
    first = min(was, key=int)
    c.ask(f"configure rollback {first}")
    c.running()
    now = files(c)
    need(all(now[f] == b for f, b in was.items()), "旧文件被改了或删了")
    t.rec("旧格式:列出与退回", "通过")

    # 没确认就崩溃:要用的那个确认过的版本是旧格式
    c = C(t, t.lab.node("b"), BASE)
    c.commit(V2, confirm=True)
    c.commit(V3, timeout=60)
    c.crash()
    for f in files(c):
        to_old(f"{c.state}/{f}")
    c.d.start()
    c.running(v2=True)
    t.rec("旧格式:没确认就崩溃", "通过")

    # 文档里换回旧程序之前的核对办法:只用过原有命令时应答不写不一致,先 plan 一次就写
    c.crash()
    c.d.write(BASE)
    c.d.start()
    c.d.write(V2)
    need("differs from" not in c.ask("configure status"), "没用过新命令,应答却多了一行")
    c.ask("configure plan")
    need("differs from" in c.ask("configure status"), "plan 之后仍看不出磁盘与运行的不一致")
    t.rec("换回之前的核对", "通过")

    # 没确认就崩溃,确认过的那份又坏了:只能读磁盘,日志里要说清楚
    c = C(t, t.lab.node("d"), BASE)
    c.commit(V2, confirm=True)
    good = max(files(c), key=int)
    c.commit(V3, timeout=60)
    c.crash()
    with open(f"{c.state}/{good}", "r+b") as f:
        f.seek(40)
        f.write(b"\xff\xff")
    c.d.start()
    c.running(v3=True)
    c.wait("日志说明", lambda: re.search(r"confirmed version cannot be used", c.d.log()))
    t.rec("确认过的那份坏了", "读磁盘并写日志")

    # 写坏的:照样启动,列为不能用,指名要它时说清原因,不指名就跳过它
    c = C(t, t.lab.node("c"), BASE)
    c.commit(V2, confirm=True)
    bad = max(files(c), key=int)
    with open(f"{c.state}/{bad}", "r+b") as f:
        f.seek(40)
        f.write(b"\xff\xff")
    c.commit(V3, confirm=True)
    need("cannot be used" in dict(c.history())[bad], "坏文件没有列为不能用")
    need("cannot be used" in c.ask(f"configure rollback {bad}", ok=False), "没说为什么不能用")
    c.ask("configure rollback")
    c.running()
    need(re.search(rf"<ERR>.*version {bad} cannot be used", c.d.log()), "跳过坏文件没有写日志")
    t.rec("写坏的", "通过")


def back_to_old(t, old):
    now = os.environ.get("RBIRD")

    def use(p):
        if p:
            os.environ["RBIRD"] = p
        else:
            os.environ.pop("RBIRD", None)

    try:
        for name, timeout, v2, v3 in (("都确认过", None, True, False), ("有没确认的", 60, False, True), ("刚自动退回", 1, False, True)):
            c = C(t, t.lab.node("o" + str(len(t.lab.nodes))), BASE)
            c.commit(V2, confirm=True)
            if timeout:
                # 旧程序读不了确认过的那份,只能用磁盘上的
                c.commit(V3, timeout=timeout)
            if timeout == 1:
                c.wait("自动退回", lambda: "undo in" not in c.ask("configure status"))
                c.running(v2=True)
            c.crash()
            was = files(c)
            need(was and all(b.startswith(NEW) for b in was.values()), "存档不是新格式,这一条就不算数")
            use(old)
            c.d.start()
            got = c.has(MARK2), c.has(MARK3)
            used = {(True, False): "确认过的 V2", (False, True): "磁盘上的 V3(没确认或已被退掉)"}.get(got, f"别的:{got}")
            c.running(v2=v2, v3=v3)
            # 旧程序读不到确认过的那份时写的错误只进系统日志(那时日志还没按配置打开),这里看不到,不作要求
            seen = dict(c.history())
            need(not set(was) & {i for i, x in seen.items() if "confirmed" in x}, f"旧程序说能用新格式的版本:{seen}")
            c.ask(f"configure rollback {min(was, key=int)}", ok=False)
            c.running(v2=v2, v3=v3)
            # 它自己的提交和回退照常,编号不和新文件撞
            c.commit(BASE, confirm=True)
            c.running()
            c.ask("configure rollback")
            c.running(v2=v2, v3=v3)
            after = files(c)
            need(all(after.get(f) == b for f, b in was.items()), "旧程序动了新格式的文件")
            c.crash()
            use(now)
            c.d.start()
            c.running(v2=v2, v3=v3)
            h = dict(c.history())
            need(set(after) <= set(h) and not any("cannot be used" in x for x in h.values()), f"换回新程序后有版本不能用:{h}")
            t.rec(f"换回旧程序:{name}", f"通过;旧程序用上的是{used}")
    finally:
        use(now)


def run(t):
    old_archive(t)
    old = os.environ.get("RBIRD_OLD")
    if old:
        back_to_old(t, old)
    else:
        t.rec("换回旧程序", "没跑:没设 RBIRD_OLD")
