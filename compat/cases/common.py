"""用例共用的配置片段。

地址说明:常见的无效前缀表包含文档保留段,而用例只用文档保留段,所以自带的无效前缀表里去掉了它们,
否则全部路由都走拒绝分支,用例等于没测。
"""
import re
import time

HEAD = """log "log" all;
router id 192.0.2.{n};
timeformat base iso long;
timeformat log iso long;
timeformat protocol iso long;
timeformat route iso long;
protocol device {{ scan time 10; }}
"""


def head(n=1):
    return HEAD.format(n=n)


def exits(t, d, *cmds):
    """用官方 birdc 执行,记录退出码与输出(birdc 的退出码由应答编号决定)。"""
    for c in cmds:
        a = [c] if isinstance(c, str) else list(c)
        rc, out = d.birdc(*a)
        (t.routes if "show route" in " ".join(a) else t.times)(("birdc " + " ".join(a)).replace(d.dir, "<目录>"), f"[{rc}]\n" + out.replace(d.dir, "<目录>"))


def link(a, b, an, bn, a_addrs=(), b_addrs=(), k=1):
    """veth,MAC 固定(k 在一个用例内不重复):随机 MAC 会让链路本地地址每次不同。"""
    a.ip(f"link add {an} address 02:00:00:00:{k:02x}:01 type veth peer name {bn} address 02:00:00:00:{k:02x}:02 netns {b.p.pid}")
    a.up(an, *a_addrs)
    b.up(bn, *b_addrs)
    import lab

    # bird 在会话建立那一刻定下自己的链路本地地址,接口还没生成就不带:等两端都有了再起进程
    for n, i in ((a, an), (b, bn)):
        lab.wait_until(f"{i} 的链路本地地址", lambda: "fe80::" in (o := n.sh(["ip", "-6", "addr", "show", "dev", i, "scope", "link"])) and "tentative" not in o)


def every(rows, ok, least):
    """rows 至少有 least 条、而且条条满足 ok。不够数就抛 lab.Short,不返回真假。

    不要裸写 all(…):对空的恒为真,两边都没量到东西时照样"一致"。least 写该有几条,不是写 1 了事。lint.py 会拦。"""
    import lab

    rows = list(rows)
    if least < 1:
        raise ValueError("least 至少是 1")
    if len(rows) < least:
        raise lab.Short(f"只有 {len(rows)} 条,至少要 {least} 条:{str(rows)[:200]}")
    return all([ok(x) for x in rows])


def settle(what, f, timeout=20):
    """等到为止;等不到也往下走,让后面的记录项显出差别,而不是停在等待上、说不清坏在哪。"""
    import lab

    try:
        return lab.wait_until(what, f, timeout)
    except lab.Timeout:
        return None


def wait_from(d, proto, prefix, timeout=20):
    """等某协议的某条路由。不能用 `show route P protocol X` 的应答码:前缀存在但不属于 X 时也不报 8001。"""
    import lab

    lab.wait_until(f"{proto} 的 {prefix}", lambda: f"[{proto} " in d(f"show route {prefix} protocol {proto}").text, timeout)


# 首次下发途中,同一条路由更新几次取决于各协议起来的先后,累计值允许与官方不同(协调方定)。
# 只遮导出两行的累计值;现存条数(imported / exported / preferred / filtered)与导入两行照比。
EXPORT = re.compile(r"^(\d{4} +Export (?:updates|withdraws):)(.*)$", re.M)
ROW = re.compile(r"^\s*((?:Import|Export) (?:updates|withdraws)):\s+(.*)$")


def first_feed(raw):
    # pipe 的"导入"就是另一头的导出,首轮同样受起来的先后影响
    pipe = re.search(r"^1002 \S+ +Pipe ", raw, re.M)
    return (re.compile(EXPORT.pattern.replace("Export", "(?:Import|Export)"), re.M) if pipe else EXPORT).sub(lambda m: m[1] + re.sub(r" *\d+", lambda x: "N".rjust(len(x[0])), m[2]), raw)


def counters(d, names):
    """{(协议, 通道, 行): 各列},给 growth 用。"""
    out = {}
    for n in names:
        ch = ""
        for x in d(f"show protocols all {n}").text.split("\n"):
            if m := re.match(r"\s+Channel (\S+)", x):
                ch = m[1]
            elif m := ROW.match(x):
                out[n, ch, m[1]] = m[2].split()
    if not out:
        raise AssertionError(f"没有计数行:{names}")
    return out


def growth(t, d, names, steps, settle=2):
    """首次下发完之后,每个动作带来的计数增量必须与官方完全一致。steps:[(说明, 动作)]。"""
    time.sleep(settle)
    was = counters(d, names)
    for w, act in steps:
        act()
        time.sleep(settle)
        now = counters(d, names)
        t.rec(f"计数增量:{w}", "\n".join(" ".join(k) + ": " + " ".join(b if b == "---" else str(int(b) - int(a)) for a, b in zip(was[k], now[k])) for k in now if k in was))
        was = now
