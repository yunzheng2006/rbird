"""用例共用的配置片段。

地址说明:常见的无效前缀表包含文档保留段,而用例只用文档保留段,所以自带的无效前缀表里去掉了它们,
否则全部路由都走拒绝分支,用例等于没测。
"""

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


def wait_from(d, proto, prefix, timeout=20):
    """等某协议的某条路由。不能用 `show route P protocol X` 的应答码:前缀存在但不属于 X 时也不报 8001。"""
    import lab

    lab.wait_until(f"{proto} 的 {prefix}", lambda: f"[{proto} " in d(f"show route {prefix} protocol {proto}").text, timeout)
