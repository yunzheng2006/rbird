"""10 分钟内异常退出 3 次进保守模式,稳定后同一个进程里自己恢复(OVL-014)。只跑 rbird。

窗口按异常退出的时刻算。两种情形各用一个节点,同时跑:
- 短:每次跑 0.4 个窗口就杀,连杀三次。杀 1、2 次不得进,第 3 次必须进;之后不再动它,等它自己恢复,进程号不得变
- 长:每次跑满一个窗口多一点才杀,连杀三次。一次都不得进

每次启动后都量正在用的参数,不只看日志:
- `show status load` 里每一行 "名字: 现值 (normal 平时值)";日志只当旁证
- 从 /proc 另数 rib-*、bgp-* 线程(别的有临时的,会抖)。分片和会话线程默认就是 1,看不出少没少,所以限额里各要 3 个

默认窗口配成 60 秒。CONSERVE_DEFAULT=1 时不写 crash-window、crash-count,用程序自己的缺省值(600 秒、3 次),约 35 分钟。

只有 rbird 一遍,没有对照:不符合的一律抛异常。没有测:现值是程序自己报的,批量在途中真有多大没有另量;eBGP 逐个放开。
"""
import concurrent.futures
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import every, head  # noqa: E402

COVERS = ["OVL-014"]
ALONE = True  # 靠时间判:机器一忙,短的那种会跑出窗口
DEFAULT = os.environ.get("CONSERVE_DEFAULT") == "1"
WINDOW, COUNT, THREADS = 600 if DEFAULT else 60, 3, 3
CONF = head() + "protocol static s1 { ipv4; route 198.18.1.0/24 unreachable; }\n"
WARN = "starting in conservative mode"
ROW = re.compile(r"^(?:\d{4}[- ])?[ \t]*(\S[^:\n]*):[ \t]+(.+?) \(normal (.+)\)[ \t]*$", re.M)


def run(t):
    import lab

    def make(name):
        d = t.lab.node(name).daemon("rbird", CONF, start=False)
        with open(f"{d.dir}/rbird.limits", "a") as f:
            f.write(f"shards = {THREADS}\nbgp-threads = {THREADS}\n" + ("" if DEFAULT else f"crash-window = {WINDOW} s\ncrash-count = {COUNT}\n"))
        return d

    def text(d):
        # 第一次启动之前两个文件都还没有
        return "".join(open(p).read() if os.path.exists(p) else "" for p in (f"{d.dir}/stderr", d.log_path))

    def params(d):
        """({名字: (现值, 平时值)}, 分片与会话线程数)"""
        s = d("show status load").text
        rows = {m[1]: (m[2], m[3]) for m in ROW.finditer(s)}
        if len(rows) < 3:
            raise lab.Short(f"show status load 里带平时值的只有 {len(rows)} 行,至少要分片、会话线程、批量三行:\n{s}")
        task = f"/proc/{d.pid()}/task"
        names = [open(f"{task}/{x}/comm").read() for x in os.listdir(task)]
        return rows, len([x for x in names if x.startswith(("rib-", "bgp-"))])

    def start(d):
        """启动一次,返回 (有没有写警告, 参数)。"""
        n = text(d).count(WARN)
        d.start()
        d.wait_route("198.18.1.0/24", timeout=30)
        return text(d).count(WARN) > n, params(d)

    def normal(got, base):
        rows, threads = got
        return every(rows.values(), lambda x: x[0] == x[1], 3) and got == base

    def small(got, base):
        """每一样都不比平时大,批量和线程确实比平时小。"""
        rows, threads = got
        num = lambda x: float(re.match(r"[\d.]+", x)[0])
        if odd := {k: v for k, v in rows.items() if v[0].lstrip("0123456789.") != v[1].lstrip("0123456789.")}:
            raise AssertionError(f"现值与平时值单位不同,没法比:{odd}")
        batch = [v for k, v in rows.items() if "batch" in k.lower()]
        return threads < base[1] and every(batch, lambda x: num(x[0]) < num(x[1]), 1) and every(rows.values(), lambda x: num(x[0]) <= num(x[1]), 3)

    def crash(d, k, began, hold):
        """从 began 起跑满 hold 秒再杀,返回杀的时刻。"""
        time.sleep(max(0, began + hold - time.monotonic()))
        d.kill()
        lab.wait_until(f"第 {k} 次被杀", lambda: d.pid() is None, 10)
        return time.monotonic()

    def often(d):
        began = time.monotonic()
        said, base = start(d)
        t.rec("短:平时", base)
        if said or not normal(base, base):
            raise AssertionError(f"头一次启动就不是平时的样子:警告 {said},{base}")
        died = []
        for k in range(1, COUNT + 1):
            died.append(crash(d, k, began, 0.4 * WINDOW))
            began = time.monotonic()
            said, got = start(d)
            t.rec(f"短:杀 {k} 次之后", got)
            if k < COUNT and (said or not normal(got, base)):
                raise AssertionError(f"只杀了 {k} 次就变了:警告 {said},{base} -> {got}")
        if began - died[0] >= WINDOW:
            raise lab.Fail("机器太慢,三次没落在一个窗口里,这遍不作数")
        if not said or not small(got, base):
            raise AssertionError(f"杀了 {COUNT} 次没进保守模式:警告 {said},{base} -> {got}")
        pid = d.pid()
        # 最晚的一次退出也出了窗口,就没有理由再保守
        lab.wait_until("自己恢复", lambda: d.pid() != pid or normal(params(d), base), WINDOW * 1.2 + 30)
        after = time.monotonic() - began
        if d.pid() != pid:
            raise AssertionError(f"换了进程 {pid} -> {d.pid()}:不是自己恢复的")
        t.rec("短:恢复之后", params(d))
        print(f"启动后 {after:.0f} 秒恢复(窗口 {WINDOW} 秒)", flush=True)

    def seldom(d):
        began = time.monotonic()
        _, base = start(d)
        for k in range(1, COUNT + 1):
            crash(d, k, began, 1.1 * WINDOW)
            began = time.monotonic()
            said, got = start(d)
            t.rec(f"长:杀 {k} 次之后", got)
            if said or not normal(got, base):
                raise AssertionError(f"每次都跑满了窗口,杀 {k} 次却进了保守模式:警告 {said},{base} -> {got}")

    a, b = make("a"), make("b")
    with concurrent.futures.ThreadPoolExecutor(2) as ex:
        for f in [ex.submit(often, a), ex.submit(seldom, b)]:
            f.result()
