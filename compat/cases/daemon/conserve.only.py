"""10 分钟内异常退出 3 次进保守模式,稳定后同一个进程里自己恢复(OVL-014)。只跑 rbird。

异常退出按退出的时刻数(程序在下次启动时补记)。四种情形各用一个节点,同时跑:
- 短:每次跑 0.4 个窗口再杀,连杀三次。杀 1、2 次三样数值与平时完全相同,第 3 次三样都收紧;之后不再动它,
  连续跑满一个窗口自己恢复,进程号不变
- 长:每次跑满一个窗口多一点再杀,连杀三次,一次都不得进
- 线程:分片、会话线程各配 3 个(默认就是 1,看不出少没少),保守时各剩 1 个;线程数下次启动才恢复
除"线程"外不调 shards、bgp-threads。三样数值见 conservelib.py,是程序自己报的;另从对端量快慢在 conserve_feed.only。

窗口配成 20 秒。CONSERVE_DEFAULT=1 时不写 crash-window、crash-count,用程序的缺省值(600 秒、3 次),约 35 分钟。
只有 rbird 一遍,没有对照:不符合的一律抛异常。没有测 eBGP 逐个放开:程序还没做。
"""
import concurrent.futures
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head  # noqa: E402
from conservelib import look, shown, threads, tight, usual  # noqa: E402

COVERS = ["OVL-014"]
ALONE = True  # 靠时间判:机器一忙,"短"会跑出窗口
DEFAULT = os.environ.get("CONSERVE_DEFAULT") == "1"
WINDOW, COUNT = 600 if DEFAULT else 20, 3
CONF = head() + "protocol static s1 { ipv4; route 198.18.1.0/24 unreachable; }\n"


def run(t):
    import lab

    def make(name, more=""):
        d = t.lab.node(name).daemon("rbird", CONF, start=False)
        with open(f"{d.dir}/rbird.limits", "a") as f:
            f.write(more + ("" if DEFAULT else f"crash-window = {WINDOW} s\ncrash-count = {COUNT}\n"))
        return d

    def start(d):
        """启动一次,返回 (起的时刻, 状态)。"""
        began = time.monotonic()
        d.start()
        d.wait_route("198.18.1.0/24", timeout=30)
        return began, look(d)

    def first(d, who):
        began, got = start(d)
        t.rec(f"{who}:平时", shown(got))
        if got[0] or got[1]:
            raise AssertionError(f"{who}:头一次启动就数到了异常退出:{got}")
        return began, got[3]

    def crash(d, k, began, hold):
        """从 began 起跑满 hold 秒再杀。"""
        time.sleep(max(0, began + hold - time.monotonic()))
        d.kill()
        lab.wait_until(f"第 {k} 次被杀", lambda: d.pid() is None, 10)

    def often(d):
        began, base = first(d, "短")
        marks = []
        for k in range(1, COUNT + 1):
            crash(d, k, began, 0.4 * WINDOW)
            began, got = start(d)
            marks.append(began)
            t.rec(f"短:杀 {k} 次之后", shown(got))
            if k < COUNT and not usual(got, base):
                raise AssertionError(f"只杀了 {k} 次就变了:平时 {base},现在 {got}")
        if marks[-1] - marks[0] >= WINDOW - 1:
            raise lab.Fail("机器太慢,三次没落在一个窗口里,这遍不作数")
        if got[1] != COUNT or not tight(got, base):
            raise AssertionError(f"杀了 {COUNT} 次没有收紧:平时 {base},现在 {got}")
        pid, half = d.pid(), None
        while time.monotonic() - began < WINDOW * 1.2 + 15:
            now = look(d)
            ran = time.monotonic() - began
            if half is None and ran >= WINDOW / 2:
                half = now
                t.rec("短:窗口过半", shown(now))
                if not tight(now, base):
                    raise AssertionError(f"才跑了 {ran:.0f} 秒就放开了:{now}")
            if not now[0]:
                break
            time.sleep(0.5)
        if d.pid() != pid:
            raise AssertionError(f"换了进程 {pid} -> {d.pid()}:不是自己恢复的")
        if half is None or not usual(now, base):
            raise AssertionError(f"跑了 {ran:.0f} 秒没有恢复:平时 {base},现在 {now}")
        # 程序的时钟从它自己起来算,比这里晚,不会早
        if ran < WINDOW - 1:
            raise AssertionError(f"没跑满窗口就恢复了:{ran:.1f} 秒")
        t.rec("短:恢复之后", shown(now))
        print(f"启动后 {ran:.0f} 秒恢复(窗口 {WINDOW} 秒)", flush=True)

    def seldom(d):
        began, base = first(d, "长")
        for k in range(1, COUNT + 1):
            crash(d, k, began, 1.1 * WINDOW)
            began, got = start(d)
            t.rec(f"长:杀 {k} 次之后", shown(got))
            if not usual(got, base):
                raise AssertionError(f"每次都跑满了窗口,杀 {k} 次却收紧了:平时 {base},现在 {got}")

    def fewer(d):
        began, base = first(d, "线程")
        full = threads(d)
        if full != (3, 3):
            raise AssertionError(f"配了 3 个分片、3 个会话线程,实际 {full}")
        for k in range(1, COUNT + 1):
            crash(d, k, began, 1)
            began, got = start(d)
            n = threads(d)
            t.rec(f"线程:杀 {k} 次之后", n)
            if n != (full if k < COUNT else (1, 1)):
                raise AssertionError(f"杀 {k} 次之后线程数不对:{n},状态 {got}")
        lab.wait_until("线程那份也恢复", lambda: usual(look(d), base), WINDOW * 1.2 + 30)
        d.stop()
        start(d)
        t.rec("线程:恢复之后再启动", threads(d))
        if threads(d) != full:
            raise AssertionError(f"恢复之后再启动,线程数没回来:{threads(d)}")

    a, b, c = make("a"), make("b"), make("c", "shards = 3\nbgp-threads = 3\n")
    with concurrent.futures.ThreadPoolExecutor(3) as ex:
        for f in [ex.submit(often, a), ex.submit(seldom, b), ex.submit(fewer, c)]:
            f.result()
