"""偏高:完整下发、重载、大查询改成小步慢走,不完全停;归还空闲内存(OVL-007)。只跑 rbird。

两个被测各配一个上游、一个下游,表一样大。先在"平时"那个上量出收全之后的用量,照它给"偏高"那个定上限,
让用量停在上限的 77%(界线 70%、90%):上限不写死,程序用得多了少了都不用重调。
要看到:
- 偏高的那个从收全到量完,每次看都是 elevated,因为 memory usage;日志里没有升到 high。到了 high 就不是在测偏高
- 新建的会话收全;会话一次没断
- 整表下发平时与偏高轮流各 3 遍,两组不重叠且偏高的慢:证明真的在小步慢走。不判倍数,对端自己收表也花时间
- reload in、reload out 都走完一整遍(对端数到又收了一整表)
- 大查询(show route all,每条都列)不被拒绝、一条不少
- 上游全撤之后,多占的常驻内存还掉一半以上
"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

COVERS = ["OVL-007"]
ALONE = True  # 比快慢,不能与别的同时跑
# 空闲内存攒够 8 MB 才归还:20 万条总共只多占五六 MB,够不着,测不到
N, ROUNDS = int(os.environ.get("ELEVATED_ROUTES", 1000000)), 3
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
CONF = head() + f"""protocol bgp src {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; {T} ipv4 {{ import all; export none; }}; }}
protocol bgp dst {{ local 192.0.2.5 as 64500; neighbor 192.0.2.6 as 64502; passive; {T} ipv4 {{ import none; export where proto = "src"; }}; }}
"""
UP = (
    head(2)
    + f"protocol static many {{ ipv4; {''.join(f'route 10.{i >> 16}.{i >> 8 & 255}.{i & 255}/32 unreachable;' for i in range(N))} }}\n"
    + f'protocol bgp up {{ local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; {T} ipv4 {{ import none; export where proto = "many"; }}; }}\n'
)
DOWN = head(3) + f"protocol bgp dl {{ local 192.0.2.6 as 64502; neighbor 192.0.2.5 as 64500; {T} ipv4 {{ import all; export none; }}; }}\n"


def count(d):
    m = re.search(r"^(\d+) of \d+ routes", d("show route count").text, re.M)
    return int(m[1]) if m else 0


def level(d):
    s = d("show status load").text
    m = re.search(r"Memory level:\s+(\S+) \((.+)\)", s)
    if not m:
        raise AssertionError(f"show status load 里没有 Memory level:\n{s}")
    return m[1], m[2]


def used(d):
    """常驻加换出,字节。"""
    with open(f"/proc/{d.pid()}/status") as f:
        s = f.read()
    return sum(int(re.search(rf"^{k}:\s+(\d+)", s, re.M)[1]) for k in ("VmRSS", "VmSwap")) * 1024


def run(t):
    import lab

    def rig(k, limits=""):
        a, b, c = (t.lab.node(f"{x}{k}") for x in "abc")
        link(a, b, "s0", "s0", ["192.0.2.1/30"], ["192.0.2.2/30"], 2 * k + 1)
        link(a, c, "d0", "d0", ["192.0.2.5/30"], ["192.0.2.6/30"], 2 * k + 2)
        d = a.daemon("rbird", CONF, start=False)
        with open(f"{d.dir}/rbird.limits", "a") as f:
            f.write(limits)
        d.start()
        time.sleep(2)
        empty = used(d)
        up = t.peer(b, UP)
        d.wait_proto("src")
        lab.wait_until("上游收全", lambda: count(d) == N, 180, 0.5)
        time.sleep(3)
        return d, up, c, empty

    calm, _, c0, _ = rig(0)
    full = used(calm)
    if level(calm)[0] != "normal":
        raise lab.Fail(f"平时的那个就不是 normal:{level(calm)}")
    limits = f"memory-limit = {int(full / 0.77)}\nmemory-elevated = 70%\nmemory-high = 90%\nmemory-critical = 97%\n"
    high, src, c1, empty = rig(1, limits)

    def still(when):
        got = level(high)
        if got != ("elevated", "memory usage"):
            raise AssertionError(f"{when}:不在偏高,是 {got},用量 {used(high) >> 20} MB,限额 {limits.split()[2]}")

    still("上游收全之后")
    p, q = t.peer(c0, DOWN), t.peer(c1, DOWN)
    for d, x in ((calm, p), (high, q)):
        d.wait_proto("dst")
        lab.wait_until("新会话收全", lambda: count(x) == N, 300, 0.5)
    still("新会话收全之后")
    t.rec("偏高时新会话收到", count(q))

    def once(x):
        x("disable dl")
        lab.wait_until("对端清空", lambda: count(x) == 0, 60)
        x("enable dl")
        lab.wait_until("会话建立", lambda: "Established" in x("show protocols dl").text, 60, 0.02)
        t0 = time.monotonic()
        lab.wait_until("收齐", lambda: count(x) == N, 300, 0.02)
        return round(time.monotonic() - t0, 3)

    took = {"平时": [], "偏高": []}
    for r in range(ROUNDS):
        for who, x in [("平时", p), ("偏高", q)][:: 1 if r % 2 == 0 else -1]:
            took[who].append(once(x))
        still(f"第 {r + 1} 轮下发之后")
    print(f"{N} 条收齐用时(秒):{took}", flush=True)

    def heard(x, name):
        """对端数到收进来几条更新。"""
        return int(re.search(r"Import updates:\s+(\d+)", x(f"show protocols all {name}").text)[1])

    since = high("show protocols src").text.split("\n")[1].split()[4:6]
    n = heard(q, "dl")
    high("reload out dst")
    lab.wait_until("reload out 走完一遍", lambda: heard(q, "dl") >= n + N, 300, 0.5)
    still("reload out 之后")
    n = heard(high, "src")
    high("reload in src")
    lab.wait_until("reload in 走完一遍", lambda: heard(high, "src") >= n + N, 300, 0.5)
    still("reload in 之后")
    t.rec("reload in、reload out 都走完", True)

    r = high("show route all")
    if r.code >= 8000:
        raise AssertionError(f"大查询被拒绝:{r.code}")
    listed = len(set(re.findall(r"^(?:\d{4}[- ])?(10\.\d+\.\d+\.\d+/32)\s", r.text, re.M)))
    t.rec("大查询列出的前缀", listed)
    if listed != N:
        raise AssertionError(f"大查询只列出 {listed}/{N} 条")
    still("大查询之后")
    if high("show protocols src").text.split("\n")[1].split()[4:6] != since:
        raise AssertionError("上游会话断过")

    log = high.log()
    if not re.search(r"Load level elevated: memory elevated \(memory usage\)", log):
        raise AssertionError("日志里没有写到了偏高")
    if up := [x for x in log.split("\n") if re.search(r"Load level \w+: memory (high|critical)", x)]:
        raise AssertionError(f"到过更高的级别,测的不是偏高:{up[:3]}")
    if min(took["偏高"]) <= max(took["平时"]):
        raise AssertionError(f"偏高没有更慢,或两组有重叠:{took}")
    t.rec("偏高的三遍都比平时的慢", True)

    before = used(high)
    src("disable up")
    lab.wait_until("上游全撤", lambda: count(high) == 0, 60)
    settled = lambda: used(high) - empty < (before - empty) / 2
    try:
        lab.wait_until("归还空闲内存", settled, 60, 0.5)
    except lab.Timeout:
        raise AssertionError(f"没还:空表 {empty >> 20} MB,撤之前 {before >> 20} MB,撤后一分钟 {used(high) >> 20} MB") from None
    print(f"空表 {empty >> 20} MB,撤之前 {before >> 20} MB,撤之后 {used(high) >> 20} MB", flush=True)
    t.rec("多占的还掉一半以上", True)
