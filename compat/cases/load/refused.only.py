"""手工打开拒收后,内存到危急:缺了几条要看得见,缓过来自动向对端要回来,逐前缀补齐。只跑 rbird。

- 压力由同组的一个占内存的进程造出来,叫它放手就缓过来;阈值调低,不会真碰上限。
- 对端四个:e1 普通 eBGP;e2 不标重发到哪里为止(没有增强刷新),缺的多到明细记不下时补完也要说"没法确认";n1 不支持刷新;i1 iBGP。
- 危急时:e1、e2 的新前缀不收,已有的照改照撤;n1、i1 一条都不能拒。
- 全程拿"该有的减去表里有的"对控制口、日志报的条数。
- 第二遍不打开拒收(缺省):同样的压力,一条不缺,也不得报缺。
REFUSE=no 时第一遍其实没打开,仍按打开了判,必须不过(反证)。
"""
import importlib.util
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from common import head, link  # noqa: E402

COVERS = ["OVL-011", "OVL-012", "OVL-028"]
EMPTY_OK = {"off 缺的、补齐的、没法确认的": "没打开拒收,本来就一条不缺;打开的那一遍(on)同样的三项都不空,证明抓得到"}
MIB, EAT = 400, 270
BROKEN = os.environ.get("REFUSE") == "no"
LIMITS = "memory-elevated = 40%\nmemory-high = 50%\nmemory-critical = 60%\nrecover-hold = 1s\n"
PEERS = {"e1": (64501, ""), "e2": (64502, "enable enhanced route refresh off;"), "n1": (64503, "enable route refresh off;"), "i1": (64500, "")}
NAMES = list(PEERS)
HOLD = f"b = bytearray({EAT} << 20)\nfor i in range(0, len(b), 4096): b[i] = 1\nprint('ok', flush=True)\ninput()\n"


def dut():
    s = head(1)
    for i, (n, (asn, _)) in enumerate(PEERS.items(), 1):
        s += f"protocol bgp {n} {{ local 10.0.{i}.1 as 64500; neighbor 10.0.{i}.2 as {asn}; hold time 240; ipv4 {{ table t{i}; import all; export none; }}; }}\n"
    return s.replace("protocol device", "".join(f"ipv4 table t{i};\n" for i in range(1, 5)) + "protocol device", 1)


def pfx(i, k):
    return f"10.{100 + i}.{k >> 8}.{k & 255}/32"


def peer(i, n, want):
    asn, opt = PEERS[n]
    r = "".join(f"route {pfx(i, k)} unreachable {{ bgp_community.add((64999, {v})); }};\n" for k, v in want.items())
    return head(i + 1) + f"protocol static s {{ ipv4; {r} }}\nprotocol bgp b {{ local 10.0.{i}.2 as {asn}; neighbor 10.0.{i}.1 as 64500; hold time 240; connect delay time 1; {opt} ipv4 {{ import none; export where proto = \"s\"; }}; }}\n"


def table(d, i):
    """表里实际有的:前缀 → 团体里的版本号。"""
    out, at = {}, None
    for l in d(f"show route table t{i} all").text.split("\n"):
        if m := re.match(r"(10\.\d+\.\d+\.\d+/32)", l.strip()):
            at = m[1]
            out[at] = None
        elif m := re.search(r"bgp_community: \(64999,(\d+)\)", l.replace("BGP.community", "bgp_community")):
            out[at] = int(m[1])
    return out


def told(d):
    """控制口报的缺几条:`show status load` 与 `show protocols all` 必须说得一样。"""
    a = {m[1]: m[2] for m in re.finditer(r"Incomplete: +(\w+)\.ipv4, (.*) routes missing", d("show status load").text)}
    for n in NAMES:
        m = re.search(r"Missing routes: (.*) \(refused or dropped", d(f"show protocols all {n}").text)
        assert (m and m[1]) == a.get(n), (n, m and m[1], a)
    return a


def level(d):
    return re.search(r"Memory level: +(\w+)", d("show status load").text)[1]


def phase(t, oom, tag, refuse):
    import lab

    a = t.lab.node("a" + tag)
    want = {n: {k: 1 for k in range(2000)} for n in NAMES}
    peers = {}
    for i, n in enumerate(NAMES, 1):
        b = t.lab.node(n + tag)
        link(a, b, f"eth{i}", "eth0", [f"10.0.{i}.1/24"], [f"10.0.{i}.2/24"], k=i + (8 if refuse else 0))
        peers[n] = t.peer(b, peer(i, n, want[n]))
    g = oom.Group("refused" + tag)
    g.put("memory.max", str(MIB << 20))
    d = g.start(a, lambda: t.dut(a, dut(), files={"rbird.limits": LIMITS + f"state-dir = /tmp/st{tag}\n" + ("refuse-new-routes = yes\n" if refuse and not BROKEN else "")}))

    def full(n):
        i = NAMES.index(n) + 1
        return {pfx(i, k): v for k, v in want[n].items()}

    def same(n):
        return table(d, NAMES.index(n) + 1) == full(n)

    def push(n, change):
        for k, v in change.items():
            want[n].pop(k, None) if v is None else want[n].__setitem__(k, v)
        peers[n].write(peer(NAMES.index(n) + 1, n, want[n]))
        assert "Reconfigured" in peers[n]("configure").text
        time.sleep(0.2)

    # 会话从何时起是现在这个状态(到秒):断过就会变
    since = lambda n: d(f"show protocols {n}").text.strip().split("\n")[-1].split()[4:6]
    hold = None
    try:
        for n in NAMES:
            d.wait_proto(n)
            lab.wait_until(f"{n} 收全", lambda: same(n), 30, 0.3)
        assert level(d) == "normal" and not told(d), "没有压力就报缺"
        began = {n: since(n) for n in NAMES}
        print(f"{tag} 会话建立于 {began}", flush=True)
        quiet = d("show status").text
        assert "INCOMPLETE" not in quiet, quiet
        hold = subprocess.Popen(["python3", "-c", HOLD], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, preexec_fn=lambda: g.put("cgroup.procs", "0"))
        assert hold.stdout.readline() == "ok\n"
        lab.wait_until("到危急", lambda: level(d) == "critical", 20, 0.1)
        time.sleep(1)
        # 改 500 条、撤 300 条、新增 3000 条
        step = {**{k: 2 for k in range(500)}, **{k: None for k in range(500, 800)}, **{k: 1 for k in range(2000, 5000)}}
        for n in NAMES:
            push(n, step)

        def settle(what, need):
            """表里有的都对,缺的正好这些;控制口报的条数与它相同。need:通道 → 缺几条。"""
            seen = {}

            def ok():
                seen.clear()
                for i, n in enumerate(NAMES, 1):
                    have, all_ = table(d, i), full(n)
                    wrong = {p for p, v in have.items() if all_.get(p) != v}
                    seen[n] = (len(wrong), len(all_) - len(have))
                seen["报"] = told(d)
                return all(seen[n] == (0, need.get(n, 0)) for n in NAMES)

            try:
                lab.wait_until(what, ok, 30, 0.5)
            finally:
                print(f"{tag} {what}:(错的, 缺的) {seen}", flush=True)
            return seen["报"]

        if not refuse:
            assert not settle("不打开拒收,一条不缺", {}), "没缺却报缺"
            assert "INCOMPLETE" not in d("show status").text
        else:
            say = settle("拒收 3000 条", {"e1": 3000, "e2": 3000})
            assert say == {"e1": "3000", "e2": "3000"}, say
            s = d("show status").text
            assert "INCOMPLETE: 6000 routes missing in 2 channels" in s, s
            shut = re.findall(r"No new routes: +(\w+)\.ipv4", d("show status load").text)
            assert sorted(shut) == ["e1", "e2"], shut
            # 没收下的又被撤掉一千条,就不算缺了
            push("e1", {k: None for k in range(2000, 3000)})
            say = settle("缺的里撤掉 1000 条", {"e1": 2000, "e2": 3000})
            assert say == {"e1": "2000", "e2": "3000"}, say
            # 明细记不下时要说"至少",而且说的不能比真缺的多
            lack = {"e1": 7000, "e2": 8000}
            for n in lack:
                push(n, {k: 1 for k in range(5000, 10000)})
            say = settle("明细记不下", lack)
            for n, k in lack.items():
                m = re.fullmatch(r"at least (\d+) \(about (\d+)\)", say[n])
                assert m and int(m[1]) <= k and abs(int(m[2]) - k) <= k // 10, say
        hold.communicate("\n")
        t0 = time.monotonic()
        lab.wait_until("缓过来", lambda: level(d) == "normal", 30, 0.2)
        lab.wait_until("逐前缀补齐", lambda: all(same(n) for n in NAMES), 120, 0.5)
        lab.wait_until("不再报缺", lambda: not told(d), 30, 0.5)
        print(f"{tag} 放手后 {time.monotonic() - t0:.1f} 秒补齐", flush=True)
        log, s, l = d.log(), d("show status").text, d("show status load").text
        assert "INCOMPLETE" not in s and "Incomplete:" not in l and "No new routes:" not in l, s + l
        marks = re.findall(r"Load level (\w+): memory (\w+)", log)
        print(f"{tag} 级别日志 {marks}", flush=True)
        assert any("critical" in m for m in marks) and marks[-1][1] == "normal", marks
        # 到危急是控制组顶上去的,日志里的用量要写控制组那一份,而且真够得上危急那条线(60%)
        used = re.findall(r"memory critical \(memory usage\), (\d+) of (\d+) MB used by the control group;", log)
        print(f"{tag} 危急时日志写的用量 {used}", flush=True)
        assert used and all(int(b) == MIB and int(a) * 100 >= 59 * MIB for a, b in used), re.findall(r"Load level.*", log)
        lost = re.findall(r"(\w+)\.ipv4: Table is INCOMPLETE, (.*) routes refused", log)
        back = re.findall(r"(\w+)\.ipv4: Table is complete again", log)
        unsure = re.findall(r"(\w+)\.ipv4: Routes were sent again, but .*NOT CONFIRMED", log)
        print(f"{tag} 缺的日志 {lost};补齐 {back};没法确认 {unsure}", flush=True)
        if refuse:
            assert {x[0] for x in lost} == {"e1", "e2"} and set(back) == {"e1"} and set(unsure) == {"e2"}
            assert re.search(r"Not confirmed: +e2\.ipv4", l) and "NOT CONFIRMED" in s, l + s
        else:
            assert not lost and not back and not unsure
        for n in NAMES:
            assert since(n) == began[n], f"{n} 断过"
        assert g.kills() == 0
        t.rec(f"{tag} 级别日志", marks)
        t.rec(f"{tag} 危急时日志写的用量", used)
        t.rec(f"{tag} 缺的、补齐的、没法确认的", (lost, back, unsure))
        t.rec(f"{tag} 最后各有几条", {n: len(table(d, i)) for i, n in enumerate(NAMES, 1)})
    finally:
        if hold and hold.poll() is None:
            hold.kill()
            hold.wait()
        d.stop()
        g.close()


def run(t):
    sp = importlib.util.spec_from_file_location("oomcase", os.path.join(HERE, "oom.case.py"))
    oom = importlib.util.module_from_spec(sp)
    sp.loader.exec_module(oom)
    phase(t, oom, "on", True)
    phase(t, oom, "off", False)
