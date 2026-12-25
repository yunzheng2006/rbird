"""邻居停在建立途中时 `show ospf neighbors` 的字样:Init、2-Way、ExStart、Exchange、Loading 各停一个,v2、v3 都看。

每种状态一个对端,都是官方,路由器号都比被测大(所以数据库描述由对端做主)。靠丢掉某一类报文让它停住:
  init   对端听不到我们的任何报文 → 它的 hello 里没有我们
  exst   两头都丢数据库描述
  exch   只有对端丢数据库描述 → 我们收到它的第一份,做从,回的它收不到
  load   对端丢链路状态请求 → 我们要它的外部 LSA,永远要不到
  two    广播口,两头优先级都是 0,谁也不是 DR
  full   什么都不丢,作对照
"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402
from ospfcap import must  # noqa: E402

import lab  # noqa: E402

COVERS = ["OSPF-014"]
WANT = {"init": "Init/PtP", "exst": "ExStart/PtP", "exch": "Exchange/PtP", "load": "Loading/PtP", "two": "2-Way/Other", "full": "Full/PtP"}
DD, LSR = 2, 3
# (在哪头丢, 哪种报文);None 是全部
DROP = {"init": [("peer", None)], "exst": [("peer", DD), ("dut", DD)], "exch": [("peer", DD)], "load": [("peer", LSR)]}
MUTATE = ("type ptp; hello 1; dead 9;", "type ptp; hello 2; dead 9;")


def conf(n, ifs, ext=False):
    out = head(n)
    if ext:
        out += f"protocol static s4 {{ ipv4; route 198.51.{n}.0/24 unreachable; }}\nprotocol static s6 {{ ipv6; route 2001:db8:{n}00::/48 unreachable; }}\n"
    for ver, v in (("v2", 4), ("v3", 6)):
        opt = lambda i: "type broadcast; priority 0; hello 1; dead 9; wait 3; retransmit 2;" if i == "two" else "type ptp; hello 1; dead 9; retransmit 2;"
        area = " ".join(f'interface "{i}" {{ {opt(i)} }};' for i in ifs)
        exp = f'where proto = "s{v}"' if ext else "none"
        out += f"protocol ospf {ver} core{v} {{ ipv{v} {{ import all; export {exp}; }}; area 0 {{ {area} }}; }}\n"
    return out


def run(t):
    a = t.lab.node("a")
    ps = {}
    for k, w in enumerate(WANT, 1):
        n = t.lab.node("p" + w)
        link(a, n, w, w, [f"192.0.2.{4 * k + 1}/30", f"2001:db8:{k}::1/64"], [f"192.0.2.{4 * k + 2}/30", f"2001:db8:{k}::2/64"], k)
        for where, kind in DROP.get(w, ()):
            what = f"iifname {w} meta l4proto 89" + (f" @th,8,8 {kind}" if kind else "")
            x = a if where == "dut" else n
            x.sh(["nft", f"add table inet {w}; add chain inet {w} i {{ type filter hook input priority 0; }}; add rule inet {w} i {what} counter drop"])
        ps[w] = t.peer(n, conf(k + 1, [w], ext=True))
    d = t.dut(a, conf(1, list(WANT)))

    def state():
        """{接口: 状态字样},v2 与 v3。"""
        return [{m[2]: m[1] for m in re.finditer(r"^\S+\s+\d+\s+(\S+)\s+\S+\s+(\S+)\s", d(f"show ospf neighbors {i}").text, re.M)} for i in ("core4", "core6")]

    end = time.monotonic() + 40
    while state() != [WANT, WANT] and time.monotonic() < end:
        time.sleep(0.2)
    must(t, "各停在该停的状态", state(), [WANT, WANT])
    seen = set()
    end = time.monotonic() + 12  # 几个重传间隔,停得住才算
    while time.monotonic() < end:
        seen.add(str(state()))
        time.sleep(0.2)
    must(t, "十二秒里没动过", sorted(seen), [str([WANT, WANT])])
    for w, l in DROP.items():
        for where, _ in l:
            x = a if where == "dut" else t.lab.nodes["p" + w]
            m = re.search(r"counter packets (\d+)", x.sh(["nft", "list", "table", "inet", w]))
            must(t, f"{w}:{where} 那头确实丢过", int(m[1]) > 0, True)
    # 整行照比:列宽、优先级、地址;剩余时间规整掉
    for i in ("core4", "core6"):
        x = re.sub(r"\s\d+\.\d+(?=\s)", " <秒>", d(f"show ospf neighbors {i}").raw)
        t.rec(f"show ospf neighbors {i}", "\n".join(sorted(x.split("\n"))))
        t.rec(f'只看 load:{i}', re.sub(r"\s\d+\.\d+(?=\s)", " <秒>", d(f'show ospf neighbors {i} "load"').raw))
    # 放开之后都能走完
    for w in DROP:
        for where in {x[0] for x in DROP[w]}:
            (a if where == "dut" else t.lab.nodes["p" + w]).sh(["nft", "delete", "table", "inet", w])
    done = {k: v if k == "two" else "Full/PtP" for k, v in WANT.items()}
    lab.wait_until("放开之后都到 Full", lambda: state() == [done, done], 60, 0.2)
