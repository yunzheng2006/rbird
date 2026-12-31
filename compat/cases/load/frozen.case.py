"""进程或整机停住 0、8、60、130 秒再恢复(LIFE-019)。做法在 freeze.py,这里每种停法跑一遍。

逐项比的只有每遍都定得死的:最后全部恢复、对端真没了一定断开;停 0 秒、8 秒时没开 BFD 的会话不断、路由不删。
停 60、130 秒断几条取决于保持时间到期与重连的先后,官方自己每遍也不同:只打印,比多少要用 freeze.py 跑很多遍。
宽限是有意与官方不同的,只要求被测:整机停 8 秒,对端 BGP 不跟随 BFD 的会话一条不断;对端真没了,宽限到期就断。
"""
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
COVERS = ["LIFE-019"]
EMPTY_OK = {
    "停 0 秒,只停进程:没开 BFD 的会话断过的、删过路由的": "停得比保持时间短,一条都不该断",
    "停 0 秒,只停进程:别的会话一条不断": "停得比保持时间短,一条都不该断",
    "停 8 秒,只停进程:没开 BFD 的会话断过的、删过路由的": "停得比保持时间短,一条都不该断",
    "停 8 秒,整机:没开 BFD 的会话断过的、删过路由的": "停得比保持时间短,一条都不该断",
}
PAIR = True
TODO = [(0, "proc")] + [(s, m) for s in (8, 60, 130) for m in ("proc", "host")]
PLAIN = ("h90", "h180", "gr90", "gr180")


def run(t):
    # FROZEN_OUT:日志、内核通知留在这个目录,查某条会话为什么断要用
    out = os.path.join(os.environ.get("FROZEN_OUT") or t.lab.dir, f"frozen-{os.path.basename(t.lab.dir)}")
    os.makedirs(out)

    def go(c):
        s, m = c
        p = subprocess.run([sys.executable, "-B", os.path.join(HERE, "freeze.py"), "--out", out, "--one", f"{t.impl},{s},{m},0"], capture_output=True, text=True)
        if p.returncode:
            raise AssertionError(f"停 {s} 秒 {m} 没跑成:\n{p.stderr[-1500:]}")
        with open(f"{out}/{t.impl}-{s}-{m}-0.json") as f:
            return json.load(f)

    with ThreadPoolExecutor(len(TODO)) as ex:
        got = dict(zip(TODO, ex.map(go, TODO)))
    bad = []
    for (s, m), r in got.items():
        w = f"停 {s} 秒,{'只停进程' if m == 'proc' else '整机'}"
        print(f"{t.impl} {w}:", json.dumps({k: r[k] for k in ("sha256", "back", "kernel_low", "del", "del_ospf", "last_down", "gone", "bfd")}, ensure_ascii=False), flush=True)
        t.rec(w + ":会话全部恢复,内核路由与停之前相同", r["back"] is not None and r["same"])
        t.rec(w + ":对端真没了,四项都断开", sorted(r["gone"]))
        if s <= 8:
            t.rec(w + ":没开 BFD 的会话断过的、删过路由的", [n for n in PLAIN if n in r["last_down"] or r["del"][n]])
        if not s:
            t.rec(w + ":别的会话一条不断", sorted(r["last_down"]))
            t.rec(w + ":BFD 2 秒内、OSPF 失联时间加 1 秒内断开", r["gone"].get("cut", 99) <= 2 and max(r["gone"].get(x, 99) for x in ("cut-ospf", "killed-ospf")) <= 41)
        if t.impl == "rbird":
            if (s, m) == (8, "host") and (x := [n for n in ("bfdone", "bfdonegr") if n in r["last_down"] or r["del"][n]]):
                bad.append(f"{w}:宽限没起作用,断了 {x}")
            # 宽限:BFD 取检测时间(1 秒)与 3 秒中较大的,OSPF 两个 hello 间隔(20 秒);另留 2 秒给轮询与重新核对
            if s and (r["gone"].get("cut", 99) > 5 or s >= 60 and r["gone"].get("cut-ospf", 99) > 42):
                bad.append(f"{w}:对端真没了,过了宽限还没断 {r['gone']}")
    if bad:
        raise AssertionError("\n".join(bad))
