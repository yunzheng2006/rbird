"""终端里的 `configure`:rbird 的客户端要两次确认,只认 yes;官方 birdc 在终端里也按脚本处理。只跑 rbird。"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from commitlib import BASE, MARK2, V2, C, need  # noqa: E402

COVERS = ["CMT-005", "CMT-014", "CMT-015"]
HERE = os.path.dirname(os.path.abspath(__file__))
PROMPT = r"(?i)\byes\b[^\n]*$"


def term(c, client, steps, args=("configure",)):
    q = {"argv": [client, "-s", c.d.sock, *args], "steps": steps, "timeout": 8}
    r = c.d.node.run(["python3", "-B", os.path.join(HERE, "../ptyrun.py"), json.dumps(q)], timeout=20)
    need(r["rc"] == 0, r["err"])
    return json.loads(r["out"])


def run(t):
    import lab
    own = os.environ.get("RBIRDC") or os.path.join(os.path.dirname(lab.rbird_path()), "birdc")
    own = os.path.abspath(own)
    need(os.path.exists(own), f"找不到 rbird 自带的客户端 {own}(可用 RBIRDC= 指定)")
    for mode in ("compat", "strict"):
        c = C(t, t.lab.node("n" + mode), BASE, mode=mode)
        c.d.write(V2)
        for what, ans in (("回车", "\n"), ("y", "y\n"), ("YES!", "YES!\n"), ("no", "no\n"), ("挂断", None)):
            r = term(c, own, [[PROMPT, ans]])
            need(r["asked"] == 1, f"{mode}:没有提示确认:{r['out']}")
            time.sleep(0.3)
            c.running()
            t.rec(f"{mode} 输入 {what}", "没有应用")
        r = term(c, own, [[PROMPT, "yes\n"]])
        need("s1" in r["out"], f"{mode}:确认前没有列出影响:{r['out']}")
        c.running(v2=True)
        need("undo in" in c.ask("configure status"), f"{mode}:应用后没有倒计时")
        c.ask("configure confirm")
        t.rec(f"{mode} 输入 yes", "应用并倒计时")
    # 官方 birdc 不说明有没有终端:compat 立即应用、不提示;strict 拒绝
    c = C(t, t.lab.node("o1"), BASE)
    c.d.write(V2)
    r = term(c, lab.BIRDC, [[PROMPT, "no\n"]])
    need(r["asked"] == 0 and c.has(MARK2) and "undo in" not in c.ask("configure status"), f"compat 下官方 birdc 应立即应用:{r['out']}")
    c = C(t, t.lab.node("o2"), BASE, mode="strict")
    c.d.write(V2)
    term(c, lab.BIRDC, [])
    c.running()
    t.rec("官方 birdc 在终端里", "按脚本处理")
