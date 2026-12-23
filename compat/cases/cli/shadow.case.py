"""协议就叫 all、table、out、soft 时,会改状态的命令只能动这一个,绝不能扩大成"全部";查看命令也按官方。每条命令之后看哪些协议真的变了。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head  # noqa: E402

COVERS = ["CMD-085"]
MUTATE = ("protocol static all {", "protocol static alla {")
NAMES = ("all", "soft", "table", "out", "plain", "other")
# pipe 写在最前:后面有了叫 all、table 的协议,配置里这两个词也不再是关键字
CONF = head() + "debug protocols { states };\nipv4 table side;\nprotocol pipe pp { table master4; peer table side; import none; export all; }\n" + "".join(f"protocol static {n} {{ ipv4; route 198.18.{i}.0/24 unreachable; }}\n" for i, n in enumerate(NAMES, 1))
CHANGE = ["disable all", "enable all", "restart all", "reload all", "reload in all", "reload out all", "debug all { events }", "debug all off",
          "disable soft", "enable soft", "reload soft", "configure soft", "reload in", "reload in soft", "reload in plain", "disable in", "disable 'in'", "enable 'in'", "restart 'in'", "reload 'in'", "reload in 'in'", "reload in in",
          "disable table", "enable table", "restart table", "reload table", "reload in table",
          "disable out", "enable out", "reload out", "reload out out", "reload in out", "reload out plain",
          "disable \"all\"", "enable \"all\"", "disable \"*\"", "enable \"*\"", "disable all plain", "disable", "restart", "reload"]
SHOW = ["show protocols", "show protocols all", "show protocols all all", "show protocols soft", "show protocols in", "show protocols 'in'", "show route protocol 'in'", "show protocols table", "show protocols \"all\"", "show route protocol all", "show route protocol soft", "show route protocol table",
        "show route table side", "show route table all", "show route in 198.18.0.0/16", "show route all", "show route 198.18.1.0/24 all", "show static all", "show route export table", "show route count"]


def run(t):
    d = t.dut(t.lab.node("a"), CONF)
    d.wait_route("198.18.6.0/24")
    time.sleep(1)

    for c in CHANGE:
        n = len(d.log())
        r = d(c)
        time.sleep(0.4)
        # pipe 两头通道的状态行(pp.pri)rbird 还不记,另行跟踪,这里只看协议
        # 日志里谁停过、起过、重载过:应答可能好看,动的却是别的协议
        moved = sorted({m[1] + " " + m[2] for x in d.log()[n:].split("\n") if (m := re.search(r"> ([^\s.]+?):? (State changed to \S+|Reloading.*|reload.*)", x)) or (m := re.search(r"> ()(Reloading.*)", x))})
        now = d('show protocols "*"').raw
        t.times("改状态:" + c, f"{r.raw}\n动了:{'; '.join(moved)}\n之后:\n{now}")
        d('enable "*"')
        time.sleep(0.2)
    for c in SHOW:
        t.cmd(d, c)
    # 官方不许用这几个词当名字(CF_KEYWORDS_EXCLUSIVE):配置就该被拒绝
    for n in ("in", "ng", "v2", "v3", "'in'"):
        d.write(CONF + f"protocol static {n} {{ ipv4; }}\n")
        t.rec(f"协议叫 {n}", re.sub(r", expecting .*", "", d("configure check").raw.replace(d.dir, "<目录>")))
