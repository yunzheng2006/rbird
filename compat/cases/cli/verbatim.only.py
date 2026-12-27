"""客户端发来的原文不保存、不外传(有意差异:官方把整条命令写进日志,日志又能经 echo 转给只读会话)。
`debug commands` 与"最慢一次"只写固定的命令名,解析不了的写 invalid command;停用时附带的说明里控制字符换成空格。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head  # noqa: E402

COVERS = ["CMD-087"]
# 各处都不该出现的记号;每条命令里放一个
MARK = "zz-secret-zz"
CONF = head() + "debug commands 2;\nprotocol static s { ipv4; route 198.18.1.0/24 unreachable; }\n"


def run(t):
    import lab

    a = t.lab.node("a")
    low = f"{a.dir}/r.ctl"
    d = t.dut(a, CONF + f'cli "{low}" {{ restrict }};\n')
    lab.wait_until("s 起来", lambda: " up " in d("show protocols s").text)
    # 只读会话打开 echo:看得到转来的日志
    spy = lab.Ctl(low)
    spy("echo all")
    since = len(d.log())
    for c in (f"show protocols {MARK}", f'show protocols "{MARK}*"', f"show route table {MARK}", f"{MARK}", f"show {MARK} x", f'configure check "/nope/{MARK}"', f"debug {MARK} all",
              f'show route where proto = "{MARK}"', f"eval \"{MARK}\"", f"show route 198.18.1.0/24 {MARK}"):
        d(c)
    time.sleep(0.5)
    heard = spy("show status").raw
    log = d.log()[since:]

    def none(where, text):
        if MARK in text:
            raise AssertionError(f"{where}里有客户端的原文:\n" + "\n".join(x for x in text.splitlines() if MARK in x))

    none("日志", log)
    none("转给只读会话的日志", heard)
    none("负载情况", d("show status load").raw)
    if "invalid command" not in log or "show protocols" not in log:
        raise AssertionError("debug commands 没有起作用,上面的检查等于没做:\n" + log)
    # 说明里的控制字符:终端转义、换行符之外的都换成空格
    d('disable s "a\x1b[31mb\x07c\x7fd"')
    msg = d("show protocols s").raw + d("show protocols all s").raw + d.log()[since:]
    bad = [c for c in msg if ord(c) < 32 and c != "\n" or ord(c) == 127]
    if bad:
        raise AssertionError(f"控制字符原样出来了:{bad!r}")
    if "a [31mb c d" not in msg:
        raise AssertionError("说明没有显示出来:\n" + msg)
    names = sorted(set(re.findall(r"CLI: (.*)", log)))
    if not names:
        raise lab.Fail("日志里没有命令那几行")
    t.rec("日志里的命令名", names)
    t.rec("转给只读会话的行数", heard.count("CLI: "))
    t.rec("说明显示成", re.findall(r"a \[31mb c d", msg))
