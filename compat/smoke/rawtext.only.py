"""客户端发来的原文不外传:只读的会话在"最慢一次"、转发的日志、停用说明里,看不到别人的参数和控制字符。只跑 rbird。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "cases"))
from common import head  # noqa: E402

CONF = head() + "debug commands 2;\nprotocol static s1 { ipv4; route 198.51.100.0/24 unreachable; }\n"
BAD = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
# 命令 → 只该看到的名字
CMDS = {
    "show route for 198.51.100.1 \x1b]0;SECRET\x07": "invalid command",
    "SECRET\x1b[2J": "invalid command",
    "x" * 5000 + "SECRET": "invalid command",
    'configure check "/SECRET/none.conf"': "configure check",
    "show route 198.51.100.0/24 where proto = \"SECRET\"": "show route",
    'disable s1 "\x1b[31mred\x07 \x9b"': "disable",
}


def run(t):
    import lab

    a = t.lab.node("a")
    low = f"{a.dir}/r.ctl"
    d = t.dut(a, CONF + f'cli "{low}" {{ restrict }};\n')
    d("show status")
    ro, admin = lab.Ctl(low), d.ctl()
    stall = lambda: re.search(r"Longest stall: *(.*)", ro("show status load").text)[1]
    for cmd, name in CMDS.items():
        # 命令本身只有几微秒,查状态那条自己也算一件事、常常更慢;每次连发一批,它才稳稳占到最慢的那次
        end = time.time() + 30
        while time.time() < end:
            stall()
            for _ in range(100):
                admin(cmd)
            s = stall()
            assert "SECRET" not in s and not BAD.search(s), s
            if f"({name})" in s:
                break
        else:
            raise AssertionError(f"{name}:没见到,最后是 {s}")
    msg = ro("show protocols all s1").text
    assert "[31mred" in msg and not BAD.search(msg), msg
    # 转给只读会话的日志。上面重试的次数多,日志会挤掉,所以另开一个会话,每条再发一次
    echo = lab.Ctl(low)
    assert echo("echo all").code < 8000
    for cmd in CMDS:
        admin(cmd)
    seen = "\n".join(x for _, x in echo("show status"))
    assert "CLI: show route" in seen and "CLI: invalid command" in seen, seen[-500:]
    for x in (seen, d.log()):
        # 配置文件名会出现在"读配置"的日志里,只看命令那几行
        x = "\n".join(y for y in x.split("\n") if "CLI: " in y)
        assert "CLI: show route" in x and "CLI: invalid command" in x, "没有命令那几行,下面查了等于没查"
        assert "SECRET" not in x and not BAD.search(x), x[-500:]
    print("固定的命令名、日志、说明都没有原文")
    t.rec("查过的命令和显示成的名字", {repr(k): v for k, v in CMDS.items()})
    t.rec("日志里的命令行", sorted({y.split("CLI: ", 1)[1] for y in d.log().split("\n") if "CLI: " in y}))
