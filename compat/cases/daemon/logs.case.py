"""日志:同类限速、磁盘满、/dev/log 不在、标准错误的读端没了,都不阻塞也不退出。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head  # noqa: E402

EMPTY_OK = {
    "盘满:日志大小": "盘是满的,一个字节也写不进去;腾出空间后又写了另有一项",
    "盘满:退出码": "正常退出就是 0",
    "没有 syslog:退出码": "正常退出就是 0",
}
COVERS = ["LOG-007", "LOG-008"]
MUTATE = ("net.len - 24", "net.len - 23")
BODY = "protocol static s1 { ipv4 { import filter { if 10 / (net.len - 24) > 0 then accept; reject; }; };" + "".join(f" route 198.18.{i}.0/24 unreachable;" for i in range(1, 41)) + " }\n"
KEEP = 'protocol static s2 { ipv4; route 203.0.113.0/24 unreachable; }\n'


def run(t):
    import lab

    a = t.lab.node("a")
    d = t.dut(a, head() + BODY + KEEP)
    clean = lambda n=0: "\n".join(re.sub(r"^\S+ \S+ ", "", x) for x in d.log()[n:].split("\n") if "<ERR>" in x)
    time.sleep(1)
    t.rec("限速:头一批", clean())
    # 攒出 3 次额度后再来一批
    time.sleep(3.2)
    n = len(d.log())
    d("reload in s1")
    d("disable s1")
    d("enable s1")
    time.sleep(0.5)
    t.rec("限速:有没有省略", "..." in clean(n))
    d.stop()

    # 日志盘满:照常应答;腾出空间后接着写
    a.sh(["sh", "-c", "mkdir -p /run/small && mount -t tmpfs -o size=16k tmpfs /run/small"])
    d.write(head().replace('"log"', '"/run/small/log"') + KEEP)
    a.sh(["sh", "-c", "head -c 100000 /dev/zero > /run/small/fill || true"])
    d.start()
    for i in range(30):
        d("disable s2")
        d("enable s2")
        d("configure")
    t.cmd(d, "show route")
    t.rec("盘满:日志大小", os.path.getsize(a.path("/run/small/log")))
    a.sh(["sh", "-c", ": > /run/small/fill"])
    d("configure")
    time.sleep(0.5)
    with open(a.path("/run/small/log"), errors="replace") as f:
        t.rec("腾出空间后又写了", "Reconfigured" in f.read())
    t.rec("盘满:退出码", d.stop())

    # /dev/log 不在
    a.sh(["sh", "-c", "mkdir -p /run/dev && mount --bind /run/dev /dev/shm; [ ! -e /dev/log ] || mount --bind /dev/null /dev/log"])
    d.write(head().replace('log "log" all;', "log syslog all;") + KEEP)
    d.start()
    for i in range(5):
        d("configure")
    t.cmd(d, "show route")
    t.rec("没有 syslog:退出码", d.stop())

    # 标准错误的读端没了
    d.write(head().replace('log "log" all;', "log stderr all;") + KEEP)
    a.ask(op="spawn", argv=["sh", "-c", f"{os.path.abspath(d.bin)} -f -c {d.conf_path} -s {d.sock} 2>&1 | head -c 1 >/dev/null"], cwd=d.dir, output="/dev/null")

    def up():
        try:
            d.ctl().close()
            return True
        except OSError:
            return False

    lab.wait_until("起来", up)
    for i in range(5):
        d("configure")
    time.sleep(0.5)
    t.rec("读端没了:还活着", up())
    if up():
        t.cmd(d, "show route")
        t.cmd(d, "down")
