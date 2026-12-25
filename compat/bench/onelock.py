"""整机实测的自查:必须独占 /root/lab/.lock,别的锁名不算。由脚本自己查,不靠投的人记得。"""
import fcntl
import os
import sys

LOCK = "/root/lab/.lock"


def need():
    """没人拿着就自己独占到退出;已被占着时,只有占它的是本进程的上级(`flock /root/lab/.lock 本脚本`)才放行。"""
    f = open(LOCK, "a")
    try:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return f
    except OSError:
        pass
    node, p = os.fstat(f.fileno()).st_ino, os.getppid()
    # /proc/locks:编号: FLOCK ADVISORY WRITE 进程号 设备:节点 …;只认独占的
    own = {int(x[4]) for x in (ln.split() for ln in open("/proc/locks")) if x[1] == "FLOCK" and x[3] == "WRITE" and x[5].rsplit(":", 1)[1] == str(node)}
    while p > 1:
        if p in own:
            return f
        p = int(open(f"/proc/{p}/stat").read().rsplit(")", 1)[1].split()[1])
    print(f"作废:{LOCK} 被别人占着(进程 {sorted(own) or '共享锁'}),不跑", flush=True)
    sys.exit(3)
