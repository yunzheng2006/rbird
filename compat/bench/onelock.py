"""整机实测的自查:必须由 `flock "$LAB_LOCK" 本脚本` 这样起,否则拒绝启动(退出码 3)。锁文件由环境变量 LAB_LOCK 给,不设也拒绝。

锁空着也不自己去拿:要的是投的人排过队。拿着别的锁、只拿共享锁、锁在别人手里,一律拒绝。
"""
import os
import sys

LOCK = os.environ.get("LAB_LOCK", "")


def held(path):
    """本进程的上级里,有没有独占着这把锁的。"""
    node, p = os.stat(path).st_ino, os.getppid()
    # /proc/locks:编号: FLOCK ADVISORY WRITE 进程号 设备:节点 …;WRITE 是独占,排队等着的行里多一个 ->
    own = {int(x[4]) for x in (ln.split() for ln in open("/proc/locks")) if x[1] == "FLOCK" and x[3] == "WRITE" and x[5].rsplit(":", 1)[1] == str(node)}
    while p > 1:
        if p in own:
            return True
        p = int(open(f"/proc/{p}/stat").read().rsplit(")", 1)[1].split()[1])
    return False


def need():
    if not os.path.isfile(LOCK):
        print("拒绝启动:环境变量 LAB_LOCK 要写成整机锁文件的路径", flush=True)
        sys.exit(3)
    if not held(LOCK):
        print(f"拒绝启动:没有独占 {LOCK}。用 flock {LOCK} 来起", flush=True)
        sys.exit(3)
