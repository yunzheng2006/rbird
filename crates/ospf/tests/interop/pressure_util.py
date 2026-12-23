"""过载脚本共用:抢 CPU、抢内存的程序,读本 cgroup 的数。"""

BURN = "while True: pass"
EAT = """
import sys, time
b = bytearray(int(sys.argv[1]) << 20)
while True:
    for i in range(0, len(b), 4096):
        b[i] = (b[i] + 1) & 255
        # 换页走宿主机的磁盘,限在每秒 25 MiB 以内
        if i & 0xff000 == 0:
            time.sleep(0.04)
"""


def cg(f):
    p = "/sys/fs/cgroup" + open("/proc/self/cgroup").read().split(":")[-1].strip() + "/" + f
    try:
        return open(p).read().strip()
    except OSError as e:
        return str(e)
