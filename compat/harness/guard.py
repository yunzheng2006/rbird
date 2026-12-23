#!/usr/bin/env python3
"""会动网卡、路由、防火墙,或抢 CPU 与内存的脚本,动手之前必须先过这里。默认拒绝。

- `need_lab()`:这台机器是专用的实验机。认标记文件 /etc/rbird-lab(由管理实验机的人用 root 建),别处一律拒绝;
  主网络命名空间里有路由守护进程在跑也拒绝。命名空间隔离不了内核改路由用的锁,在用着的机器上跑会拖断它的会话。
- `need_isolated()`:另外要求当前网络命名空间不是 1 号进程的那个。
- `isolate()`:还在主网络命名空间里就先换进一个新的,再核对。在当前命名空间里直接建网卡的脚本用它。

命令行:guard.py --check 只检查;guard.py 命令 参数…  换进新的命名空间再执行。
"""
import os
import stat
import sys

MARK = "/etc/rbird-lab"
DAEMONS = ("bird", "rbird", "gobgpd", "zebra", "bgpd", "ospfd", "ospf6d")


class Refused(Exception):
    pass


def _netns(pid):
    try:
        s = os.stat(f"/proc/{pid}/ns/net")
    except OSError as e:
        raise Refused(f"拒绝:读不到进程 {pid} 的网络命名空间({e.strerror}),无法确认隔离") from None
    return s.st_dev, s.st_ino


def need_lab():
    try:
        s = os.lstat(MARK)
    except OSError:
        raise Refused(f"拒绝:没有 {MARK},这不是专用的实验机") from None
    if not stat.S_ISREG(s.st_mode) or s.st_uid != 0 or s.st_mode & 0o022:
        raise Refused(f"拒绝:{MARK} 应是属主为 root、别人不可写的普通文件")
    if os.geteuid() != 0:
        raise Refused("拒绝:要用 root 运行")
    host = _netns(1)
    for p in os.listdir("/proc"):
        if not p.isdigit():
            continue
        try:
            with open(f"/proc/{p}/comm") as f:
                comm = f.read().strip()
            s = os.stat(f"/proc/{p}/ns/net")
        except OSError:
            continue  # 进程刚退出
        if comm in DAEMONS and (s.st_dev, s.st_ino) == host:
            raise Refused(f"拒绝:本机主网络命名空间里有路由守护进程({comm},进程 {p})")


def need_isolated():
    need_lab()
    if _netns("self") == _netns(1):
        raise Refused("拒绝:当前是主网络命名空间,改动会落到真机上")


def isolate():
    need_lab()
    if _netns("self") == _netns(1):
        os.unshare(os.CLONE_NEWNET)
    need_isolated()


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["--check"]:
            need_isolated()
        elif sys.argv[1:]:
            isolate()
            os.execvp(sys.argv[1], sys.argv[1:])
        else:
            sys.exit(__doc__)
    except Refused as e:
        sys.exit(str(e))
