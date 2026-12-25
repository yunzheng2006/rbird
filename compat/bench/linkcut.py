#!/usr/bin/env python3
"""linkcut.py 接口名:标准输入来一行就把这个接口关掉,回一行单调时刻(关之前取的)。

先起好等着:命名空间和解释器的启动时间不算进延迟。
"""
import fcntl
import socket
import struct
import sys
import time

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
name = sys.argv[1].encode()
flags = struct.unpack("16sH", fcntl.ioctl(s, 0x8913, struct.pack("16sH14x", name, 0))[:18])[1]
req = struct.pack("16sH14x", name, flags & ~1)
print("ready", flush=True)
sys.stdin.readline()
t0 = time.monotonic()
fcntl.ioctl(s, 0x8914, req)
print(t0, flush=True)
