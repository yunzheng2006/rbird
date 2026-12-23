"""BMP 监控站:收下来原样写进文件。station.py 地址 端口 文件前缀;每条连接一个文件。文件 前缀.hold 在时不收(但不断开)。"""
import os
import socket
import sys
import time

s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((sys.argv[1], int(sys.argv[2])))
s.listen(1)
n = 0
while True:
    c, _ = s.accept()
    n += 1
    c.settimeout(0.2)
    with open(f"{sys.argv[3]}.{n}", "wb") as f:
        while True:
            if os.path.exists(sys.argv[3] + ".drop"):
                os.unlink(sys.argv[3] + ".drop")
                break
            if os.path.exists(sys.argv[3] + ".hold"):
                time.sleep(0.1)
                continue
            try:
                d = c.recv(65536)
            except TimeoutError:
                continue
            except OSError:
                break
            if not d:
                break
            f.write(d)
            f.flush()
    c.close()
