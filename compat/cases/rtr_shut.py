"""rtr_shut.py 端口 记录文件 地址 [另一个地址],只为用例:接受连接、读完一条查询就断开,一个字节不回。

给两个地址时同一刻只有一个听着:断开之前先换到另一个去听,所以刚断开的那个再连就被拒,换下一个又连得上。
每接受一次记一行:时刻、地址、对方问的版本。"""
import socket
import sys
import time

PORT, LOG, IPS = int(sys.argv[1]), sys.argv[2], sys.argv[3:]


def listen(ip):
    s = socket.create_server((ip, PORT))
    s.settimeout(None)
    return s


k = 0
s = listen(IPS[0])
while True:
    c, _ = s.accept()
    b = b""
    while len(b) < 8:
        x = c.recv(8 - len(b))
        if not x:
            break
        b += x
    with open(LOG, "a") as f:
        f.write(f"{time.monotonic():.3f} {IPS[k]} {b[0] if b else '-'}\n")
    if len(IPS) > 1:
        k = 1 - k
        new = listen(IPS[k])
        s.close()
        s = new
    c.close()
