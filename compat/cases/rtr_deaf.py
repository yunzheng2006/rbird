"""会装聋的 RTR 缓存服务器(版本 0),只为用例 rpki/deaf。

python3 rtr_deaf.py 端口 目录 几圈
连上后照常给一份数据(一条 ROA)。目录里出现 `deaf` 就不再收,连发这么多圈空刷新(Cache Reset、Cache Response、
End of Data),最后停在 Cache Reset:对方得再问一次才有数据。发完写 `sent`。出现 `hear` 再开始收:
收到的查询写进 `heard`(每行:类型 长度 序号),回最后一个,给新的数据(两条 ROA)。
"""
import os
import socket
import struct
import sys
import time

PORT, DIR, LAPS = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])
SESSION = 77
pdu = lambda t, f, body=b"": struct.pack("!BBHI", 0, t, f, 8 + len(body)) + body
RESET, START = pdu(8, 0), pdu(3, SESSION)


def full(serial, nets):
    v = b"".join(pdu(4, 0, bytes([1, 24, 24, 0]) + socket.inet_aton(n) + struct.pack("!I", 64501)) for n in nets)
    return START + v + end(serial)


def end(serial):
    return pdu(7, SESSION, struct.pack("!I", serial))


def wait(name):
    while not os.path.exists(f"{DIR}/{name}"):
        time.sleep(0.02)


def put(name, text=""):
    with open(f"{DIR}/{name}.new", "w") as f:
        f.write(text)
    os.rename(f"{DIR}/{name}.new", f"{DIR}/{name}")


s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
# 收得少,对方没发出去的很快就堆在它自己那边
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
s.bind(("", PORT))
s.listen()
c = s.accept()[0]
c.recv(8, socket.MSG_WAITALL)
c.sendall(full(1, ["198.51.100.0"]))
wait("deaf")
lap = RESET + START + end(1)
for _ in range(LAPS // 100):
    c.sendall(lap * 100)
c.sendall(RESET)
put("sent")
wait("hear")
c.settimeout(1)
b = b""
try:
    while x := c.recv(65536):
        b += x
except TimeoutError:
    pass
seen = []
while len(b) >= 8:
    _, t, _, n = struct.unpack("!BBHI", b[:8])
    if not 8 <= n <= 12 or len(b) < n:
        break
    seen.append(f"{t} {n} {struct.unpack('!I', b[8:12])[0] if n == 12 else '-'}")
    b = b[n:]
put("heard", "\n".join(seen + ([f"坏的 {b[:16].hex()}"] if b else [])))
c.sendall(full(2, ["198.51.100.0", "198.51.101.0"]))
c.settimeout(None)
while c.recv(4096):
    pass
