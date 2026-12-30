"""rtr_gone.py gone|other,只为用例:8282 上头一条连接读完查询就用 RST 断开,一个字节不回。
gone:随后整个退出,端口没人听;other:之后的连接都转给本机 8283 上那台好的(像一个地址后面换了一台)。"""
import socket, struct, sys, threading
s = socket.create_server(("", 8282))
c, _ = s.accept()
b = b""
while len(b) < 8:
    b += c.recv(8 - len(b))
if sys.argv[1] == "gone":
    s.close()
c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
c.close()
if sys.argv[1] == "gone":
    sys.exit()


def pipe(a, z):
    try:
        while x := a.recv(65536):
            z.sendall(x)
    except OSError:
        pass
    for q in (a, z):
        try:
            q.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


while True:
    c, _ = s.accept()
    z = socket.create_connection(("127.0.0.1", 8283))
    for p in ((c, z), (z, c)):
        threading.Thread(target=pipe, args=p, daemon=True).start()
