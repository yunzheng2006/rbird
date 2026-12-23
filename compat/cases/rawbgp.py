"""用例用的最小 BGP 对端:直接收发原始报文,看被测方发出的每个字节、送它出错的报文。

在节点里跑:python3 rawbgp.py 本地地址 对端地址 剧本文件 输出文件
剧本是 JSON 列表,逐步执行;每步 [动作, 参数…]:
  connect / listen      建立 TCP
  open 十六进制能力     发 OPEN(AS、router id、保持时间见剧本头 {"as":…,"id":…,"hold":…})
  send 十六进制         原样发
  ka                    发 KEEPALIVE
  recv 秒               收这么久(或收到 NOTIFICATION / 断开为止),每个报文记一行
  wait 秒               什么都不做(收到的留着)
  close / reset         关连接 / 发 RST
"""
import json
import socket
import struct
import sys
import time

NAMES = {1: "OPEN", 2: "UPDATE", 3: "NOTIFICATION", 4: "KEEPALIVE", 5: "REFRESH"}


def msg(t, b=b""):
    return b"\xff" * 16 + struct.pack("!HB", 19 + len(b), t) + b


def main():
    local, peer, script, out = sys.argv[1:5]
    with open(script) as f:
        steps = json.load(f)
    head = steps.pop(0)
    fam = socket.AF_INET6 if ":" in local else socket.AF_INET
    s, buf = None, b""
    log = open(out, "a", buffering=1)
    note = lambda x: log.write(x + "\n")

    def recv(secs):
        nonlocal buf
        end, kas = time.monotonic() + secs, 0
        while time.monotonic() < end:
            while len(buf) >= 19:
                n, t = struct.unpack("!HB", buf[16:19])
                if len(buf) < n:
                    break
                b, buf = buf[19:n], buf[n:]
                if t == 4:
                    kas += 1
                    if kas == 1:
                        note("收 KEEPALIVE")
                    continue
                note(f"收 {NAMES.get(t, t)} {b.hex()}")
                if t == 3:
                    return
            s.settimeout(max(0.01, end - time.monotonic()))
            try:
                d = s.recv(65536)
            except socket.timeout:
                break
            except OSError as e:
                note(f"断开 {type(e).__name__}")
                return
            if not d:
                note("断开 EOF")
                return
            buf += d

    for st in steps:
        op, a = st[0], st[1:]
        try:
            if op in ("connect", "listen"):
                buf = b""
                if op == "connect":
                    end = time.monotonic() + 15
                    while True:
                        s = socket.socket(fam)
                        s.bind((local, 0))
                        try:
                            s.connect((peer, 179))
                            break
                        except OSError:
                            s.close()
                            if time.monotonic() > end:
                                raise
                            time.sleep(0.2)
                else:
                    ls = socket.create_server((local, 179), family=fam)
                    ls.settimeout(20)
                    s = ls.accept()[0]
                    ls.close()
                note("连上")
            elif op == "open":
                caps = bytes.fromhex(a[0])
                b = struct.pack("!BHH", head.get("ver", 4), min(head["as"], 23456) if head["as"] > 65535 else head["as"], head.get("hold", 90)) + socket.inet_aton(head["id"])
                b += bytes([len(caps) + 2, 2, len(caps)]) + caps if caps else b"\0"
                s.sendall(msg(1, b))
            elif op == "send":
                s.sendall(bytes.fromhex(a[0]))
            elif op == "ka":
                s.sendall(msg(4))
            elif op == "recv":
                recv(a[0])
            elif op == "wait":
                time.sleep(a[0])
            elif op == "close":
                s.close()
            elif op == "reset":
                s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                s.close()
            elif op == "mark":
                note(f"== {a[0]}")
        except OSError as e:
            note(f"{op} 出错 {type(e).__name__}")
    note("完")


if __name__ == "__main__":
    main()
