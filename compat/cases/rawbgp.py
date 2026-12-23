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
import re
import socket
import struct
import sys
import time

NAMES = {1: "OPEN", 2: "UPDATE", 3: "NOTIFICATION", 4: "KEEPALIVE", 5: "REFRESH"}


def nets(x):
    out, i = [], 0
    while i < len(x):
        n = 1 + (x[i] + 7) // 8
        out.append(x[i:i + n].hex())
        i += n
    return ",".join(sorted(out)) or "-"


def update(b):
    """属性逐字节给出;各处的前缀列表排序后给出:同一个报文里前缀的先后没有意义。"""
    w = struct.unpack("!H", b[:2])[0]
    a = struct.unpack("!H", b[2 + w:4 + w])[0]
    attrs, x, fam = [], b[4 + w:4 + w + a], "v4"
    while len(x) >= 3:
        h = 4 if x[0] & 0x10 else 3
        n = struct.unpack("!H", x[2:4])[0] if h == 4 else x[2]
        v = x[h:h + n]
        k = {14: 5 + v[3] if n > 4 else 0, 15: 3}.get(x[1], 0) if v[:3] == b"\0\2\1" else 0
        if k:
            fam = "v6"
        attrs.append(x[:h].hex() + (v[:k].hex() + "[" + nets(v[k:]) + "]" if k else v.hex()))
        x = x[h + n:]
    return f"{fam} 撤销 {nets(b[2:2 + w])} 属性 {' '.join(attrs) or '-'} 前缀 {nets(b[4 + w + a:])}"


EOR = {"v4": "收 UPDATE v4 撤销 - 属性 - 前缀 -", "v6": "收 UPDATE v6 撤销 - 属性 800f03000201[-] 前缀 -"}


PLAIN = re.compile(r"(收 UPDATE v4 撤销 - 属性 \S.* 前缀 )(\S+)$")


def merged(rows):
    """属性相同的几条 v4 宣告合成一条:一批前缀装进几个报文取决于时机,不作要求。同一前缀重复发的照样留着两份。"""
    out, by = [], {}
    for y in rows:
        m = PLAIN.match(y)
        if m and m[2] != "-":
            by.setdefault(m[1], []).extend(m[2].split(","))
        else:
            out.append(y)
    return sorted(out + [k + ",".join(sorted(v)) for k, v in by.items()])


def tidy(text):
    """连着的几个 UPDATE:两个地址族分开列,族内排序,同属性的前缀合并;只另记 End-of-RIB 是不是该族的最后一个。"""
    out, run = [], []
    for x in text.split("\n") + [None]:
        if x is not None and x.startswith("收 UPDATE"):
            run.append(x)
            continue
        for f, e in EOR.items():
            mine = [y for y in run if y.startswith(f"收 UPDATE {f} ")]
            out += merged(y for y in mine if y != e)
            if e in mine:
                out.append(f"{f} End-of-RIB {mine.count(e)} 个,在最后:{mine[-1] == e}")
        out += [x] if x is not None else []
        run = []
    return "\n".join(out)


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
    told = False  # 对方已经发过 NOTIFICATION

    def cut(how):
        # 发完 NOTIFICATION 就关连接,收缓冲里还有没读的内容时内核回 RST,否则是 EOF:只取决于我方后一个报文到得早晚,
        # 两种实现都是这样关的。没收到 NOTIFICATION 就断的,怎么断的照记
        note("断开(在 NOTIFICATION 之后)" if told else f"断开 {how}")

    def recv(secs):
        nonlocal buf, told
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
                note(f"收 {NAMES.get(t, t)} {update(b) if t == 2 else b.hex()}")
                if t == 3:
                    told = True
                    return
            s.settimeout(max(0.01, end - time.monotonic()))
            try:
                d = s.recv(65536)
            except socket.timeout:
                break
            except OSError as e:
                cut(type(e).__name__)
                return
            if not d:
                cut("EOF")
                return
            buf += d

    for st in steps:
        op, a = st[0], st[1:]
        try:
            if op in ("connect", "listen"):
                buf, told = b"", False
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
