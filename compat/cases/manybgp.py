"""一个进程扮演许多个 BGP 对端:按剧本分步发报文,由用例控制走到第几步。

manybgp.py 我方地址(被测) 剧本 状态文件
剧本(JSON):{"peers": [{"addr", "as", "id", "caps"}…], "steps": [{"对端序号": [十六进制报文…] 或 "close"}…]}
往 状态文件 + ".go" 写数字 n:走完第 n 步为止;状态文件写 {"up": 已建立几条, "done": 走完几步, "down": [断过的]}。
"""
import json
import os
import select
import socket
import struct
import sys
import time

DUT, PLAY, STATE = sys.argv[1:4]


def msg(t, b=b""):
    return b"\xff" * 16 + struct.pack("!HB", 19 + len(b), t) + b


def main():
    play = json.load(open(PLAY))
    ps = []
    for p in play["peers"]:
        s = socket.create_connection((DUT, 179), timeout=20, source_address=(p["addr"], 0))
        caps = bytes.fromhex(p["caps"])
        s.sendall(msg(1, struct.pack("!BHH", 4, p["as"], 0) + socket.inet_aton(p["id"]) + bytes([len(caps) + 2, 2, len(caps)]) + caps))
        ps.append({"s": s, "rx": b"", "up": False, "gone": False})
    done, down = 0, []
    while True:
        for i in select.select([p["s"] for p in ps if not p["gone"]], [], [], 0.05)[0]:
            p = next(x for x in ps if x["s"] is i)
            try:
                b = i.recv(1 << 16)
            except OSError:
                b = b""
            if not b:
                p["gone"] = True
                down.append(ps.index(p))
                continue
            p["rx"] += b
            while len(p["rx"]) >= 19:
                n, t = struct.unpack("!HB", p["rx"][16:19])
                if len(p["rx"]) < n:
                    break
                if t == 1:
                    i.sendall(msg(4))
                if t == 4:
                    p["up"] = True
                if t == 3:
                    down.append([ps.index(p), p["rx"][19:n].hex()])
                p["rx"] = p["rx"][n:]
        try:
            go = int(open(STATE + ".go").read() or 0)
        except (OSError, ValueError):
            go = 0
        while done < min(go, len(play["steps"])):
            for k, m in play["steps"][done].items():
                p = ps[int(k)]
                if m == "close":
                    p["s"].close()
                    p["gone"] = True
                elif not p["gone"]:
                    p["s"].settimeout(30)
                    p["s"].sendall(b"".join(map(bytes.fromhex, m)))
            done += 1
        with open(STATE + ".new", "w") as f:
            json.dump({"up": sum(p["up"] for p in ps), "done": done, "down": down}, f)
        os.rename(STATE + ".new", STATE)
        time.sleep(0.02)


main()
