#!/usr/bin/env python3
"""轻量 BGP 发端:宣告→等指令→发 WITHDRAW UPDATE→记时刻。

用于 OVL-002 撤销延迟测试。不经过 Bird;直接构造 BGP 报文,
精确记录 WITHDRAW UPDATE 发出时刻(veth 传输延迟可忽略)。

  marker_peer.py LOCAL_ADDR LOCAL_AS REMOTE_ADDR STATE_FILE [选项]
    --gen-base ADDR     起始前缀地址(如 198.51.100.0)
    --gen-len N         前缀长度(如 24)
    --gen-count N       前缀数量(如 1)
    --gen-step N        地址步进(字节,默认按前缀长度计)

协议(通过 STATE_FILE 和 STATE_FILE.cmd 交互):
  1. 建立 BGP 会话,宣告路由
  2. 写 {"phase":"announced","count":N} 到 STATE_FILE
  3. 轮询 STATE_FILE.cmd,见 "withdraw" 就发 WITHDRAW UPDATE
  4. 写 {"phase":"withdrawn","t0":monotonic_time} 到 STATE_FILE
  5. 见 "quit" 或被杀时退出
"""
import json
import os
import select
import socket
import struct
import sys
import time

# --- 参数 ---
import argparse
p = argparse.ArgumentParser()
p.add_argument("local_addr")
p.add_argument("local_as", type=int)
p.add_argument("remote_addr")
p.add_argument("state_file")
p.add_argument("--gen-base", required=True, help="起始前缀地址")
p.add_argument("--gen-len", type=int, required=True, help="前缀长度")
p.add_argument("--gen-count", type=int, required=True, help="前缀数量")
p.add_argument("--gen-step", type=int, default=0, help="地址步进(字节)")
p.add_argument("--next-hop", help="宣告里写的下一跳,默认是自己的地址")
A = p.parse_args()

if A.gen_step == 0:
    A.gen_step = 1 << (32 - A.gen_len)


def save(d):
    with open(A.state_file + ".new", "w") as f:
        json.dump(d, f)
    os.rename(A.state_file + ".new", A.state_file)


def bgp_msg(t, payload=b""):
    return b"\xff" * 16 + struct.pack("!HB", 19 + len(payload), t) + payload


# --- 生成前缀 NLRI ---
base_int = struct.unpack("!I", socket.inet_aton(A.gen_base))[0]
plen = A.gen_len
n_bytes = (plen + 7) // 8

PREFIXES = []
for i in range(A.gen_count):
    addr = base_int + i * A.gen_step
    PREFIXES.append(bytes([plen]) + struct.pack("!I", addr)[:n_bytes])

# --- 属性 ---
origin = b"\x40\x01\x01\x00"
as_path = b"\x40\x02\x06\x02\x01" + struct.pack("!I", A.local_as)
next_hop = b"\x40\x03\x04" + socket.inet_aton(A.next_hop or A.local_addr)
ATTRS = origin + as_path + next_hop


def build_announce_msgs():
    """构造 ANNOUNCE UPDATE 报文列表。"""
    msgs = []
    buf = b""
    for pfx in PREFIXES:
        buf += pfx
        if len(buf) >= 3000:
            msgs.append(bgp_msg(2, struct.pack("!HH", 0, len(ATTRS)) + ATTRS + buf))
            buf = b""
    if buf:
        msgs.append(bgp_msg(2, struct.pack("!HH", 0, len(ATTRS)) + ATTRS + buf))
    return msgs


def build_withdraw_msgs():
    """构造 WITHDRAW UPDATE 报文列表。"""
    msgs = []
    buf = b""
    for pfx in PREFIXES:
        buf += pfx
        if len(buf) >= 3000:
            msgs.append(bgp_msg(2, struct.pack("!H", len(buf)) + buf + b"\x00\x00"))
            buf = b""
    if buf:
        msgs.append(bgp_msg(2, struct.pack("!H", len(buf)) + buf + b"\x00\x00"))
    return msgs


save({"phase": "connecting"})

# --- 建 TCP 连接 ---
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.settimeout(60)
s.bind((A.local_addr, 0))
s.connect((A.remote_addr, 179))

# --- BGP OPEN ---
caps = b"\x01\x04\x00\x01\x00\x01"
caps += b"\x41\x04" + struct.pack("!I", A.local_as)
my_as = A.local_as if A.local_as < 65536 else 23456
open_payload = struct.pack("!BHH", 4, my_as, 90)
open_payload += socket.inet_aton(A.local_addr)
open_payload += bytes([len(caps) + 2, 2, len(caps)]) + caps
s.sendall(bgp_msg(1, open_payload))

# --- 等 OPEN + KEEPALIVE ---
rx = b""
got_open = got_ka = False
while not (got_open and got_ka):
    rx += s.recv(4096)
    while len(rx) >= 19:
        ln, t = struct.unpack("!HB", rx[16:19])
        if len(rx) < ln:
            break
        rx = rx[ln:]
        if t == 1:
            got_open = True
            s.sendall(bgp_msg(4))
        elif t == 4:
            got_ka = True
        elif t == 3:
            save({"phase": "error", "reason": "notification_during_open"})
            sys.exit(1)

# --- 宣告路由 ---
for msg in build_announce_msgs():
    s.sendall(msg)
save({"phase": "announced", "count": len(PREFIXES)})

# --- 主循环 ---
s.setblocking(False)
last_ka = time.monotonic()
withdraw_msgs = build_withdraw_msgs()

while True:
    now = time.monotonic()

    try:
        with open(A.state_file + ".cmd") as f:
            cmd = f.read().strip()
    except FileNotFoundError:
        cmd = ""

    if cmd == "withdraw":
        s.setblocking(True)
        t0 = time.monotonic()
        for msg in withdraw_msgs:
            s.sendall(msg)
        s.setblocking(False)
        save({"phase": "withdrawn", "t0": t0, "count": len(PREFIXES)})
        with open(A.state_file + ".cmd", "w") as f:
            f.write("done")

    if cmd == "quit":
        try:
            s.sendall(bgp_msg(3, b"\x06\x04"))
        except Exception:
            pass
        break

    # Keepalive
    if now - last_ka > 3:  # 被测的 hold 可能只有 10 秒
        try:
            s.sendall(bgp_msg(4))
        except Exception:
            break
        last_ka = now

    # 排空接收缓冲区
    try:
        r, _, _ = select.select([s], [], [], 0.1)
        if r:
            data = s.recv(65536)
            if not data:
                break
    except Exception:
        break

s.close()
