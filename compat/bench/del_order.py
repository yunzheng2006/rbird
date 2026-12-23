#!/usr/bin/env python3
"""删内核 IPv4 路由的次序对耗时的影响:同一批路由,按不同次序各删一遍。

  unshare -n python3 compat/bench/del_order.py [条数] [次序,…]
次序:asc 从小到大  desc 从大到小  rand 打乱  block 每 1024 条一块、块间打乱  hash16 十六路轮流、各路从小到大
只在实验虚拟机里、独立网络命名空间里跑。输出每种的用时、CPU、旁观者改自己的路由要等多久(毫秒)。
"""
import json, os, random, socket, struct, subprocess, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import full


def msg(ty, flags, i):
    plen = 24 + (0, 0, 0, 0, 0, 0, 1, 2)[(i * 0x9E3779B97F4A7C15 >> 40) % 8]
    b = struct.pack("8BI", socket.AF_INET, plen, 0, 0, 0, 12, 0, 1, 0)
    b += struct.pack("HHI", 8, 15, 100) + struct.pack("!HH", 0x800, 0x100) + struct.pack("!I", 0xF0000000 | i << 8)
    if ty == 24:
        b += struct.pack("HH4B", 8, 5, 198, 51, 100, 1)
    b += struct.pack("HHI", 8, 6, 2000)
    return struct.pack("IHHII", 16 + len(b), ty, flags, 0, 0) + b


def run(sock, msgs, probe):
    probe.take()
    t, c = time.time(), time.process_time()
    slow = 0
    for k in range(0, len(msgs), 256):
        t1 = time.time()
        sock.send(b"".join(msgs[k:k + 256]))
        slow = max(slow, time.time() - t1)
    # 出错的会回应答;一条都不该有
    try:
        e = struct.unpack_from("i", sock.recv(65536, socket.MSG_DONTWAIT), 16)[0]
        sys.exit(f"内核拒绝:{e}")
    except BlockingIOError:
        pass
    return {"s": round(time.time() - t, 2), "cpu": round(time.process_time() - c, 2),
            "us": round((time.time() - t) * 1e6 / len(msgs), 1), "batch_max_ms": round(slow * 1000, 1), "wait_ms": probe.take()}


def main():
    full.guard()
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 1000000
    orders = (sys.argv[2] if len(sys.argv) > 2 else "rand,desc,block,hash16,asc").split(",")
    full.sh("ip link set lo up; ip link add d0 type dummy; ip link set d0 up; ip addr add 198.51.100.254/24 dev d0")
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1 << 21)
    s.bind((0, 0))
    probe = full.Probe()
    rnd = random.Random(1)
    ids = list(range(n))
    for o in orders:
        run(s, [msg(24, 0x401, i) for i in ids], probe)
        assert full.kernel()[0] == n, full.kernel()
        if o == "asc":
            v = ids
        elif o == "desc":
            v = ids[::-1]
        elif o == "rand":
            v = ids[:]
            rnd.shuffle(v)
        elif o == "block":
            b = [ids[k:k + 1024] for k in range(0, n, 1024)]
            rnd.shuffle(b)
            v = [i for x in b for i in x]
        else:  # 按哈希分到 16 个分片,各片从小到大,轮流取
            p = [[] for _ in range(16)]
            for i in ids:
                p[(i * 0x9E3779B1 >> 16) % 16].append(i)
            v = [p[k][j] for j in range(max(map(len, p))) for k in range(16) if j < len(p[k])]
        r = run(s, [msg(25, 1, i) for i in v], probe)
        assert full.kernel()[0] == 0, full.kernel()
        print(json.dumps({"order": o, "n": n, **r}), flush=True)


main()
