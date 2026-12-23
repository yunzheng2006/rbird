#!/usr/bin/env python3
"""往一个 BGP 对端灌坏报文。inject.py <本地地址> <对端> <种子> <结果文件> <放行文件>

同一个种子对谁都发一样的字节。种子 0–5:许多条"单个属性有毛病"的 UPDATE,会话应当不断。
6 起:最后再发一条会断会话的,把对端回的 NOTIFICATION 写进结果文件。
"""
import os, random, socket, struct, sys, time

local, peer, seed, out, go = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5]
R = random.Random(seed)


def msg(t, b): return b'\xff' * 16 + struct.pack('>HB', 19 + len(b), t) + b
def cap(c, d=b''): return bytes([c, len(d)]) + d


def attr(f, t, d, ext=False):
    if ext or len(d) > 255: return struct.pack('>BBH', f | 16, t, len(d)) + d
    return bytes([f, t, len(d)]) + d


def path(*a): return b''.join(bytes([t, len(l)]) + b''.join(struct.pack('>I', x) for x in l) for t, l in a)


rb = lambda n: bytes(R.randrange(256) for _ in range(n))
GOOD = {
    1: (0x40, lambda: bytes([R.randrange(3)])),
    2: (0x40, lambda: path((2, [64496] + [R.choice([64511, 65551]) for _ in range(R.randrange(4))]), *([(1, [64499, 64498])] if R.random() < .3 else []))),
    3: (0x40, lambda: socket.inet_aton(R.choice(['192.0.2.10', '192.0.2.10', '192.0.2.77']))),
    4: (0x80, lambda: rb(4)), 5: (0x40, lambda: rb(4)), 6: (0x40, lambda: b''),
    7: (0xc0, lambda: struct.pack('>I', 65551) + bytes([192, 0, 2, 9])),
    8: (0xc0, lambda: rb(4 * R.randrange(1, 5))), 9: (0x80, lambda: rb(4)), 10: (0x80, lambda: rb(8)),
    16: (0xc0, lambda: bytes([R.choice([0, 1, 2, 0x40, 0x43]), R.choice([2, 3, 9])]) + rb(6)),
    17: (0xc0, lambda: path((2, [1, 2, 3]))), 18: (0xc0, lambda: rb(8)),
    26: (0x80, lambda: b'\x01\x00\x0b' + rb(8)),
    32: (0xc0, lambda: rb(12 * R.randrange(1, 3))), 35: (0xc0, lambda: rb(4)),
    99: (0xc0, lambda: rb(5)), 98: (0x80, lambda: rb(3)),
}


def update(i, v6):
    ts = [1, 2] + ([] if v6 else [3]) + [t for t in GOOD if t > 3 and R.random() < .25]
    R.shuffle(ts)
    a = []
    for t in ts:
        f, d = GOOD[t][0], GOOD[t][1]()
        if R.random() < .12:
            k = R.randrange(6)
            if k == 0: f ^= R.choice([0x80, 0x40, 0xc0, 0x20])
            elif k == 1: d = d[:-1]
            elif k == 2: d += b'\x07'
            elif k == 3: d = b''
            elif k == 4 and t == 2: d = path((R.choice([1, 3, 4, 5, 0]), [64496]), (2, []))
            elif k == 5: a.append(attr(f, t, d))     # 重复
        a.append(attr(f, t, d, R.random() < .1))
    if R.random() < .03: a = [x for x in a if x[1] != R.choice([1, 2, 3])]
    if v6:
        n = bytes([48]) + bytes.fromhex('20010db8') + struct.pack('>H', 256 + i)
        nh = R.choice(['2001:db8::a', '2001:db8::a', 'fe80::a', '::', '2001:db8:ffff::1'])
        nh = socket.inet_pton(socket.AF_INET6, nh)
        if R.random() < .3: nh += socket.inet_pton(socket.AF_INET6, R.choice(['fe80::a', '2001:db8::b']))
        a.insert(R.randrange(len(a) + 1), attr(0x80, 14, struct.pack('>HBB', 2, 1, len(nh)) + nh + b'\0' + n))
        n = b''
    else:
        n = b''.join(bytes([24, 10, i >> 8, i & 255]) if k == 0 else bytes([R.choice([25, 32, 27]), 11, i >> 8, i & 255, R.randrange(256)]) for k in range(R.randrange(1, 4)))
    a = b''.join(a)
    if R.random() < .02: a = a[:-1]                    # 属性列表断在半截
    return msg(2, struct.pack('>HH', 0, len(a)) + a + n)


ORG = attr(0x40, 1, b'\0') + attr(0x40, 2, path((2, [64496]))) + attr(0x40, 3, socket.inet_aton('192.0.2.10'))
u = lambda a, n=b'', w=b'': msg(2, struct.pack('>H', len(w)) + w + struct.pack('>H', len(a)) + a + n)
FATAL = [
    u(ORG, b'\x21\x0a\0\0\0\0'),                       # 前缀长度 33
    u(ORG, b'\x18\x0a'),                               # 前缀不全
    msg(2, struct.pack('>HH', 0, 200) + ORG),          # 属性长度超出
    msg(9, b''),                                       # 不认识的报文
    b'\xff' * 16 + b'\x00\x12\x04',                    # 长度 18
    b'\xfe' * 16 + b'\x00\x13\x04',                    # 标记不对
    msg(5, b'\0\1\0\1\0'),                             # ROUTE-REFRESH 多一字节
    u(attr(0x80, 14, b'\0\2\1\x10')),                  # MP_REACH 不全
    msg(1, b'\4' + bytes(9)),                          # 已建立又来 OPEN
    u(ORG + attr(0x80, 14, b'\0\2\1\5' + bytes(6) + b'\x10\x20\1')),  # 下一跳长度 5
]

s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
for _ in range(40):
    try:
        s = socket.create_connection((peer, 179), 3, (local, 0)); break
    except OSError: time.sleep(.25)
caps = cap(1, b'\0\1\0\1') + cap(1, b'\0\2\0\1') + cap(65, struct.pack('>I', 64496)) + cap(2)
s.sendall(msg(1, b'\4' + struct.pack('>HH', 64496, 90) + bytes([10, 0, 0, 10, len(caps) + 2, 2, len(caps)]) + caps) + msg(4, b''))
time.sleep(.5)
b = b''.join(update(i, R.random() < .3) for i in range(400))
if seed >= 6: b += FATAL[(seed - 6) % len(FATAL)]
try: s.sendall(b)
except OSError: pass          # 对端中途断开
s.settimeout(1.5 if seed < 6 else 3)
got, note = b'', 'open'
try:
    while True:
        d = s.recv(4096)
        if not d:
            note = note if note != 'open' else 'closed'; break
        got += d
        while len(got) >= 19 and len(got) >= struct.unpack('>H', got[16:18])[0]:
            n = struct.unpack('>H', got[16:18])[0]
            if got[18] == 3: note = 'notify ' + got[19:n].hex()
            got = got[n:]
except TimeoutError: pass
except ConnectionResetError: note = note if note != 'open' else 'closed'
open(out + '.tmp', 'w').write(note); os.rename(out + '.tmp', out)
for _ in range(100):
    if os.path.exists(go): break
    time.sleep(.1)
