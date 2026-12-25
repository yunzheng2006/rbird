#!/usr/bin/env python3
"""【不要配真实全表用】起源是编的,会把上游 v4 几乎全部判成无效。压力实测改用 rtr_static.py。

生成合成 ROA 数据库(供 rtr_server.py 使用)。

  gen_roa.py <输出文件> [选项]
    --roa4 809629        roa4 条数
    --roa6 243146        roa6 条数
    --seed 42            随机种子

前缀长度分布近似公开全球 ROA 情况:
  v4: 70% /24, 20% /17-23, 5% /13-16, 5% /8-12 和 /25-28
  v6: 35% /48, 35% /33-47, 20% /29-32, 10% /20-28 和 /49-64

ASN 范围:1-400000(混合 2 字节和 4 字节)。
max_length: 80% 等于 prefix_length,20% 比 prefix_length 大 1-4。

输出格式:{"serial": 1, "roas": [["198.51.100.0/24", 24, 64501], ...]}
"""
import argparse
import ipaddress
import json
import os
import random
import struct
import sys

p = argparse.ArgumentParser()
p.add_argument("output", help="输出 JSON 文件路径")
p.add_argument("--roa4", type=int, default=809629)
p.add_argument("--roa6", type=int, default=243146)
p.add_argument("--seed", type=int, default=42)
A = p.parse_args()

rng = random.Random(A.seed)

# --- v4 前缀长度分布 ---
V4_DIST = []
for plen, weight in [(8, 1), (9, 1), (10, 1), (11, 1), (12, 1),
                      (13, 2), (14, 2), (15, 3), (16, 3),
                      (17, 3), (18, 4), (19, 5), (20, 5), (21, 6), (22, 8), (23, 9),
                      (24, 70),
                      (25, 2), (26, 1), (27, 1), (28, 1)]:
    V4_DIST.extend([plen] * weight)

# --- v6 前缀长度分布 ---
V6_DIST = []
for plen, weight in [(20, 1), (22, 1), (24, 2), (26, 2), (28, 4),
                      (29, 5), (30, 5), (32, 10),
                      (33, 3), (36, 5), (40, 8), (44, 10), (46, 9),
                      (48, 35),
                      (52, 3), (56, 1), (64, 1)]:
    V6_DIST.extend([plen] * weight)


def gen_v4(count):
    roas = []
    seen = set()
    while len(roas) < count:
        plen = rng.choice(V4_DIST)
        # 随机 v4 地址(跳过 0/8、10/8、127/8、224/4)
        first = rng.randint(1, 223)
        if first in (10, 127):
            continue
        addr = (first << 24) | rng.randint(0, (1 << 24) - 1)
        # 对齐到前缀边界
        mask = (0xFFFFFFFF << (32 - plen)) & 0xFFFFFFFF
        addr &= mask
        key = (addr, plen)
        if key in seen:
            continue
        seen.add(key)
        # max_length
        maxl = plen + (rng.choice([0, 0, 0, 0, 1, 2, 3, 4]) if plen < 28 else 0)
        maxl = min(maxl, 32)
        asn = rng.randint(1, 400000)
        pfx = f"{(addr >> 24) & 0xff}.{(addr >> 16) & 0xff}.{(addr >> 8) & 0xff}.{addr & 0xff}/{plen}"
        roas.append([pfx, maxl, asn])
    return roas


def gen_v6(count):
    roas = []
    seen = set()
    while len(roas) < count:
        plen = rng.choice(V6_DIST)
        # 随机 v6 地址(2000::/3 全球单播)
        hi = rng.randint(0x2000, 0x3FFF)
        words = [hi] + [rng.randint(0, 0xFFFF) for _ in range(7)]
        addr = 0
        for w in words:
            addr = (addr << 16) | w
        # 对齐到前缀边界
        mask = ((1 << 128) - 1) ^ ((1 << (128 - plen)) - 1)
        addr &= mask
        key = (addr, plen)
        if key in seen:
            continue
        seen.add(key)
        maxl = plen + (rng.choice([0, 0, 0, 0, 1, 2, 4, 8]) if plen < 120 else 0)
        maxl = min(maxl, 128)
        asn = rng.randint(1, 400000)
        pfx = str(ipaddress.IPv6Address(addr)) + f"/{plen}"
        roas.append([pfx, maxl, asn])
    return roas


print(f"生成 {A.roa4} 条 roa4...", flush=True)
roas = gen_v4(A.roa4)
print(f"生成 {A.roa6} 条 roa6...", flush=True)
roas.extend(gen_v6(A.roa6))
print(f"总计 {len(roas)} 条,写入 {A.output}...", flush=True)

db = {"serial": 1, "roas": roas}
with open(A.output + ".tmp", "w") as f:
    json.dump(db, f)
os.rename(A.output + ".tmp", A.output)
print(f"完成,文件大小 {os.path.getsize(A.output) / 1e6:.1f} MB", flush=True)
