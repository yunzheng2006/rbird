#!/usr/bin/env python3
"""在被测的命名空间里收下全部内核路由通知,停下后逐前缀还原经过。

krtlog.py [--list 文件] [--watch 前缀,前缀…] [--side 表号,表号…] --before v4表 v6表      准备好打印 "ready";标准输入关闭时打印一行 JSON。时刻是单调时钟。除 --side 外只看主表。
  events 通知总数;lost 收丢几次(不为 0 则整场作废)
  touched 动过的前缀数;first / median / last 每个前缀最后一次写入的时刻(三个分位)
  outage 断过的前缀数(撤掉后隔 0.05 秒以上才又写入,或再没写入;更短的记在 brief),outage_from 最早、中位、最晚在何时撤掉,outage_median / outage_max 断了几秒,sample 几个例子
  detour 中途写过别的下一跳(既不是动之前的、也不是最后的)的前缀数;detour_median / detour_max 停留几秒,hops 都写过哪些下一跳各几个前缀
  pulled 动之前就有的前缀里被撤过的有几个,moved 被写成过别的下一跳的有几个(改了没改回来的也算);不看时间差,撤和补挤在同一批里也数得到
  kinds 断过的按(地址族、动之前的下一跳、最后的下一跳)各多少
--list:断过的前缀逐条写出:前缀、何时撤、断几秒、写了几次、动之前与最后的下一跳。
--watch:这几条的每次增删都列在 watch 里:{前缀: [[时刻, 下一跳或"撤"], …]},没动过的是空列表。
--side:这几张表的每次增删全列在 side 里:{表号: {前缀: [[时刻, 下一跳、源地址、metric 或"撤"], …]}},没动过的前缀不出现。不计进上面各数。
动之前的样子由 --before 给:`ip route show table main` 的输出(v4、v6 两份)。
"""
import array
import collections
import json
import os
import re
import select
import socket
import struct
import sys
import time

argv, out = sys.argv[1:], None
if argv[:1] == ["--list"]:
    out, argv = open(argv[1], "w"), argv[2:]
watch = []
if argv[:1] == ["--watch"]:
    watch, argv = [x for x in argv[1].split(",") if x], argv[2:]
side = {}
if argv[:1] == ["--side"]:
    side, argv = {int(x): {} for x in argv[1].split(",")}, argv[2:]
before = {}
for p in argv[1:]:
    for ln in open(p):
        w = ln.split()
        if not w or w[0] == "default":
            continue
        kind = w.pop(0) if w[0] in ("unreachable", "blackhole", "prohibit") else None
        via = re.search(r"\bvia (\S+)", ln)
        a, _, n = w[0].partition("/")
        if not re.match(r"[0-9a-f.:]+$", a):
            continue
        six = ":" in a
        before[socket.inet_pton(socket.AF_INET6 if six else socket.AF_INET, a) + bytes([int(n or (128 if six else 32))])] = kind or (via[1] if via else "直连")
s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
s.setsockopt(socket.SOL_SOCKET, 33, 1 << 30)  # SO_RCVBUFFORCE
s.bind((0, 0x40 | 0x400))  # RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE
s.setblocking(False)
print("ready", flush=True)
raw, at, lost, stop, end = [], array.array("d"), 0, False, 0
while True:
    r = select.select([s, sys.stdin] if not stop else [s], [], [], 0.2)[0]
    if s in r:
        try:
            while True:
                raw.append(s.recv(1 << 18))
                at.append(time.monotonic())
        except BlockingIOError:
            pass
        except OSError:
            lost += 1
    elif stop:
        break
    if sys.stdin in r:
        stop = True

seen, n, hops = {}, 0, collections.Counter()
for t, b in zip(at, raw):
    p = 0
    while p + 16 <= len(b):
        ln, kind = struct.unpack_from("=IH", b, p)
        m, q, p = p, p + 28, p + (ln + 3 & ~3)
        if kind not in (24, 25) or b[m + 16 + 4] not in (254, 252, 0):  # 252:表号写在属性里
            continue
        fam, plen = b[m + 16], b[m + 17]
        dst, gw, table = b"\0" * (4 if fam == 2 else 16), "-", b[m + 20]
        src, prio = "-", 0
        while q + 4 <= m + ln:
            al, ty = struct.unpack_from("=HH", b, q)
            v = b[q + 4:q + al]
            if ty == 1:
                dst = v
            elif ty == 5:
                gw = socket.inet_ntop(fam, v)
            elif ty == 7:
                src = socket.inet_ntop(fam, v)
            elif ty == 6:
                prio = struct.unpack("=I", v)[0]
            elif ty == 15:
                table = struct.unpack("=I", v)[0]
            elif ty == 9 and len(v) > 8:
                g = re.search(b"\x08\x00\x05\x00(....)", v, re.S) if fam == 2 else None
                gw = "多条:" + (socket.inet_ntop(fam, g[1]) if g else "?")
            q += max(4, al + 3 & ~3)
        if table != 254 and table not in side:
            continue
        if gw == "-" and kind == 24:
            gw = {1: "直连", 6: "blackhole", 7: "unreachable", 8: "prohibit"}.get(b[m + 23], str(b[m + 23]))
        if table in side:
            side[table].setdefault(f"{socket.inet_ntop(fam, dst)}/{plen}", []).append([round(t, 3), f"{gw} {src} {prio}" if kind == 24 else "撤"])
            continue
        n += 1
        seen.setdefault(dst + bytes([plen]), []).append((t, gw if kind == 24 else None))
name = lambda k: socket.inet_ntop(socket.AF_INET if len(k) == 5 else socket.AF_INET6, k[:-1]) + f"/{k[-1]}"
wrote, outs, detours, sample, when, kinds = [], [], [], [], [], collections.Counter()
REAL = 0.05  # 撤掉与再写之间隔这么久才算断,更短的是"先撤后写"
stopped, brief = at[-1] if at else 0, 0
pulled, moved = [], []
for k, ev in seen.items():
    if k in before:
        if any(g is None for _, g in ev):
            pulled.append(k)
        if any(g not in (None, before[k]) for _, g in ev):
            moved.append(k)
    cur, gone_at, final = before.get(k), None, next((g for _, g in reversed(ev) if g), None)
    ok = {before.get(k), final}
    gone = away = 0
    since = left = None
    for t, g in ev:
        if since is not None:
            away, since = away + t - since, None
        if g is None:
            gone_at = t if gone_at is None else gone_at
            left = left or t
        else:
            if gone_at is not None:
                gone, gone_at = gone + t - gone_at, None
            if g not in ok:
                hops[g] += 1
                since = t
    if gone_at is not None:
        gone += stopped - gone_at
    brief += 0 < gone < REAL
    if gone >= REAL:
        outs.append(gone)
        kinds[f"v{4 if len(k) == 5 else 6} {before.get(k, '无')} → {final or '无'}"] += 1
        if out:
            print(name(k), f"{left:.3f} {gone:.3f} {sum(1 for _, g in ev if g)} {before.get(k, '无')} {final or '无'}", file=out)
        when.append(left)
        if len(outs) % 997 == 1 and len(sample) < 12:
            sample.append(f"{name(k)} {gone:.2f} 秒")
    if away:
        detours.append(away)
    if (x := [t for t, g in ev if g]):
        wrote.append(x[-1])
when.sort()
if out:
    out.close()
mid = lambda v: round(sorted(v)[len(v) // 2], 3) if v else 0
print(json.dumps({"events": n, "lost": lost, "touched": len(seen), "first": min(wrote, default=0), "median": mid(wrote), "last": max(wrote, default=0),
                  "outage": len(outs), "outage_median": mid(outs), "outage_max": round(max(outs, default=0), 3), "outage_from": [when[0], when[len(when) // 2], when[-1]] if when else [], "brief": brief, "kinds": dict(kinds.most_common(12)), "sample": sample,
                  "detour": len(detours), "detour_median": mid(detours), "detour_max": round(max(detours, default=0), 3), "hops": dict(hops.most_common(5)),
                  "watch": {w: [[round(t, 3), g or "撤"] for k, ev in seen.items() if name(k) == w for t, g in ev] for w in watch},
                  "pulled": len(pulled), "moved": len(moved), "pulled_sample": [name(k) for k in pulled[:5]], "moved_sample": [[name(k), before[k], [g or "撤" for _, g in seen[k]][:4]] for k in moved[:5]],
                  "side": side, "before": len(before)}, ensure_ascii=False))
