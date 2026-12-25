#!/usr/bin/env python3
"""边缘节点的形状:一家上游两族全表,两路 iBGP 各送来一大片落选的,每条会话只往外发十几条,还有几条会话一直连不上。
改过滤器后全表重算完要多久:只改导入、只改导出、两边一起改,从 configure 到对端收齐新属性。

  python3 -B compat/cases/load/edge.py [--main 1000000:220000] [--lose 200000:70000] [--plain 2] [--dead 4] [--cpus 1] [--side 10] [--rounds 3] [--json 文件] bird 名字=程序 …
每个 v4:v6 是条数。落选的那两路前缀与上游的重复、本地优先级更低,只有各自最后一条是独有的。
--plain 几条 iBGP 建立着、每族只送来一条。一条会话带两族,往外发要按族各扫一遍表。
往外发的只有:上游每族头、中、尾各几条(看反射器那两路收到没有),和各条 iBGP 自己独有的那条(看上游收到没有)。都换成新属性,说明两族、各路都换完了
(同一族里按次序处理;换完之后再数一遍还有没有旧的,有就算这次没换完)。
改导入要请各路重发(路由刷新);重发用时另列,不从总数里扣。整张表也写进内核。各份程序轮着跑,--times 几遍就轮几遍,每遍换一个打头。

--flip   导出侧每版切换放行集合(A/B 交替),强制全表重跑。对端收到正确集合且旧集合已撤回才算完成。
--marks N  每族抽几个标记前缀(缺省 4)。flip 模式下每族 2*N 个,分 A/B 两组交替放行。
--mixed  合成重过滤器(前缀集+函数+团体标签混合,入仓库用的)。
--real   首台真实结构,从 local/edge_real_filter.py 加载(不入仓库)。
--counter  红色反例:故意漏掉一条标记路由的版本标签,脚本必须亮红灯。
--shapes real|mixed  三形状对比:每遍里 prefix/tags/指定重形状 x 各程序的组合打乱,避免机器状态变化混进形状差异。
"""
import argparse
import hashlib
import json
import os
import select
import socket
import statistics
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "../../harness"), os.path.join(HERE, "..")]
from swap import msg, nets, nets6, save, table  # noqa: E402

KINDS = ("导入", "导出", "一起")
TAGS = [struct.pack("!II", 64500, k) for k in (101, 102)]


def pair(x):
    return tuple(map(int, x.split(":")))


def text(p):
    """报文里的前缀写成字符串。"""
    n = p[0]
    if n <= 32 and len(p) <= 5:
        return socket.inet_ntoa(p[1:].ljust(4, b"\0")) + f"/{n}"
    return socket.inet_ntop(socket.AF_INET6, p[1:].ljust(16, b"\0")) + f"/{n}"


def own(k):
    """落选第 k 路独有的那条,两族各一。避开 bogon 和 ownnet 范围。"""
    return bytes([24, 193, 0, k]), b"\x30" + struct.pack("!IH", 0x3FFE0000, k)


def pick_marks(n4, n6, count):
    """从上游两族里均匀抽 count 条。"""
    pick = lambda v, c: [v[i * (len(v) - 1) // max(c - 1, 1)] for i in range(c)]
    return pick(nets(n4), count) + pick(nets6(n6), count)


def _load_real():
    """加载首台真实过滤器(local/,不入仓库)。"""
    rf = os.path.join(HERE, "../../../local/edge_real_filter.py")
    if not os.path.exists(rf):
        raise SystemExit("--real 需要 local/edge_real_filter.py(不入仓库)")
    import importlib.util
    spec = importlib.util.spec_from_file_location("edge_real_filter", rf)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.real_filter_text


def _mixed_filter_text(i, e, marks_v4, marks_v6, flip=False,
                       marks_b_v4=None, marks_b_v6=None):
    """合成重过滤器:前缀集合大小和函数调用次数与生产类似,结构不同(安全入仓库)。
    zone4(14条)+ pool4(10条)+ svc4(25条),8 个函数,上游/iBGP 各有多分支。
    flip 时导入给两组打不同标记,导出按 e 奇偶选组。"""
    tag_a = 65001
    tag_b = 65002 if flip else 65001
    accept_tag = tag_a if e % 2 == 1 else tag_b
    reject_tag = (tag_b if e % 2 == 1 else tag_a) if flip else 0
    reject_line = f"\n  if (64500, 1, {reject_tag}) ~ bgp_large_community then reject;" if reject_tag else ""
    return f"""
define ZONE4 = [ 0.0.0.0/8+, 10.0.0.0/8+, 100.64.0.0/10+, 127.0.0.0/8+,
  169.254.0.0/16+, 172.16.0.0/12+, 192.0.2.0/24+, 192.88.99.0/24{{25,32}},
  192.168.0.0/16+, 198.18.0.0/15+, 198.51.100.0/24+, 203.0.113.0/24+, 224.0.0.0/4+, 240.0.0.0/4+ ];
define ZONE6 = [ 2001:db8::/32+, 2001:10::/28+, fc00::/7+, fe80::/10+, fec0::/10+, ff00::/8+,
  2002::/24+, 2002:a00::/24+, 2002:7f00::/24+, 2002:a9fe::/32+, 2002:ac10::/28+, 2002:c000::/40+,
  2002:c000:200::/40+, 2002:c0a8::/32+, 2002:c612::/31+, 2002:c633:6400::/40+,
  2002:cb00:7100::/40+, 2002:e000::/20+, 2002:f000::/20+, 2002:ffff:ffff::/48+,
  2001::/40+, 2001:0:a00::/40+, 2001:0:7f00::/40+, 2001:0:a9fe::/48+, 2001:0:ac10::/44+,
  2001:0:c0a8::/48+, 2001:0:c612::/47+, 2001:0:e000::/36+, 2001:0:f000::/36+ ];
define POOL4 = [ 44.100.0.0/22{{22,24}}, 44.100.0.0/23{{23,24}}, 44.100.0.0/24{{24,24}},
  44.100.1.0/24{{24,24}}, 44.100.2.0/23{{23,24}}, 44.100.3.0/24{{24,24}},
  10.112.0.0/16{{16,24}}, 10.122.0.0/16{{16,24}}, 44.200.0.0/22{{22,24}}, 44.200.4.0/22{{22,24}} ];
define POOL6 = [ 2001:db8:100::/48{{48,48}}, 2001:db8:200::/44{{44,48}}, 2001:db8:201::/48{{48,48}},
  2001:db8:202::/48{{48,48}}, 2001:db8:203::/48{{48,48}}, 2001:db8:204::/48{{48,48}},
  2001:db8:206::/48{{48,48}}, 2001:db8:207::/48{{48,48}}, 2001:db8:208::/48{{48,48}},
  2001:db8:209::/48{{48,48}}, 2001:db8:20b::/48{{48,48}}, 2001:db8:300::/48{{48,48}} ];
define POOL_EXACT4 = [ 10.112.0.0/16{{32,32}}, 10.122.0.0/16{{32,32}}, 44.100.0.0/22{{32,32}},
  44.100.0.0/23{{32,32}}, 44.100.0.0/24{{32,32}}, 44.100.1.0/24{{32,32}}, 44.100.2.0/23{{32,32}}, 44.100.3.0/24{{32,32}} ];
define SVC4 = [ 10.200.0.0/24{{24,32}}, 10.200.1.0/24{{24,32}}, 10.200.2.0/24{{24,32}}, 10.200.3.0/24{{24,32}},
  10.200.4.0/24{{24,32}}, 10.200.5.0/24{{24,32}}, 10.200.6.0/24{{24,32}}, 10.200.7.0/24{{24,32}},
  10.200.8.0/24{{24,32}}, 10.200.9.0/24{{24,32}}, 10.200.10.0/24{{24,32}}, 10.200.11.0/24{{24,32}},
  10.200.12.0/24{{24,32}}, 10.200.13.0/24{{24,32}}, 10.200.14.0/24{{24,32}}, 10.200.15.0/24{{24,32}},
  10.200.16.0/24{{24,32}}, 10.200.17.0/24{{24,32}}, 10.200.18.0/24{{24,32}}, 10.200.19.0/24{{24,32}},
  10.200.20.0/24{{24,32}}, 10.200.21.0/24{{24,32}}, 10.200.22.0/24{{24,32}}, 10.200.23.0/24{{24,32}},
  10.200.24.0/24{{24,32}} ];
define IPAM4 = [ 10.201.0.0/16{{16,32}} ];
function in_zone() -> bool {{ case net.type {{ NET_IP4: return net ~ ZONE4; NET_IP6: return net ~ ZONE6; }} return false; }}
function in_pool() -> bool {{ case net.type {{ NET_IP4: return net ~ POOL4; NET_IP6: return net ~ POOL6; }} return false; }}
function in_svc() -> bool {{ case net.type {{ NET_IP4: return net ~ SVC4 || net ~ POOL_EXACT4 || net ~ IPAM4; }} return false; }}
function is_zero() -> bool {{ case net.type {{ NET_IP4: return net ~ [ 0.0.0.0/0 ]; NET_IP6: return net ~ [ ::/0 ]; }} return false; }}
function is_long() -> bool {{ case net.type {{ NET_IP4: return net.len > 24; NET_IP6: return net.len > 48; }} return false; }}
function is_short() -> bool {{ case net.type {{ NET_IP4: return net.len < 8; NET_IP6: return net.len < 16; }} return false; }}
function qualify() {{ if in_zone() || is_zero() || is_long() || is_short() then reject; }}
function flagged(int a; int b) -> bool {{ return (64500, a, b) ~ bgp_large_community; }}
filter imp {{
  if bgp_path ~ [= * 64500 * =] then reject;
  bgp_large_community.delete([(64500, *, *)]);
  bgp_large_community.add((64500, 101, {i}));
  bgp_large_community.add((64500, 7, 1));
  bgp_large_community.add((64500, 9, 64510));
  bgp_large_community.add((64500, 3, 2));
  if (net.type = NET_IP4 && net ~ [ {marks_v4} ]) || (net.type = NET_IP6 && net ~ [ {marks_v6} ]) then bgp_large_community.add((64500, 1, {tag_a}));{f'''
  if (net.type = NET_IP4 && net ~ [ {marks_b_v4} ]) || (net.type = NET_IP6 && net ~ [ {marks_b_v6} ]) then bgp_large_community.add((64500, 1, {tag_b}));''' if flip and marks_b_v4 else ''}
  accept;
}}
""" + "".join(f"""filter exp_ext{x} {{
  if is_short() || is_zero() || in_zone() then reject;{reject_line}
  if (64500, 4, 64510) ~ bgp_large_community then reject;
  if in_pool() then {{
    if source = RTS_DEVICE then reject;
    if source != RTS_STATIC && source != RTS_BGP && source != RTS_DEVICE then reject;
    if source = RTS_BGP then {{
      if flagged(6, 201) then reject;
      bgp_large_community.add((64500, 102, {e}));
      accept;
    }}
    bgp_large_community.add((64500, 102, {e}));
    accept;
  }}
  qualify();
  if flagged(1, {accept_tag}) then {{
    bgp_large_community.add((64500, 102, {e}));
    accept;
  }}
  reject;
}}
""" for x in (4, 6)) + "".join(f"""filter exp_int{x} {{
  if in_svc() || flagged(5, 1) then {{
    if source != RTS_STATIC && source != RTS_BGP && source != RTS_DEVICE then reject;
    bgp_large_community.add((64500, 102, {e}));
    accept;
  }}
  if source = RTS_BGP && flagged(3, 1) then reject;
  if flagged(1, {accept_tag}) then {{
    qualify();
    if source != RTS_BGP then reject;
    bgp_large_community.add((64500, 102, {e}));
    accept;
  }}
  if in_zone() || is_zero() || is_short() then reject;{reject_line}
  if in_pool() then {{
    if source = RTS_DEVICE then reject;
    if source != RTS_STATIC && source != RTS_BGP && source != RTS_DEVICE then reject;
    bgp_large_community.add((64500, 102, {e}));
    if net.type = NET_IP4 && net ~ [ 44.100.0.0/24{{24,32}} ] then {{ accept; }}
    if net.type = NET_IP4 && net ~ [ 44.100.1.0/24{{24,32}} ] then {{ accept; }}
    if net.type = NET_IP4 && net ~ [ 44.100.3.0/24{{24,32}} ] then {{ accept; }}
    if net.type = NET_IP4 && net ~ [ 44.100.0.0/23{{23,32}} ] then {{ accept; }}
    if net.type = NET_IP4 && net ~ [ 44.100.2.0/23{{23,32}} ] then {{ accept; }}
    if net.type = NET_IP4 && net ~ [ 44.100.0.0/22{{22,32}} ] then {{ accept; }}
    accept;
  }}
  if flagged(7, 2) then {{ qualify(); if source != RTS_BGP then reject; bgp_large_community.add((64500, 102, {e})); accept; }}
  if flagged(7, 3) then {{ qualify(); if source != RTS_BGP then reject; bgp_large_community.add((64500, 102, {e})); accept; }}
  reject;
}}
""" for x in (4, 6))


def feeder(local, asn, n4, n6, lose, state):
    """灌表的一端。lose > 0:iBGP,带本地优先级,末尾加独有的那条。对端请求刷新哪一族就把那一族从头再发。"""
    one = {4: table(local, 64510 + lose, n4, 0), 6: table(local, 64510 + lose, 0, 0, n6=n6)}
    if lose:
        # 在每条 UPDATE 的属性里补上 LOCAL_PREF;独有的那条排在最后(End-of-RIB 之前没有关系,只看它最后到)
        lp, v4, v6 = b"\x40\x05\x04" + struct.pack("!I", 50), *own(lose)
        for f, t in one.items():
            out, at = [], 0
            while at < len(t):
                ln = struct.unpack_from("!H", t, at + 16)[0]
                b = t[at + 19:at + ln]
                al = struct.unpack_from("!H", b, 2)[0]
                out.append(msg(2, b[:2] + struct.pack("!H", al + 7) + lp + b[4:]) if al > 20 else t[at:at + ln])
                at += ln
            base = b"\x40\x01\x01\x00\x40\x02\x06\x02\x01" + struct.pack("!I", 65001) + lp
            if f == 4:
                a = base + b"\x40\x03\x04" + socket.inet_aton(local)
                out.append(msg(2, struct.pack("!HH", 0, len(a)) + a + v4))
            else:
                body = struct.pack("!HBB", 2, 1, 16) + socket.inet_pton(socket.AF_INET6, "2001:db8::" + local.rpartition(".")[2]) + b"\0" + v6
                a = base + b"\x90\x0e" + struct.pack("!H", len(body)) + body
                out.append(msg(2, struct.pack("!HH", 0, len(a)) + a))
            one[f] = b"".join(out)
    st = {"ups": 0, "刷新": 0, "请求于": 0, "发完于": 0}
    save(state, st)
    while True:
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((local, 0))
            s.connect(("192.0.2.1", 179))
            caps = b"\x01\x04\x00\x01\x00\x01\x01\x04\x00\x02\x00\x01\x02\x00\x41\x04" + struct.pack("!I", asn)
            s.sendall(msg(1, struct.pack("!BHH", 4, asn, 240) + socket.inet_aton(local) + bytes([len(caps) + 2, 2, len(caps)]) + caps) + msg(4))
        except OSError:
            s.close()
            time.sleep(0.05)
            continue
        s.setblocking(False)
        rx, tx, todo, up, ka, seen = b"", memoryview(b""), [], False, time.monotonic(), {}
        try:
            while True:
                r, w, _ = select.select([s], [s] if tx else [], [], 0.05)
                if r:
                    d = s.recv(1 << 16)
                    if not d:
                        raise OSError("closed")
                    rx += d
                    while len(rx) >= 19 and len(rx) >= (ln := struct.unpack_from("!H", rx, 16)[0]):
                        t, b, rx = rx[18], rx[19:ln], rx[ln:]
                        if t == 4 and not up:
                            up, todo = True, [4, 6]
                            st["ups"] += 1
                        elif t == 5 and b[2] == 0:
                            todo.append(4 if b[1] == 1 else 6)
                            st["刷新"], st["请求于"] = st["刷新"] + 1, time.monotonic()
                        elif t == 2:
                            learn(b, seen)
                            st["收到"] = seen
                        save(state, st)
                if w:
                    tx = tx[s.send(tx[:1 << 18]):]
                    if not tx and not todo:
                        st["发完于"] = time.monotonic()
                        save(state, st)
                if not tx and todo:
                    tx = memoryview(one[todo.pop(0)])
                elif not tx and time.monotonic() - ka > 40:
                    tx, ka = memoryview(msg(4)), time.monotonic()
        except OSError:
            s.close()


def learn(b, seen):
    """记下收到的每条前缀现在的(导入版本, 导出版本)。"""
    wl = struct.unpack_from("!H", b)[0]
    al = struct.unpack_from("!H", b, 2 + wl)[0]
    a, tail = b[4 + wl:4 + wl + al], b[4 + wl + al:]
    ver = [struct.unpack_from("!I", a, i + 8)[0] if (i := a.find(t)) >= 0 else -1 for t in TAGS]

    def each(x, new):
        while x:
            n = 1 + (x[0] + 7) // 8
            if new:
                seen[text(x[:n])] = new
            else:
                seen.pop(text(x[:n]), None)
            x = x[n:]

    each(b[2:2 + wl], None)
    at = 0
    while at < len(a):
        ext = a[at] & 16
        ln = struct.unpack_from("!H", a, at + 2)[0] if ext else a[at + 2]
        v = a[at + (4 if ext else 3):][:ln]
        if a[at + 1] == 14 and v[1] == 2:
            each(v[5 + v[3]:], ver)
        elif a[at + 1] == 15 and v[1] == 2:
            each(v[3:], None)
        at += (4 if ext else 3) + ln
    each(tail, ver)


def once(o, name, prog):
    import lab
    from common import head, link

    if prog != "bird":
        os.environ["RBIRD"] = prog
    (n4, n6), (l4, l6) = o.main, o.lose
    ibgp = range(1, 3 + o.plain)
    mc = o.marks

    # 标记前缀:flip 模式下分成 A/B 两组,交替放行
    if o.flip:
        all_m = pick_marks(n4, n6, 2 * mc)
        marks_a = all_m[::2]   # 偶数位 → 组 A
        marks_b = all_m[1::2]  # 奇数位 → 组 B
    else:
        marks_a = pick_marks(n4, n6, mc)
        marks_b = marks_a      # 不 flip 时 A == B

    mine_raw = [y for k in ibgp for y in own(k)]
    mine_text = [text(y) for y in mine_raw]

    marks_a_text = [text(x) for x in marks_a]
    marks_b_text = [text(x) for x in marks_b]
    # 反例前缀:第一个 v4 标记路由,故意不打导出版本标签
    counter_pfx = marks_a_text[0] if o.counter else None

    def mark_text(e):
        """返回当版该放行的标记前缀的文本列表。"""
        return marks_a_text if e % 2 == 1 else marks_b_text

    def six_exp(want, e):
        """导出过滤器用:当版活跃集合 + mine。"""
        return ", ".join(x for x in (mark_text(e) + mine_text) if (":" in x) == want)

    def six_a(want):
        """集合 A + mine 的前缀列表。"""
        return ", ".join(x for x in (marks_a_text + mine_text) if (":" in x) == want)

    def six_b(want):
        """集合 B + mine 的前缀列表。"""
        return ", ".join(x for x in (marks_b_text + mine_text) if (":" in x) == want)

    # 加载形状相关的过滤器生成函数
    if o.real:
        _real_fn = _load_real()

    def conf(i, e):
        t = head(1)
        # 导出侧前缀列表:当版活跃集合(随 e 变)
        ev4, ev6 = six_exp(False, e), six_exp(True, e)
        if o.real:
            # 导入侧前缀列表:两组都打标签(不随 e 变,只随 i 变)
            if o.flip:
                t += _real_fn(i, e, six_a(False), six_a(True), flip=True,
                              marks_b_v4=six_b(False), marks_b_v6=six_b(True))
            else:
                t += _real_fn(i, e, ev4, ev6, flip=False)
        elif o.mixed:
            if o.flip:
                t += _mixed_filter_text(i, e, six_a(False), six_a(True), flip=True,
                                        marks_b_v4=six_b(False), marks_b_v6=six_b(True))
            else:
                t += _mixed_filter_text(i, e, ev4, ev6, flip=False)
        elif o.tags:
            # 导入侧:不依赖 e,两组各有自己的标签;导出侧:根据 e 选择接受哪个标签
            exp_accept = 7 if (not o.flip or e % 2 == 1) else 8
            t += f"""function tagged(int a; int b) {{ return (64500, a, b) ~ bgp_large_community; }}
function service() {{ return source = RTS_STATIC || (net.type = NET_IP4 && net ~ [ 100.64.0.0/10+ ]) || (net.type = NET_IP6 && net ~ [ fd00::/8+ ]); }}
filter imp {{
  if bgp_path ~ [= * 64500 * =] then reject;
  bgp_large_community.delete([(64500, *, *)]);
  bgp_large_community.add((64500, 101, {i}));
  bgp_large_community.add((64500, 2, 5));
  if (net.type = NET_IP4 && net ~ [ {six_a(False)} ]) || (net.type = NET_IP6 && net ~ [ {six_a(True)} ]) then {{ bgp_large_community.delete([(64500, 2, 5)]); bgp_large_community.add((64500, 2, 7)); }}
""" + (f"""  if (net.type = NET_IP4 && net ~ [ {six_b(False)} ]) || (net.type = NET_IP6 && net ~ [ {six_b(True)} ]) then {{ bgp_large_community.delete([(64500, 2, 5)]); bgp_large_community.add((64500, 2, 8)); }}
""" if o.flip else "") + f"""  accept;
}}
""" + "".join(f"""filter exp{x} {{
  if service() || tagged(9, 1) then {{ if source != RTS_BGP then reject; accept; }}
  if source = RTS_BGP && tagged(2, 5) then reject;
  if tagged(8, 1) then accept;
  if net.len < 8 then reject;
  if tagged(2, {exp_accept}) then {{ bgp_large_community.add((64500, 102, {e})); accept; }}
  reject;
}}
""" for x in (4, 6))
        else:
            # 前缀模式:放行列表里的前缀,其余拒绝(导入不加标签,导出按前缀匹配)
            t += f"""filter imp {{
  if bgp_path ~ [= * 64500 * =] then reject;
  bgp_large_community.delete([(64500, *, *)]);
  bgp_large_community.add((64500, 101, {i}));
  accept;
}}
filter exp4 {{ if net !~ [ {ev4} ] then reject; bgp_large_community.add((64500, 102, {e})); accept; }}
filter exp6 {{ if net !~ [ {ev6} ] then reject; bgp_large_community.add((64500, 102, {e})); accept; }}
"""
        t += f"""protocol kernel k4 {{ kernel table 3100; graceful restart yes; ipv4 {{ import none; export where source = RTS_BGP; }}; }}
protocol kernel k6 {{ kernel table 3100; graceful restart yes; ipv6 {{ import none; export where source = RTS_BGP; }}; }}
"""
        for p, addr, asn in [("up", 10, 64510)] + [(f"r{k}", 10 + k, 64500) for k in ibgp] + [(f"off{k}", 200 + k, 64500) for k in range(o.dead)]:
            if o.real:
                expfn = lambda f, _a=asn: f"exp_up{f}" if _a == 64510 else f"exp_ibgp{f}"
            elif o.mixed:
                expfn = lambda f, _a=asn: f"exp_ext{f}" if _a == 64510 else f"exp_int{f}"
            else:
                expfn = lambda f: f"exp{f}"
            t += f"protocol bgp {p} {{ local 192.0.2.1 as 64500; neighbor 192.0.2.{addr} as {asn}; direct; hold time 240; " + " ".join(f"ipv{f} {{ {'next hop self; gateway direct; ' if asn == 64500 else ''}import filter imp; export filter {expfn(f)}; }};" for f in (4, 6)) + " }\n"
        # 反例:在 iBGP 侧 IPv4 导出过滤器开头插入旁路,故意不打导出版本标签
        # flip 时只在反例前缀属于当版活跃集合时才注入(否则该前缀本来就被拒绝)
        if counter_pfx and counter_pfx in mark_text(e):
            for fname in ("exp_ibgp4", "exp_int4", "exp4"):
                marker = f"filter {fname} {{"
                idx = t.find(marker)
                if idx >= 0:
                    pos = idx + len(marker)
                    t = t[:pos] + f"\n  if net = {counter_pfx} then accept;" + t[pos:]
                    break
        return t

    info, cg, hogs = {"遍": []}, f"/sys/fs/cgroup/compat-edge-{os.getpid()}", []
    with lab.Lab() as l:
        a, f = l.node("a"), l.node("f")
        link(a, f, "f0", "f0", ["192.0.2.1/24", "2001:db8::1/64"], [y for k in (10, *(10 + i for i in ibgp)) for y in (f"192.0.2.{k}/24", f"2001:db8::{k}/64")], 1)
        os.mkdir(cg)
        with open(f"/proc/{a.p.pid}/cgroup") as fh:
            home = "/sys/fs/cgroup" + fh.read().strip().split("::", 1)[1]
        for k, v in (("memory.swap.max", "0"), ("memory.max", o.mem), ("cgroup.procs", str(a.p.pid))):
            with open(f"{cg}/{k}", "w") as fh:
                fh.write(v)
        cpus, whole = sorted(os.sched_getaffinity(0))[:o.cpus], os.sched_getaffinity(a.p.pid)
        os.sched_setaffinity(a.p.pid, cpus)
        d = a.daemon("bird" if prog == "bird" else "rbird", conf(1, 1))
        os.sched_setaffinity(a.p.pid, whole)
        with open(f"{home}/cgroup.procs", "w") as fh:
            fh.write(str(a.p.pid))
        pid = d.pid()
        # 对端避开被测那几个核
        rest = ",".join(str(c) for c in sorted(whole) if c not in cpus)
        states = {p: f"{f.dir}/{p}" for p in ("up", *(f"r{k}" for k in ibgp))}
        for p, k, asn, x4, x6, lose in [("up", 10, 64510, n4, n6, 0)] + [(f"r{k}", 10 + k, 64500, *((l4, l6) if k < 3 else (0, 0)), k) for k in ibgp]:
            f.ask(op="spawn", argv=["taskset", "-c", rest, "python3", "-B", os.path.abspath(__file__), "feeder", f"192.0.2.{k}", str(asn), str(x4), str(x6), str(lose), states[p]], cwd="/", output=f"{f.dir}/err{p}")
        load = lambda p: json.load(open(states[p])) if os.path.exists(states[p]) else {}

        def full(i, e):
            """验证:各对端收到正确的标记前缀,且版本一致。flip 模式下另一组必须已撤回。"""
            want = set(mark_text(e) + mine_text) if o.flip else set(mark_text(e) + mine_text)
            for p in states:
                got = load(p).get("收到", {})
                if p == "up":
                    # 上游收 iBGP 独有路由
                    if any(got.get(x) != [i, e] for x in mine_text):
                        return False
                else:
                    # iBGP 收上游标记前缀(counter 模式跳过反例前缀,让摘要校验捕获)
                    if any(got.get(x) != [i, e] for x in mark_text(e) if x != counter_pfx):
                        return False
                    # counter 前缀:只要求收到(导入版本正确即可),导出版本由摘要验证
                    if counter_pfx and counter_pfx in mark_text(e):
                        v = got.get(counter_pfx)
                        if not v or v[0] != i:
                            return False
                    if o.flip:
                        # 另一组必须不在
                        other = marks_b if e % 2 == 1 else marks_a
                        if any(text(x) in got for x in other if text(x) not in mine_text):
                            return False
            return True

        t0 = time.monotonic()
        lab.wait_until("灌完", lambda: full(1, 1), 30 + (n4 + n6 + 2 * (l4 + l6)) / 5000, 0.2)
        info["灌表到对端收齐"] = round(time.monotonic() - t0, 1)
        count = lambda: [len(a.sh(["ip", f"-{x}", "route", "show", "table", "3100"], timeout=120).split("\n")) - 1 for x in (4, 6)]
        lab.wait_until("内核写齐", lambda: count() == [n4 + len(ibgp), n6 + len(ibgp)], 300, 3)
        info["内核条数"] = count()
        if o.side:
            code = f"import time\nwhile 1:\n e=time.monotonic()+{o.side / 100}\n while time.monotonic()<e: pass\n time.sleep({1 - o.side / 100})\n"
            a.ask(op="spawn", argv=["taskset", "-c", ",".join(map(str, cpus)), "python3", "-c", code], cwd="/", output="/dev/null")
        time.sleep(o.rest)

        def cpu():
            v = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
            return (int(v[11]) + int(v[12])) / os.sysconf("SC_CLK_TCK")

        i = e = 1
        for r in range(o.rounds):
            for kind in o.only:
                i, e = i + (kind != "导出"), e + (kind != "导入")
                d.write(conf(i, e))
                c0, t0 = cpu(), time.monotonic()
                d("configure")
                while not (done := full(i, e)) and time.monotonic() - t0 < 180:
                    time.sleep(0.05)
                wall, used = time.monotonic() - t0, cpu() - c0

                # CPU 拖尾:full() 返回后额外等 2 秒,看还有没有后续 CPU
                c_tail0 = cpu()
                time.sleep(2)
                cpu_tail = cpu() - c_tail0

                sent = max(load(p)["发完于"] for p in states) - t0 if kind != "导出" else None

                # 摘要校验:对端收到的路由必须版本一致、条数正确
                digest = {}
                for p in states:
                    got = load(p).get("收到", {})
                    n_ok = sum(1 for v in got.values() if v == [i, e])
                    n_bad_imp = sum(1 for v in got.values() if v[0] != i)
                    n_bad_exp = sum(1 for v in got.values() if v[1] != e)
                    digest[p] = {"总数": len(got), "版本正确": n_ok, "导入版旧": n_bad_imp, "导出版旧": n_bad_exp}

                # 导入侧:表里不该还有旧的导入版本
                old_imp = [int(d(f"show route table master{x} where (64500, 101, {i}) !~ bgp_large_community && source = RTS_BGP count").text.split()[0]) for x in (4, 6)] if kind != "导出" else None

                step = {
                    "改": kind, "第几秒开始": round(t0, 2),
                    "秒": round(wall, 2) if done else None,
                    "CPU 秒": round(used, 2),
                    "CPU 拖尾": round(cpu_tail, 2),
                    "重发完": sent and round(sent, 2),
                    "对端摘要": digest,
                }
                if old_imp is not None:
                    step["导入侧残留"] = old_imp
                # flip 模式:检查旧集合是否已撤回
                if o.flip:
                    other = marks_b if e % 2 == 1 else marks_a
                    stale = {}
                    for p in states:
                        if p == "up":
                            continue
                        got = load(p).get("收到", {})
                        s = sum(1 for x in other if text(x) in got and text(x) not in mine_text)
                        if s:
                            stale[p] = s
                    if stale:
                        step["旧集合未撤"] = stale
                info["遍"].append(step)
                time.sleep(o.rest)
        info["连不上的"] = [sum(x in d("show protocols").text for x in (f"off{k}",)) for k in range(o.dead)]
        info["会话多断了"] = sum(load(p)["ups"] - 1 for p in states)
        info["常驻 MB"] = round(d.rss_kb() / 1024)
    if counter_pfx:
        info["反例前缀"] = counter_pfx
    for _ in range(100):
        try:
            os.rmdir(cg)
            break
        except OSError:
            time.sleep(0.1)
    return info


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--main", type=pair, default=(1000000, 220000))
    ap.add_argument("--lose", type=pair, default=(200000, 70000))
    ap.add_argument("--plain", type=int, default=2)
    ap.add_argument("--times", type=int, default=1)
    ap.add_argument("--dead", type=int, default=4)
    ap.add_argument("--cpus", type=int, default=1)
    ap.add_argument("--side", type=int, default=0, help="旁边另有一个程序,每秒忙百分之几")
    ap.add_argument("--mem", default="2G")
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--rest", type=float, default=8, help="两次之间歇几秒,等级别回到平时")
    ap.add_argument("--marks", type=int, default=4, help="每族标记前缀数(flip 模式下 A/B 各 N 条)")
    ap.add_argument("--flip", action="store_true", help="每版切换 A/B 放行集合,强制全表重跑导出过滤器")
    ap.add_argument("--tags", action="store_true", help="导出按大团体标签放行、拒绝")
    ap.add_argument("--mixed", action="store_true", help="合成重过滤器(前缀集+函数+标签混合)")
    ap.add_argument("--real", action="store_true", help="首台真实结构(从 local/ 加载,不入仓库)")
    ap.add_argument("--counter", action="store_true", help="红色反例:故意漏掉版本标签")
    ap.add_argument("--shapes", choices=["real", "mixed"], default=None,
                    help="三形状对比:同机同脚本依次跑 prefix/tags/指定重形状")
    ap.add_argument("--only", type=lambda x: x.split(","), default=KINDS, help="只改哪几种")
    ap.add_argument("--json")
    ap.add_argument("progs", nargs="+")
    o = ap.parse_args()
    got = {}

    if o.shapes:
        import random as _rnd
        # 三形状对比:每遍里 shape x prog 组合打乱,避免机器状态变化混进形状差异
        shape_list = [
            ("prefix", False, False, False),
            ("tags",   True,  False, False),
            (o.shapes, False, o.shapes == "real", o.shapes == "mixed"),
        ]
        progs_parsed = [(x.partition("=")[0], x.partition("=")[2] or "bird") for x in o.progs]
        combos = [(s, p) for s in shape_list for p in progs_parsed]
        for t in range(o.times):
            order = list(combos)
            _rnd.seed(t)
            _rnd.shuffle(order)
            for (shape_name, use_tags, use_real, use_mixed), (name, prog) in order:
                o.tags, o.real, o.mixed = use_tags, use_real, use_mixed
                key = f"{name}/{shape_name}"
                i = once(o, name, prog)
                print(key, f"第 {t + 1} 遍", json.dumps(i, ensure_ascii=False), flush=True)
                if key in got:
                    got[key]["遍"] += i["遍"]
                    got[key]["会话多断了"] += i["会话多断了"]
                else:
                    got[key] = i
    else:
        for t in range(o.times):
            for x in o.progs[t % len(o.progs):] + o.progs[:t % len(o.progs)]:
                name, _, prog = x.partition("=")
                i = once(o, name, prog or "bird")
                print(name, f"第 {t + 1} 遍", json.dumps(i, ensure_ascii=False), flush=True)
                if name in got:
                    got[name]["遍"] += i["遍"]
                    got[name]["会话多断了"] += i["会话多断了"]
                else:
                    got[name] = i
    if o.json:
        json.dump(got, open(o.json, "w"), ensure_ascii=False)
    bad, mid = 0, lambda n, k: statistics.median(x["秒"] or 999 for x in got[n]["遍"] if x["改"] == k)
    for n in got:
        # 检查:每次都换完、会话没断、摘要无旧版本
        lost = [x for x in got[n]["遍"] if x["秒"] is None or x.get("旧集合未撤")]
        digest_bad = [x for x in got[n]["遍"] if any(d.get("导出版旧", 0) for d in x.get("对端摘要", {}).values())]
        imp_bad = [x for x in got[n]["遍"] if any(x.get("导入侧残留", [0]))]
        ok = not lost and not digest_bad and not imp_bad and not got[n]["会话多断了"]
        problems = []
        if lost:
            problems.append(f"超时或未撤旧集合 {lost[:2]}")
        if digest_bad:
            problems.append(f"对端有旧导出版本 {digest_bad[:2]}")
        if imp_bad:
            problems.append(f"表里有旧导入版本 {imp_bad[:2]}")
        if o.counter:
            # 反例:故意漏版本标签,脚本必须亮红灯
            cpfx = got[n].get("反例前缀", "?")
            if digest_bad:
                print("反例生效", n, f"脚本正确捕获了 {cpfx} 缺失导出版本; " + "; ".join(problems))
            else:
                bad += 1
                print("反例失败", n, f"脚本未能发现 {cpfx} 缺失导出版本")
        else:
            bad += not ok
            print("达标" if ok else "不达标", n, "每次都全部换完、会话没断" if ok else "; ".join(problems))
        # 时间对比:对照组(bird)存在时才比
        if o.shapes:
            # 形状对比:key 格式 name/shape,对照组是 bird/shape
            parts = n.split("/", 1)
            if len(parts) == 2:
                prog_name, shape = parts
                bird_key = f"bird/{shape}"
                if bird_key in got and prog_name != "bird":
                    for k in o.only:
                        x = mid(n, k) / mid(bird_key, k)
                        bad += x > 1.2
                        print("达标" if x <= 1.2 else "不达标", f"{n} 改{k}:{mid(n, k):.2f} 秒,官方 {mid(bird_key, k):.2f} 秒,{x:.2f} 倍(线 1.2)")
        else:
            for k in o.only if "bird" in got and n != "bird" else ():
                x = mid(n, k) / mid("bird", k)
                bad += x > 1.2
                print("达标" if x <= 1.2 else "不达标", f"{n} 改{k}:{mid(n, k):.2f} 秒,官方 {mid('bird', k):.2f} 秒,{x:.2f} 倍(线 1.2)")
    # 形状对比汇总表
    if o.shapes and got:
        print("\n=== 三形状对比汇总 ===")
        progs_seen = sorted({n.split("/")[0] for n in got})
        shapes_seen = [s for s, _, _, _ in shape_list]
        for k in o.only:
            print(f"  改{k}:")
            for prog_name in progs_seen:
                vals = []
                for shape in shapes_seen:
                    key = f"{prog_name}/{shape}"
                    if key in got:
                        v = mid(key, k)
                        vals.append(f"{shape}={v:.2f}s")
                print(f"    {prog_name}: {', '.join(vals)}")
    sys.exit(bool(bad))


if __name__ == "__main__":
    if sys.argv[1:2] == ["feeder"]:
        feeder(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5]), int(sys.argv[6]), sys.argv[7])
    else:
        main()
