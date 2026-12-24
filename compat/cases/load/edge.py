#!/usr/bin/env python3
"""边缘节点的形状:一家上游两族全表,两路 iBGP 各送来一大片落选的,每条会话只往外发十几条,还有几条会话一直连不上。
改过滤器后全表重算完要多久:只改导入、只改导出、两边一起改,从 configure 到对端收齐新属性。

  python3 -B compat/cases/load/edge.py [--main 1000000:220000] [--lose 200000:70000] [--plain 2] [--dead 4] [--cpus 1] [--side 10] [--rounds 3] [--json 文件] bird 名字=程序 …
每个 v4:v6 是条数。落选的那两路前缀与上游的重复、本地优先级更低,只有各自最后一条是独有的。
--plain 几条 iBGP 建立着、每族只送来一条。一条会话带两族,往外发要按族各扫一遍表。
往外发的只有:上游每族头、中、尾各几条(看反射器那两路收到没有),和各条 iBGP 自己独有的那条(看上游收到没有)。都换成新属性,说明两族、各路都换完了
(同一族里按次序处理;换完之后再数一遍还有没有旧的,有就算这次没换完)。
改导入要请各路重发(路由刷新);重发用时另列,不从总数里扣。整张表也写进内核。各份程序轮着跑,--times 几遍就轮几遍,每遍换一个打头。
"""
import argparse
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

FEW, KINDS = 4, ("导入", "导出", "一起")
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
    """落选第 k 路独有的那条,两族各一。"""
    return bytes([24, 198, 19, k]), b"\x30" + struct.pack("!IH", 0x3FFE0000, k)


def marks(n4, n6):
    """上游两族里往外发的:头、尾和中间几条。"""
    pick = lambda v: [v[i * (len(v) - 1) // (FEW - 1)] for i in range(FEW)]
    return pick(nets(n4)) + pick(nets6(n6))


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
    out = [text(x) for x in marks(n4, n6)] + [text(y) for k in ibgp for y in own(k)]
    six = lambda want: ", ".join(x for x in out if (":" in x) == want)

    def conf(i, e):
        t = head(1)
        if o.tags:
            # 与真实节点同一种写法:进来时按来源打标签,出去时先看几样要放行的标签,再看是不是上游来的
            t += f"""function tagged(int a; int b) {{ return (64500, a, b) ~ bgp_large_community; }}
function service() {{ return source = RTS_STATIC || (net.type = NET_IP4 && net ~ [ 100.64.0.0/10+ ]) || (net.type = NET_IP6 && net ~ [ fd00::/8+ ]); }}
filter imp {{
  if bgp_path ~ [= * 64500 * =] then reject;
  bgp_large_community.delete([(64500, *, *)]);
  bgp_large_community.add((64500, 101, {i}));
  if (net.type = NET_IP4 && net ~ [ {six(False)} ]) || (net.type = NET_IP6 && net ~ [ {six(True)} ]) then bgp_large_community.add((64500, 2, 7)); else bgp_large_community.add((64500, 2, 5));
  accept;
}}
""" + "".join(f"""filter exp{x} {{
  if service() || tagged(9, 1) then {{ if source != RTS_BGP then reject; accept; }}
  if source = RTS_BGP && tagged(2, 5) then reject;
  if tagged(8, 1) then accept;
  if net.len < 8 then reject;
  if tagged(2, 7) then {{ bgp_large_community.add((64500, 102, {e})); accept; }}
  reject;
}}
""" for x in (4, 6))
        else:
            t += f"""filter imp {{
  if bgp_path ~ [= * 64500 * =] then reject;
  bgp_large_community.delete([(64500, *, *)]);
  bgp_large_community.add((64500, 101, {i}));
  accept;
}}
filter exp4 {{ if net !~ [ {six(False)} ] then reject; bgp_large_community.add((64500, 102, {e})); accept; }}
filter exp6 {{ if net !~ [ {six(True)} ] then reject; bgp_large_community.add((64500, 102, {e})); accept; }}
"""
        t += f"""protocol kernel k4 {{ kernel table 3100; graceful restart yes; ipv4 {{ import none; export where source = RTS_BGP; }}; }}
protocol kernel k6 {{ kernel table 3100; graceful restart yes; ipv6 {{ import none; export where source = RTS_BGP; }}; }}
"""
        for p, addr, asn in [("up", 10, 64510)] + [(f"r{k}", 10 + k, 64500) for k in ibgp] + [(f"off{k}", 200 + k, 64500) for k in range(o.dead)]:
            t += f"protocol bgp {p} {{ local 192.0.2.1 as 64500; neighbor 192.0.2.{addr} as {asn}; direct; hold time 240; " + " ".join(f"ipv{f} {{ {'next hop self; gateway direct; ' if asn == 64500 else ''}import filter imp; export filter exp{f}; }};" for f in (4, 6)) + " }\n"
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

        mine = [text(y) for k in ibgp for y in own(k)]

        def full(i, e):
            """路由不会发回给送来它的那一路:上游的看 iBGP 各条收到没有,iBGP 自己独有的看上游收到没有。"""
            for p in states:
                got = load(p).get("收到", {})
                if any(got.get(x) != [i, e] for x in (mine if p == "up" else out[:-len(mine)])):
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
                sent = max(load(p)["发完于"] for p in states) - t0 if kind != "导出" else None
                # 对端收齐了,表里就不该还有旧的
                old = [int(d(f"show route table master{x} where (64500, 101, {i}) !~ bgp_large_community && source = RTS_BGP count").text.split()[0]) for x in (4, 6)]
                info["遍"].append({"改": kind, "第几秒开始": round(t0, 2), "秒": round(wall, 2) if done else None, "CPU 秒": round(used, 2), "重发完": sent and round(sent, 2), "收齐时还剩旧的": old})
                time.sleep(o.rest)
        info["连不上的"] = [sum(x in d("show protocols").text for x in (f"off{k}",)) for k in range(o.dead)]
        info["会话多断了"] = sum(load(p)["ups"] - 1 for p in states)
        info["常驻 MB"] = round(d.rss_kb() / 1024)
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
    ap.add_argument("--tags", action="store_true", help="导出按大团体标签放行、拒绝,与真实节点的写法一样;缺省只按前缀")
    ap.add_argument("--only", type=lambda x: x.split(","), default=KINDS, help="只改哪几种")
    ap.add_argument("--json")
    ap.add_argument("progs", nargs="+")
    o = ap.parse_args()
    got = {}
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
        lost = [x for x in got[n]["遍"] if x["秒"] is None or any(x["收齐时还剩旧的"])]
        ok = not lost and not got[n]["会话多断了"]
        bad += not ok
        print("达标" if ok else "不达标", n, "每次都全部换完、会话没断", lost[:2] or "")
        for k in o.only if "bird" in got and n != "bird" else ():
            x = mid(n, k) / mid("bird", k)
            bad += x > 1.2
            print("达标" if x <= 1.2 else "不达标", f"{n} 改{k}:{mid(n, k):.2f} 秒,官方 {mid('bird', k):.2f} 秒,{x:.2f} 倍(线 1.2)")
    sys.exit(bool(bad))


if __name__ == "__main__":
    if sys.argv[1:2] == ["feeder"]:
        feeder(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5]), int(sys.argv[6]), sys.argv[7])
    else:
        main()
