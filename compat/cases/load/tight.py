#!/usr/bin/env python3
"""正常部署限内存:五路全表整表换属性、六次断线重连,慢没慢、断没断、离上限还有多少。

  python3 -B compat/cases/load/tight.py --measure 文件 名字=程序 …          先各量一遍长时间静置后的占用
  python3 -B compat/cases/load/tight.py --base 文件 [--times 3] 名字=程序@上限 …   上限写 free、1.2、bird
上限 1.2 是同名基准稳定占用的 1.2 倍,bird 是官方的稳定占用。各份一遍一遍轮着跑,不限内存的那份(@free)同场作对照。

判据(五条都要过):
  1 没被杀,碰到上限 0 次,从没到过"危急";
  2 会话、OSPF、BFD 不断,路由与不限内存时逐条相同;
  3 整表换属性、六次重连的用时,各按中位不比同场不限内存的慢 10% 以上(到过"高"可以);
  4 停手后 60 秒内退出"高";
  5 内核记的峰值离上限至少 10%。
宿主拿走虚拟核太多的那遍,用时作废重跑(见 STOLEN)。--keep 把跑过的存下来,一场不够下一场接着跑。
原来的判据是"限速一次也不许触发",看过数据以后改的:"高"从上限的 85% 起,而上限取 1.2 倍时稳定占用本身就占
83%,两条互相打架。保护线不动,改成直接看有没有真的被拖慢。
"""
import argparse
import json
import os
import re
import select
import socket
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "../../harness"), os.path.join(HERE, "..")]
import lab  # noqa: E402
from common import every, head, link  # noqa: E402
from memory import Boxed, Group  # noqa: E402
from share import digest  # noqa: E402
from swap import msg, nets, save  # noqa: E402

PEERS, MB = 5, 1e6
# 从第一次换表到最后一次重连,虚拟核在忙的时间里被宿主拿走的超过这么多,那遍的用时作废重跑。
# 开跑之前定的,不看结果改。内存、断没断这几条不受它影响:作废的那遍里不过,照样算不过。
STOLEN = 0.02
BFD = 'protocol bfd b { interface "o0" { interval 100 ms; multiplier 5; }; }\n'


def ospf(rid):
    return f'protocol ospf v2 o {{ ipv4 {{ import all; export none; }}; area 0 {{ stubnet 198.18.255.{rid}/32 {{ cost 1; }}; interface "o0" {{ type ptp; cost 10; hello 1; dead 4; bfd yes; }}; }}; }}\n'


def cpu():
    """(被宿主拿走的, 在忙的),全部核合计;后者含前者。"""
    with open("/proc/stat") as f:
        v = [int(x) for x in f.readline().split()[1:]]
    return v[7], v[0] + v[1] + v[2] + v[5] + v[6] + v[7]


def watch(local, asn, peer, state):
    """只收最后一条前缀,每一路各收一条(add-path):记下每一路最近一次是第几版、何时收到。

    不用 `show route` 判:会话重开后它要等分片闲下来才答,最多等 2 秒,会当成收得慢。
    """
    s = socket.socket()
    while True:
        try:
            s = socket.socket()
            s.bind((local, 0))
            s.connect((peer, 179))
            caps = b"\x01\x04\x00\x01\x00\x01\x41\x04" + struct.pack("!I", asn) + b"\x45\x04\x00\x01\x01\x01"
            s.sendall(msg(1, struct.pack("!BHH", 4, 23456, 240) + socket.inet_aton(local) + bytes([len(caps) + 2, 2, len(caps)]) + caps) + msg(4))
            buf, got, ka = b"", {}, time.monotonic()
            while True:
                if select.select([s], [], [], 1)[0]:
                    d = s.recv(1 << 16)
                    if not d:
                        raise OSError("closed")
                    buf += d
                if time.monotonic() - ka > 40:
                    s.sendall(msg(4))
                    ka = time.monotonic()
                while len(buf) >= 19 and len(buf) >= (ln := struct.unpack_from("!H", buf, 16)[0]):
                    m, t, buf = buf[19:ln], buf[18], buf[ln:]
                    if t != 2:
                        continue
                    p = 2 + struct.unpack_from("!H", m)[0]
                    e = p + 2 + struct.unpack_from("!H", m, p)[0]
                    p += 2
                    if e >= len(m):
                        continue
                    while p < e:
                        n, h = (struct.unpack_from("!H", m, p + 2)[0], 4) if m[p] & 16 else (m[p + 2], 3)
                        if m[p + 1] == 2:
                            path = struct.unpack_from(f"!{m[p + h + 1]}I", m, p + h + 2)
                            got[str(path[1])] = [path[-1] - 70000, time.monotonic()]
                            save(state, got)
                        p += h + n
        except OSError:
            time.sleep(0.05)


def once(o, impl, prog, cap, calm):
    os.environ["RBIRD"] = prog
    info = {"上限 MB": cap and round(cap / MB, 1), "换表": [], "重连": [], "其中建立": []}
    with lab.Lab() as l:
        a, p, f = (l.node(x) for x in "apf")
        ips = [f"192.0.2.{i + 10}" for i in range(PEERS + 1)]
        link(a, p, "o0", "o0", ["198.18.8.1/30"], ["198.18.8.2/30"], 1)
        link(a, f, "f0", "f0", ["192.0.2.1/24"], [x + "/24" for x in ips], 2)
        conf = head(1) + BFD + ospf(1) + "".join(f"protocol bgp s{i} {{ local 192.0.2.1 as 64500; neighbor {ips[i]} as {64510 + i}; hold time 240; error wait time 1, 2; connect retry time 1; connect delay time 1; ipv4 {{ import all; export none; }}; }}\n" for i in range(PEERS))
        x = nets(o.routes)[-1]
        conf += f"protocol bgp out {{ local 192.0.2.1 as 64500; neighbor {ips[-1]} as 64600; hold time 240; ipv4 {{ import none; add paths tx; export where net = {x[1]}.{x[2]}.{x[3]}.0/24; }}; }}\n"
        d = a.daemon(impl, conf, start=False)
        d.__class__ = Boxed
        g = Group("tight")
        g.set("memory.swap.max", 0)
        if cap:
            g.set("memory.max", int(cap))
        d.inside(g)
        n = p.daemon("bird", head(2) + "debug protocols { events, states };\n" + BFD + ospf(2))
        d.start()
        pid = d.pid()
        lab.wait_until("邻居", lambda: "Full/" in n("show ospf neighbors").text and "Up" in n("show bfd sessions").text, 60)
        states = [f"{f.dir}/s{i}" for i in range(PEERS)]
        load = lambda i: json.load(open(states[i])) if os.path.exists(states[i]) else {"sent": {}, "ups": 0, "drops": 0}
        for i, s in enumerate(states):
            f.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "swap.py"), "sender", ips[i], str(64510 + i), "192.0.2.1", str(o.routes), s], cwd="/", output=f"{f.dir}/err{i}")
        f.ask(op="spawn", argv=["python3", "-B", os.path.abspath(__file__), "watch", ips[-1], "64600", "192.0.2.1", f"{f.dir}/watch"], cwd="/", output=f"{f.dir}/errw")
        dead = lambda: d.pid() != pid

        def seen(v, who=range(PEERS), since=0):
            """这几路最后一条前缀都收到了第 v 版:最晚那路的时刻;没齐是 None。"""
            x = json.load(open(f"{f.dir}/watch")) if os.path.exists(f"{f.dir}/watch") else {}
            y = [x.get(str(64510 + i), [None, 0]) for i in who]
            return max(t for _, t in y) if every(y, lambda x: x[0] == v and x[1] > since, len(who)) else None

        def wait(what, fn, most=240):
            t = time.monotonic()
            while not fn():
                if dead():
                    raise lab.Fail("进程没了")
                if time.monotonic() - t > most:
                    raise lab.Fail(f"{most} 秒还没{what}")
                time.sleep(0.02)
            return time.monotonic()

        def rest(v):
            wait("备好下一版", lambda: every(range(PEERS), lambda i: load(i).get("ready") == v + 1, PEERS))
            time.sleep(2)

        stat = lambda: {k: int(v) for k, v in (y.split() for y in g.get("memory.stat").splitlines())}
        level = lambda: next((y.split()[2] for y in d("show status load").text.split("\n")[:1]), "?") if impl == "rbird" else "-"

        def now():
            """同一刻:进程自己的常驻和控制组的账两边都记,各说各的会对不上。"""
            s, t = stat(), open(f"/proc/{pid}/status").read()
            kb = lambda k: int(re.search(rf"^{k}:\s+(\d+)", t, re.M)[1]) * 1024
            return {"进程常驻": round(kb("VmRSS") / MB, 1), "其中匿名": round(kb("RssAnon") / MB, 1), "组占用": round(int(g.get("memory.current")) / MB, 1), "组 anon": round(s["anon"] / MB, 1), "组里大页": round(s.get("anon_thp", 0) / MB, 1), "套接字": round(s["sock"] / MB, 1)}

        alive = True
        try:
            t0 = time.monotonic()
            wait("进表", lambda: seen(0))
            info["收全表"] = round(time.monotonic() - t0, 2)
            rest(0)
            l0 = cpu()
            for v in (1, 2):
                t0 = time.monotonic()
                for s in states:
                    with open(s + ".cmd.new", "w") as fh:
                        fh.write(str(v))
                    os.rename(s + ".cmd.new", s + ".cmd")
                wait("进表", lambda: seen(v))
                info["换表"].append(round(seen(v) - t0, 2))
                rest(v)
            info["换表后 MB"] = now()
            for k in range(PEERS + 1):
                who = range(PEERS) if k == PEERS else [k]
                ups = {i: load(i)["ups"] for i in who}
                t0 = time.monotonic()
                for i in who:
                    d(f"restart s{i}")
                wait("重连收齐", lambda: every(who, lambda i: f"up{ups[i] + 1}" in load(i)["sent"], len(who)) and seen(2, who, t0))
                t = seen(2, who, t0)
                info["重连"].append(round(t - t0, 2))
                info["其中建立"].append(round(max(load(i)["at"] for i in who) - t0, 2))
                if k == PEERS:
                    info["全部重连刚收齐 MB"] = now()
                else:
                    rest(2)
            l1 = cpu()
            info["被宿主拿走"] = round((l1[0] - l0[0]) / max(1, l1[1] - l0[1]), 4)
            # 停手:多久退出"高"
            t0, out = time.monotonic(), None
            while time.monotonic() - t0 < 75:
                bad = level() in ("high", "critical")
                if bad:
                    out = None
                elif out is None:
                    out = round(time.monotonic() - t0, 1)
                time.sleep(0.5)
            info["停手后几秒退出高"] = out
            info["停手 75 秒后 MB"] = now()
            if calm:
                track, t0 = [], time.monotonic()
                while (t := time.monotonic() - t0) < 900:
                    track.append((t, int(g.get("memory.current"))))
                    near = [y for s, y in track if s >= t - 120]
                    if t >= calm and max(near) - min(near) <= max(near) / 100:
                        break
                    time.sleep(5)
                info["稳定占用 MB"], info["稳定时 MB"] = round(track[-1][1] / MB, 1), now()
            info["摘要"] = [digest(d, f"s{i}") for i in range(PEERS)]
        except (lab.Fail, OSError) as e:
            info["停在"], alive = str(e)[:200], not dead()
        ev, top = g.events(), int(g.get("memory.peak"))
        info["峰值 MB"], info["离上限"] = round(top / MB, 1), cap and round(1 - top / cap, 3)
        info["碰到上限次数"], info["被杀"] = ev["max"], ev["oom_kill"] or dead()
        info["到过的级别"] = sorted(set(re.findall(r"Load level \w+: memory (\w+)", d.log())))
        info["会话断过"] = sum(load(i)["drops"] for i in range(PEERS)) - 2 * PEERS
        lost = n.log()
        info["OSPF 断过"], info["BFD 断过"] = lost.count("changed state from Full"), len(re.findall(r"Session to .* removed|changed state from Up", lost))
        info["THP_enabled"] = (re.search(r"THP_enabled:\s+(\d)", open(f"/proc/{pid}/status").read()) or [0, "?"])[1] if alive else "?"
        if d.pid():
            d.stop(timeout=60)
    os.rmdir(g.path)
    return info


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--routes", type=int, default=500000)
    ap.add_argument("--measure")
    ap.add_argument("--calm", type=int, default=300)
    ap.add_argument("--base")
    ap.add_argument("--times", type=int, default=3)
    ap.add_argument("--keep", help="跑过的存在这里,接着跑")
    ap.add_argument("--budget", type=int, default=100000, help="过了这么多秒就不再开新的一遍")
    ap.add_argument("progs", nargs="+")
    o = ap.parse_args()
    show = lambda i: json.dumps({k: v for k, v in i.items() if k != "摘要"}, ensure_ascii=False)
    if o.measure:
        out = json.load(open(o.measure)) if os.path.exists(o.measure) else {}
        for x in o.progs:
            name, _, prog = x.partition("=")
            if name in out:
                continue  # 一场不够,下一场接着量剩下的
            i = out[name] = once(o, "bird" if name == "bird" else "rbird", prog, None, o.calm)
            print("量", name, show(i), flush=True)
            with open(o.measure, "w") as fh:
                json.dump(out, fh, ensure_ascii=False)
        return
    base = json.load(open(o.base))
    got = json.load(open(o.keep)) if o.keep and os.path.exists(o.keep) else {}
    clean = lambda v: [i for i in v if i.get("被宿主拿走", 1) <= STOLEN]
    begun, turn = time.monotonic(), 0
    while time.monotonic() - begun < o.budget:
        # 挑有效遍数最少的那份,轮着来
        todo = [x for x in o.progs if len(clean(got.get(x, []))) < o.times and len(got.get(x, [])) < o.times * 3]
        if not todo:
            break
        x = min(todo[turn % len(todo):] + todo[:turn % len(todo)], key=lambda x: len(clean(got.get(x, []))))
        turn += 1
        spec, _, how = x.rpartition("@")
        name, _, prog = spec.partition("=")
        cap = {"free": lambda: None, "1.2": lambda: base[name]["稳定占用 MB"] * MB * 1.2, "bird": lambda: base["bird"]["稳定占用 MB"] * MB}[how]()
        i = once(o, "rbird", prog, cap, 0)
        i["摘要相同"] = json.dumps(i.pop("摘要", None)) == json.dumps(base[name]["摘要"])
        got.setdefault(x, []).append(i)
        print(f"{name}@{how} 第 {len(got[x])} 遍{'' if clean([i]) else '(用时作废)'}", show(i), flush=True)
        if o.keep:
            json.dump(got, open(o.keep, "w"), ensure_ascii=False)
    mid = lambda v: sorted(v)[len(v) // 2]
    times = lambda v, key: [t for i in clean(v) for t in i[key]]
    # 建立会话要等多久由计时器定,和限不限内存无关,却能占去重连的一大半;五路同断只占六次里的一次,看总的中位看不见它。两样都单列
    parts = {"建立之后": lambda i: [round(x - y, 2) for x, y in zip(i["重连"], i["其中建立"])], "五路同断": lambda i: i["重连"][PEERS:], "五路同断建立之后": lambda i: [round(x - y, 2) for x, y in zip(i["重连"][PEERS:], i["其中建立"][PEERS:])]}
    bad = 0
    for key, v in got.items():
        spec, _, how = key.rpartition("@")
        name = spec.partition("=")[0]
        if how == "free":
            continue
        ref = got.get(spec + "@free", [])
        # 1、2、5 有一遍不过就是不达标;都过但遍数不够是判不清,不拿一两遍当过。3、4 看用时,有效遍数不够时过不过都不作数
        ran, enough = len(v) >= o.times, len(clean(v)) >= o.times and len(clean(ref)) >= o.times
        rows = {
            "1 没被杀、没碰到上限、没到危急": every(v, lambda i: not i["被杀"] and i["碰到上限次数"] == 0 and "critical" not in i["到过的级别"], 1),
            "2 会话、OSPF、BFD 不断,路由相同": every(v, lambda i: not (i["会话断过"] + i["OSPF 断过"] + i["BFD 断过"]) and i["摘要相同"], 1),
            "4 停手后 60 秒内退出高": enough and every(clean(v), lambda i: i.get("停手后几秒退出高") is not None and i["停手后几秒退出高"] <= 60, o.times),
            "5 峰值离上限至少 10%": every(v, lambda i: i["离上限"] >= 0.1, 1),
        }
        slow = []
        for what in ("换表", "重连"):
            x, y = times(v, what), times(ref, what)
            if x and y:
                slow.append((what, mid(x), mid(y), round(mid(x) / mid(y), 3)))
        rows["3 换表、重连不比不限内存慢 10% 以上"] = enough and len(slow) == 2 and every(slow, lambda s: s[3] <= 1.1, 2)
        print(f"== {name}@{how},{len(v)} 遍,用时有效 {len(clean(v))} 遍;用时(秒,限内存、不限、倍数)", slow, "" if enough else ",有效遍数不够,第 3、4 条判不清")
        for what, fn in parts.items():
            x, y = ([t for i in clean(w) for t in fn(i)] for w in (v, ref))
            if x and y:
                print(f"  另记 重连{what}:限内存 {mid(x)}({min(x)}–{max(x)}),不限 {mid(y)}({min(y)}–{max(y)})")
        for k in sorted(rows):
            said = ("达标" if rows[k] else "不达标") if enough else "判不清"
            if k[0] not in "34":
                said = "不达标" if not rows[k] else "达标" if ran else "判不清"
            print(f"  {said}", k)
            bad += said != "达标"
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    if sys.argv[1:2] == ["watch"]:
        watch(sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5])
    else:
        main()
