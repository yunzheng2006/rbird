#!/usr/bin/env python3
"""全量逐条比对:真实全表两路经 BGP 会话灌进去,表里每条路由(含落选的)的全部属性、内核、发给对端的,
官方与 rbird 必须一条不差。

只在有独立内核的实验机里跑,一次一个。数据是 mrt_feed 的 prep 做好的,不进仓库:
  unshare -n python3 compat/bench/alldiff.py run <mrt_feed> <数据目录> <编号,编号> <被测程序> <输出目录>
       [--set 'shards=1,…'] [--change 前缀] [--drop 前缀] [--lost 前缀@协议] [--no-kernel]
  python3 compat/bench/alldiff.py diff <目录一> <目录二>      有任何不同就列出来并返回 1
  python3 compat/bench/alldiff.py pick <目录>                 从表里挑三个,依次给 --change、--drop、--lost 用

`run` 灌完第一路、第二路后各记一次条数和常驻内存(先读内存再查条数,是同一时刻的),再存:
  table.<表>   每条路由一行,前缀、来源、是否当选、优先级、下一跳、全部属性;只去掉时间
  kernel.4/6   内核表 100 的每条路由
  sent.<对端>  这个对端眼下收到的每条路由,报文里的原样属性
  counts.json  条数、内存、各文件的行数和校验
故意改坏,用来确认比得出来:`--change` 给一个前缀的路由都多加一个团体;`--drop` 拒收一个前缀;`--lost` 只给某个
协议送来的那条加团体,挑落选的——它不进内核、不外发,只有逐条比表才看得见。
"""
import argparse
import hashlib
import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

HEAD = re.compile(r"(\S+)?\s+(\S+) +\[(\S+) (?:\d{4}-\d\d-\d\d)?\s?(?:\d\d:\d\d:\d\d(?:\.\d+)?)?( ?from \S+)?\](.*)$")
COUNT = re.compile(r"(\d+) of (\d+) routes for (\d+) networks in table (\S+)")
SORT = ["sort", "-S", "1G"]
ENV = {**os.environ, "LC_ALL": "C"}


def sorted_file(path):
    """往里写,关掉时排好序。"""
    p = subprocess.Popen([*SORT, "-T", os.path.dirname(path), "-o", path], stdin=subprocess.PIPE, text=True, env=ENV)
    return p


def close(p):
    p.stdin.close()
    if p.wait():
        raise SystemExit("排序失败")


def ask(path, cmd):
    """向控制口发一条命令,逐行给出应答;边收边给,全表不必放进内存。"""
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(600)
    s.connect(path)
    f = s.makefile("rwb", 1 << 20)

    def reply():
        while True:
            x = f.readline()
            if not x:
                raise SystemExit("控制口断开,应答不完整")
            x = x.decode(errors="replace").rstrip("\n")
            m = re.match(r"(\d{4})([ -])", x)
            if m and int(m[1]) >= 8000:
                raise SystemExit(f"{cmd}:{x}")
            yield x[5:] if m else x[1:]
            if m and m[2] == " ":
                return

    for _ in reply():
        pass
    f.write(cmd.encode() + b"\n")
    f.flush()
    yield from reply()
    s.close()


def table(sock, name, path):
    """整张表,每条路由一行。返回 (路由条数, 前缀个数)。"""
    p = sorted_file(path)
    net, cur, routes, nets = None, None, 0, 0

    def flush():
        if cur:
            p.stdin.write("\t".join(cur) + "\n")

    for x in ask(sock, f"show route table {name} all"):
        if x.startswith("Table ") or not x.strip():
            continue
        m = None if x[0] == "\t" else HEAD.match(x)
        if m:
            flush()
            if m[1]:
                net = m[1]
                nets += 1
            routes += 1
            cur = [net, f"{m[2]} [{' '.join(filter(None, (m[3], (m[4] or '').strip())))}]{m[5].rstrip()}"]
        elif cur is None:
            raise SystemExit(f"看不懂:{x!r}")
        else:
            cur.append(x.strip())
    flush()
    close(p)
    return routes, nets


def digest(path):
    h, n = hashlib.sha256(), 0
    with open(path, "rb") as f:
        while b := f.read(1 << 20):
            h.update(b)
            n += b.count(b"\n")
    return {"lines": n, "sha256": h.hexdigest()}


ROA = """roa4 table r4; roa6 table r6;
protocol rpki cache { roa4 { table r4; }; roa6 { table r6; }; remote 127.0.0.1 port 3323; retry 5; refresh 900; expire 172800; transport tcp; }
"""
ROA_CHECK = """  case net.type {
    NET_IP4: if roa_check(r4, net, bgp_path.last) = ROA_INVALID then reject;
    NET_IP6: if roa_check(r6, net, bgp_path.last) = ROA_INVALID then reject;
  }
"""


def count_roa(path):
    """(v4, v6) 各有多少条不同的 ROA。"""
    b, i, s = open(path, "rb").read(), 0, {4: set(), 6: set()}
    while i < len(b):
        n = 7 + b[i + 6]
        s[b[i]].add(b[i : i + n])
        i += n
    return len(s[4]), len(s[6])


def run(a):
    import full

    full.guard()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    out = os.path.abspath(a.out)
    os.makedirs(out, exist_ok=True)
    full.sh("ip link set lo up; ip link add d0 type dummy; ip link set d0 up; ip addr add 198.51.100.254/24 dev d0; ip -6 addr add 2001:db8::ff/64 dev d0 nodad")
    for i in (1, 10, 11, 20, 21):
        full.sh(f"ip addr replace 192.0.2.{i}/32 dev lo")
    conf = full.CONF % {"kernel": "" if a.no_kernel else full.KERNEL}
    few = "net.len = 26 && bgp_path.len = 2"
    if few not in conf:
        raise SystemExit("full.py 里的挑选条件换过了")
    conf = conf.replace(few, "net.len = 20 && bgp_path.len = 3")  # 原来的条件一条也选不中
    bad = ""
    if a.change:
        bad += f"  if net = {a.change} then bgp_community.add((64496, 4242));\n"
    if a.drop:
        bad += f"  if net = {a.drop} then reject;\n"
    if a.lost:
        n, p = a.lost.split("@")
        bad += f'  if net = {n} && proto = "{p}" then bgp_community.add((64496, 4243));\n'
    conf = conf.replace("  bgp_large_community.add((MYAS, 1, 7));\n", "  bgp_large_community.add((MYAS, 1, 7));\n" + bad)
    if bad and bad not in conf:
        raise SystemExit("没改进配置里")
    d = tempfile.mkdtemp()
    if a.roa:
        tab, first = "ipv4 table igp4;", "  if bad() then reject;\n"
        if conf.count(tab) != 1 or conf.count(first) != 1:
            raise SystemExit("full.py 里的配置换过了")
        conf = conf.replace(tab, ROA + tab).replace(first, first + ROA_CHECK)
        got = count_roa(a.roa)
    with open(d + "/b.conf", "w") as f:
        f.write(conf)

    def feed(ip, asn, *o):
        k = int(ip.rsplit(".", 1)[1]) - 9
        return full.Feed(a.feed, "peer", ip + ":179", asn, "46", f"203.0.113.{k}", f"2001:db8:f::{k}", *o)

    core = [feed(f"192.0.2.1{i}", 64496, f"file={a.data}/{n}", "lp=100", *([f"max={m}"] if (m := a.second if i and a.second else a.max) else [])) for i, n in enumerate(a.peers.split(","))]
    peer = [feed(f"192.0.2.2{i}", 65001 + i, "keep=1", *([f"slow={a.slow}"] if a.slow and not i else [])) for i in (0, 1)]
    roa = [full.Feed(a.feed, "rtr", "127.0.0.1:3323", os.path.abspath(a.roa))] if a.roa else []
    extra = []
    if a.set:
        with open(d + "/limits", "w") as f:
            f.write(a.set.replace(",", "\n"))
        extra = ["--limits", d + "/limits"]
    x = full.Dut(os.path.abspath(a.dut), d, "", extra, not a.no_kernel)
    sock, r = d + "/b.ctl", {"dut": os.path.basename(a.dut), "peers": f"{a.peers} max={a.max} second={a.second} roa={bool(a.roa)}", "set": a.set, "slow": a.slow, "change": a.change, "drop": a.drop, "lost": a.lost}

    def count():
        v = {"mem_kb": x.mem(), "cpu_s": round(x.cpu(), 2)}  # CPU 从进程启动算起
        for t in ("master4", "master6"):
            m = COUNT.search("\n".join(ask(sock, f"show route table {t} count")))
            v[t] = {"routes": int(m[2]), "nets": int(m[3])}
        v["protocols"] = {}
        for p in ("core0", "core1", "peer0", "peer1"):
            t = "\n".join(ask(sock, f"show protocols all {p}"))
            v["protocols"][p] = re.findall(r"Routes:\s+(.*)", t)
        v["kernel"] = None if a.no_kernel else full.kernel()
        # 每个对端连上以来总共收到多少:整表重发过的话,会是好几倍
        for i, f in enumerate(peer):
            f.cmd("stats")
            n = [int(x) for x in f.want("stats")[1:]]
            v[f"received{i}"] = {k: dict(zip(("announce", "withdraw", "end_of_rib"), n[j : j + 3])) for j, k in ((0, "v4"), (3, "v6"))}
        return v

    try:
        for f in core + peer:
            f.want("connected", 60)
        x.settle()
        if a.roa:
            # ROA 先到齐:之后灌进来的路由不用再重过一遍
            end = time.time() + 90
            while True:
                n = [int(COUNT.search("\n".join(ask(sock, f"show route table {t} count")))[2]) for t in ("r4", "r6")]
                if n == list(got):
                    break
                if time.time() > end:
                    raise SystemExit(f"ROA 只有 {n},应为 {got}")
                time.sleep(0.5)
            x.settle(quiet=3)
            r["roa"] = {"n": n, "mem_kb": x.mem(), "cpu_s": round(x.cpu(), 2)}
            print(json.dumps({"roa": r["roa"]}), flush=True)
        for i, f in enumerate(core):
            t0 = time.time()
            f.cmd("announce")
            f.want("sent", 300)
            r[f"load{i + 1}_sent_s"] = round(time.time() - t0, 2)  # 对端发完;收得慢的一方会让它变长
            r[f"load{i + 1}_s"] = x.settle(quiet=3, limit=a.limit)  # 发完之后还忙了多久,用了多少 CPU
            r[f"load{i + 1}"] = count()
            if a.mem:
                with open(f"{out}/mem.load{i + 1}", "w") as g:
                    g.write(x.ctl("show memory") + open(f"/proc/{x.pid}/smaps_rollup").read() + open(f"/proc/{x.pid}/smaps").read())
            print(json.dumps({f"load{i + 1}": r[f"load{i + 1}"]}, ensure_ascii=False), flush=True)
        if a.rest:
            # 灌完那一刻的内存里有临时用的,停稳一阵再量一次
            c = x.cpu()
            time.sleep(a.rest)
            r["rested"] = {"secs": a.rest, "mem_kb": x.mem(), "cpu_s": round(x.cpu() - c, 2)}
            print(json.dumps({"rested": r["rested"], **{k: r[k] for k in ("load1_s", "load2_s")}}), flush=True)
        if a.mem:
            return
        for n in range(a.churn):
            # 两路会话断开,表全空,下一跳没人用满一分钟后收回编号,再原样宣告回来
            for i in (0, 1):
                x.ctl(f"disable core{i}")
            x.settle(quiet=3, limit=a.limit)
            time.sleep(62)
            x.ctl("restart ig2")
            time.sleep(1)
            left = [count()[t]["routes"] for t in ("master4", "master6")]
            if any(left):
                raise SystemExit(f"断开之后表里还有 {left}")
            for i, f in enumerate(core):
                x.ctl(f"enable core{i}")
                f.want("connected", 60)
                f.cmd("announce")
                f.want("sent", 300)
                x.settle(quiet=3, limit=a.limit)
            got = count()
            for t in ("master4", "master6"):
                if got[t] != r["load2"][t]:
                    raise SystemExit(f"第 {n + 1} 次重来后 {t}:{got[t]},原来 {r['load2'][t]}")
            print(f"第 {n + 1} 次断开重来完", flush=True)
        r["dump"] = {}
        for t in ("master4", "master6", "some4", "some6", *(("r4", "r6") if a.roa else ())):
            r["dump"][t] = table(sock, t, f"{out}/table.{t}")
        for i, f in enumerate(peer):
            f.cmd(f"dump {out}/sent.peer{i}")
            r["dump"][f"peer{i}"] = int(f.want("dumped", 300)[1])
        if not a.no_kernel:
            for v in "46":
                with open(f"{out}/kernel.{v}", "w") as f:
                    p = subprocess.Popen(["ip", f"-{v}", "route", "show", "table", "100"], stdout=subprocess.PIPE)
                    subprocess.run(SORT, stdin=p.stdout, stdout=f, env=ENV, check=True)
                    if p.wait():
                        raise SystemExit("读内核路由失败")
        # 存的必须与守护进程自己报的条数对得上,否则比的就不是全部
        for t in ("master4", "master6"):
            got, want = r["dump"][t], r["load2"][t]
            if (got[0], got[1]) != (want["routes"], want["nets"]) or not got[0]:
                raise SystemExit(f"{t}:存了 {got},守护进程报 {want}")
        x.settle()
        r["after_dump_kb"] = x.mem()
    except BaseException:
        print(open(d + "/out").read()[-3000:], x.ctl("show protocols"), file=sys.stderr)
        raise
    finally:
        x.p.terminate()
        x.p.wait(120)
        for f in core + peer + roa:
            f.p.kill()
    r["files"] = {f: digest(f"{out}/{f}") for f in sorted(os.listdir(out)) if f != "counts.json"}
    with open(out + "/counts.json", "w") as f:
        json.dump(r, f, ensure_ascii=False, indent=1)
    print(json.dumps(r["files"]), flush=True)


def diff(a):
    x, y = (json.load(open(f"{d}/counts.json")) for d in (a.one, a.two))
    bad = 0
    if x["peers"] != y["peers"]:
        raise SystemExit("灌的数据不同,不能比")
    for load in ("load1", "load2"):
        for k in ("master4", "master6", "kernel", "received0", "received1"):
            same = x[load][k] == y[load][k]
            bad += not same
            print(f"{load} {k}:{x[load][k]} / {y[load][k]}{'' if same else '  不同'}")
        print(f"{load} 峰值 {x[load]['mem_kb']['VmHWM'] / 1024:.0f} / {y[load]['mem_kb']['VmHWM'] / 1024:.0f} MB")
        print(f"{load} 常驻 {x[load]['mem_kb']['VmRSS'] / 1024:.0f} / {y[load]['mem_kb']['VmRSS'] / 1024:.0f} MB")
    if not x["files"] or x["files"].keys() != y["files"].keys():
        raise SystemExit("两边存的文件不一样多")
    for f, v in x["files"].items():
        if not v["lines"]:
            raise SystemExit(f"{f} 是空的,不能比")
        if v == y["files"][f]:
            print(f"{f}:{v['lines']} 条,逐字节相同")
            continue
        p = subprocess.Popen(["diff", f"{a.one}/{f}", f"{a.two}/{f}"], stdout=subprocess.PIPE, text=True, errors="replace")
        n = {"<": 0, ">": 0}
        for l in p.stdout:
            if l[0] in n:
                n[l[0]] += 1
                if sum(n.values()) <= a.show:
                    print("  " + l.rstrip()[:600])
        bad += 1
        print(f"{f}:{v['lines']} / {y['files'][f]['lines']} 条,只在前者 {n['<']},只在后者 {n['>']}  不同")
    print(f"结论:{'有 %d 项不同' % bad if bad else '全部相同'}")
    sys.exit(bool(bad))


def pick(a):
    """两路里都有的前缀取两个;再取一条落选的,写成 前缀@协议。"""
    both, lost, last = [], [], None
    with open(a.one + "/table.master4") as f:
        for l in f:
            net, head = l.split("\t", 2)[:2]
            if net == last and (not both or both[-1] != net):
                both.append(net)
            last = net
            m = re.search(r"\[(\S+)[^\]]*\](.)(.)", head + "  ")
            if m[3] != "*":
                lost.append(f"{net}@{m[1]}")
    print(both[len(both) // 3], both[len(both) * 2 // 3], lost[len(lost) // 2])


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    s = p.add_subparsers(dest="what", required=True)
    q = s.add_parser("run")
    for n in ("feed", "data", "peers", "dut", "out"):
        q.add_argument(n)
    q.add_argument("--set", default="")
    q.add_argument("--change", default="")
    q.add_argument("--drop", default="")
    q.add_argument("--lost", default="")
    q.add_argument("--max", type=int, default=0, help="每路每族只灌这么多条,试跑用")
    q.add_argument("--second", type=int, default=0, help="第二路每族最多灌这么多条;380000 约是每个 v4 前缀 1.35 条")
    q.add_argument("--roa", default="", help="另起一个 RTR 缓存,给出这个文件里的 ROA(格式见 mrt_feed.rs 的 vrp);条数到齐才灌路由")
    q.add_argument("--no-kernel", action="store_true")
    q.add_argument("--limit", type=int, default=400, help="每灌完一路最多等多少秒停稳")
    q.add_argument("--churn", type=int, default=0, help="灌完后两路会话断开、重新宣告这么多次再存")
    q.add_argument("--mem", action="store_true", help="只存内存明细,不比路由")
    q.add_argument("--rest", type=int, default=0, help="灌完停稳后再等这么多秒,另量一次内存")
    q.add_argument("--slow", type=int, default=0, help="第一个对端每秒最多收这么多字节")
    q.set_defaults(f=run)
    q = s.add_parser("diff")
    q.add_argument("one")
    q.add_argument("two")
    q.add_argument("--show", type=int, default=40)
    q.set_defaults(f=diff)
    q = s.add_parser("pick")
    q.add_argument("one")
    q.set_defaults(f=pick)
    a = p.parse_args()
    a.f(a)


if __name__ == "__main__":
    main()
