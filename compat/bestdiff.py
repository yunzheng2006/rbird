#!/usr/bin/env python3
"""上线前的逐台对照:各表每个前缀的最优路由,以及内核里各表的路由,官方与 rbird 必须逐条相同。只读。

  compat/bestdiff.py dump 控制口 目录        存下一份(在跑守护进程的那个网络命名空间里执行)
  compat/bestdiff.py diff 目录一 目录二      比较;有任何不同就列出来并返回 1
  compat/bestdiff.py check rbird 配置文件    用这台的真实配置跑 `rbird -p`:报错,或触发阻断的警告(行为与官方有意不同、会影响转发),返回 1

比的内容:最优路由的类型、来源协议、优先级、下一跳、全部属性;内核路由的全部字段。不比时间。目录里含真实配置的内容,不得进仓库。
"""
import json
import os
import re
import socket
import subprocess
import sys

HEAD = re.compile(r"(\S+)?\s+(unicast|unreachable|blackhole|prohibit|\S+) \[(\S+) [^\]]*\](?: \* | )?(.*)$")


def ask(path, cmd):
    """一条命令,逐行给出应答文字。"""
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(600)
    s.connect(path)
    f = s.makefile("rwb")

    def lines():
        while True:
            x = f.readline()
            if not x:
                raise SystemExit("控制口断开,应答不完整")
            x = x.decode(errors="replace").rstrip("\n")
            m = re.match(r"(\d{4})([ -])(.*)", x)
            yield (int(m[1]) if m else None), (m[3] if m else x[1:])
            if m and m[2] == " ":
                return

    for _ in lines():
        pass
    for c in ("restrict", cmd):
        f.write(c.encode() + b"\n")
        f.flush()
        for code, text in lines():
            if code and code >= 8000 and code != 8001:
                raise SystemExit(f"{c}:{code} {text}")
            if c == cmd:
                yield text
    s.close()


def best(path):
    """{表: {前缀: 最优路由的全文}}。"""
    out, table, net, cur = {}, None, None, None
    for x in ask(path, "show route table all primary all"):
        if m := re.fullmatch(r"Table (\S+):", x):
            table, net, cur = out.setdefault(m[1], {}), None, None
        elif (m := HEAD.match(x)) and not x.startswith("\t"):
            net = m[1] or net
            if net in table:
                raise SystemExit(f"{net} 出现两次")
            cur = table[net] = [f"{m[2]} [{m[3]}] {m[4].strip()}"]
        elif x.strip() and cur is not None:
            cur.append(x.strip())
    return {t: {n: "\n".join(v) for n, v in r.items()} for t, r in out.items()}


def kernel():
    out = {}
    for af in ("-4", "-6"):
        r = subprocess.run(["ip", af, "-j", "-d", "route", "show", "table", "all"], capture_output=True, text=True, check=True)
        for x in json.loads(r.stdout or "[]"):
            if x.get("protocol") != "bird":
                continue
            if "nexthops" in x:
                x["nexthops"] = sorted(x["nexthops"], key=lambda h: json.dumps(h, sort_keys=True))
            k = f"{af} 表 {x.get('table', 'main')} {x['dst']} metric {x.get('metric', 0)}"
            out.setdefault(k, []).append(json.dumps(x, sort_keys=True))
    return {k: "\n".join(sorted(v)) for k, v in out.items()}


# 出现就不换:官方与 rbird 会发出不同的下一跳
BLOCK = re.compile(r"bgp_next_hop")


def main():
    a = sys.argv[1:]
    if len(a) == 3 and a[0] == "check":
        r = subprocess.run([a[1], "-p", "-c", a[2]], capture_output=True, text=True)
        lines = [x for x in r.stderr.split("\n") if x.strip()]
        block = [x for x in lines if BLOCK.search(x)]
        for x in lines:
            print(("阻断:" if x in block else "提示:") + x)
        print(f"退出码 {r.returncode},阻断 {len(block)} 条")
        sys.exit(bool(r.returncode or block))
    if len(a) == 3 and a[0] == "dump":
        os.makedirs(a[2], exist_ok=True)
        for name, v in (("best", best(a[1])), ("kernel", kernel())):
            with open(f"{a[2]}/{name}.json", "w") as f:
                json.dump(v, f, ensure_ascii=False)
            n = sum(map(len, v.values())) if name == "best" else len(v)
            print(f"{name}:{n} 条")
            if not n:
                raise SystemExit("一条都没有,不能拿来比")
        return
    if len(a) != 3 or a[0] != "diff":
        raise SystemExit(__doc__)
    x, y = ({n: json.load(open(f"{d}/{n}.json")) for n in ("best", "kernel")} for d in a[1:])
    flat = lambda v: {**{f"[{t}] {n}": r for t, ns in v["best"].items() for n, r in ns.items()}, **{f"[内核] {k}": r for k, r in v["kernel"].items()}, **{f"[表] {t}": "有" for t in v["best"]}}
    p, q = flat(x), flat(y)
    if not p or not q:
        raise SystemExit("有一边是空的,不能比")
    bad = sorted(k for k in p.keys() | q.keys() if p.get(k) != q.get(k))
    for k in bad[:200]:
        print(f"{k}\n  - " + p.get(k, "没有").replace("\n", "\n    ") + "\n  + " + q.get(k, "没有").replace("\n", "\n    "))
    print(f"比了 {len(p.keys() | q.keys())} 条,不同 {len(bad)} 条")
    sys.exit(bool(bad))


if __name__ == "__main__":
    main()
