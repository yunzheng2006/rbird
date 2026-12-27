"""配置写法:注释与非 ASCII、没写 router id、接口模式、引号里的名字(可带 - . :)、空文件、两个 direct、默认 metric、常量求值、类型不符。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import exits  # noqa: E402

COVERS = ["CFG-003", "CFG-005", "CFG-016", "CFG-035", "CFG-036", "CFG-052", "CFG-057", "FLT-029", "FLT-031", "FLT-034"]
EMPTY_OK = {"变量除零": "-p 只查语法,运行时才会出错:退出 0、没有输出", "类型不符的比较": "同上", "不出错的对照:日志": "不出错就没有这句;出错的那份必须有,用例里查了"}
MUTATE = ('interface -"dum3*", "dum*"', 'interface "dum*"')

BASE = """log "log" all;
protocol device { }
"""
CONF = """# 行注释:中文、# 号、"引号"
/* 块注释
   protocol static x { 不该被解析 */
log "log" all; # 行尾注释
timeformat protocol iso long; timeformat route iso long; timeformat base iso long;
include "sessions/*.conf";
include "chain/*.conf";
include "nest/top.inc";
define KEEP = [ 198.18.0.0/16+ ];
protocol device 'dev-1' { description "带 # 号与中文 /* 不是注释 */"; }
ipv4 table 'side-table';
protocol direct d1 { ipv4; interface -"dum3*", "dum*", "eth0"; }
protocol direct d2 { ipv4; interface -"eth*", "dum1", "?um2"; }
protocol direct d4 { ipv4 { table 'side-table'; preference 239; }; interface "dum*", -"dum3*"; }  # 否定写在后面不起作用:先中先得
protocol direct d5 { ipv4 { table 'side-table'; preference 238; }; interface "-dum3*", "dum*"; }  # 减号写在引号里也是否定
protocol direct d3 { ipv4 { table 'side-table'; }; }
filter 'my-filter' {
  if net.type = NET_IP4 && !(net ~ KEEP) then reject;
  accept;
}
protocol static 'st-1' { ipv4 { import filter 'my-filter'; }; route 198.18.99.0/24 unreachable; route 203.0.113.0/24 unreachable; }
protocol kernel k { ipv4 { export filter 'my-filter'; }; kernel table 3100; }
"""
BAD = {
    "除零": "define A = 1 / 0;\n",
    "过滤器里常量除零": "filter f { if 1 / 0 = 1 then accept; reject; }\n",
    "变量除零": "function f(int a) -> int { return 1 / a; }\nfilter g { if f(0) = 1 then accept; reject; }\n",
    "类型不符的比较": 'filter f { if net.len = "x" then accept; reject; }\n',
    "小于的类型不符": 'filter f { if net.len < "x" then accept; reject; }\n',
    "加法类型不符": 'define A = 1 + "x";\n',
    "赋值类型不符": "filter f { bgp_local_pref = 1.2.3.4; accept; }\n",
    "函数参数个数": "function f(int a) -> int { return a; }\nfilter g { if f() = 1 then accept; reject; }\n",
}


# 通配要按名字的次序读:每个文件用到前一个里定义的。打乱了建:内存文件系统列目录时后建的在前,顺着、倒着建都可能碰巧列成正序
CHAIN = {f"chain/{i:02d}.conf": "define C00 = 1;\n" if i == 0 else f"define C{i:02d} = C{i - 1:02d} * 2 + {i % 3};\n" for i in (k * 7 % 16 for k in range(16))}
# 相对路径从所在的文件算起,不是从主配置或当前目录:三处都有 leaf.inc,各写各的
NEST = {"nest/top.inc": 'include "deep/mid.inc";\ninclude "leaf.inc";\n', "nest/deep/mid.inc": 'include "leaf.inc";\n',
        "nest/deep/leaf.inc": "define DEEP = 71;\n", "nest/leaf.inc": "define NEAR = 72;\n", "leaf.inc": "define WRONG = 73;\n"}


def run(t):
    a = t.lab.node("a")
    a.dummy("dum1", "198.18.1.1/24")
    a.dummy("dum2", "198.18.2.1/24")
    a.dummy("dum30", "198.18.3.1/24")
    a.dummy("eth0", "192.0.2.77/24")
    d = t.dut(a, CONF, files={"sessions/00-empty.conf": "# 只有注释\n", "sessions/01-zero.conf": "", **CHAIN, **NEST})
    time.sleep(1.5)
    t.routes("路由", d("show route table all").raw)
    t.rec("内核", a.routes(3100))
    t.rec("include 的次序与相对路径", "\n".join(f"{x} => {d('eval ' + x).raw}" for x in ("C00", "C15", "DEEP", "NEAR", "WRONG")))
    exits(t, d, ("show", "protocols"), ("show", "protocols", "'st-1'"), ("show", "protocols", "all", "'dev-1'"), ("show", "route", "table", "'side-table'"),
          ("show", "route", "filter", "'my-filter'"), ("disable", "'st-1'"), ("show", "protocols", '"st*"'), ("enable", "'st-1'"))
    # 没写 router id:按接口地址选
    t.rec("router id", [x for x in d("show status").text.split("\n") if "Router ID" in x])
    for w, act in (("换个更小的地址", lambda: a.ip("addr add 10.9.9.9/32 dev dum2")), ("环回口上的", lambda: a.ip("addr add 10.1.1.1/32 dev lo"))):
        act()
        d.stop()
        d.start()
        t.rec("router id:" + w, [x for x in d("show status").text.split("\n") if "Router ID" in x])
    for w, x in BAD.items():
        d.write(BASE + "router id 192.0.2.1;\n" + x, "try.conf")
        r = a.run([os.path.abspath(d.bin), "-p", "-c", f"{d.dir}/try.conf"])
        t.rec(w, f"[{r['rc']}] " + re.sub(r", expecting .*", "", re.sub(r"^\S*bird: ", "bird: ", r["err"].replace(d.dir, "<目录>"), flags=re.M)))
    # 加载时看不出、跑起来才错的:除数是变量,对 /24 正好是 0。对照那份除数是 1,那句日志必须跟着没有,证明量得到
    for what, base in (("运行时出错", 24), ("不出错的对照", 23)):
        at = len(d.log())
        d.write(BASE + f"router id 192.0.2.1;\nprotocol static st9 {{ ipv4 {{ import filter {{ int x = net.len - {base}; if 1 / x = 5 then reject; accept; }}; }}; route 198.18.7.0/24 unreachable; }}\n")
        r = d("configure")
        t.rec(what + ":应答", r.raw.replace(d.dir, "<目录>"))
        if r.code not in (3, 4):
            raise AssertionError(f"{what}:配置没装上,下面查了等于没查:{r.raw}")
        time.sleep(1)
        got = d("show route protocol st9")
        t.routes(what + ":路由", got.raw)
        new = [re.sub(r"^\S+ \S+ ", "", x).replace(d.dir, "<目录>") for x in d.log()[at:].split("\n")]
        if not any("Reconfigured" in x for x in new):
            raise AssertionError(f"{what}:日志没进文件,下面查了等于没查:{new}")
        bad = sorted({x for x in new if "filters, line" in x})
        if (bool(bad), "198.18.7.0/24" in got.text) != ((True, False) if base == 24 else (False, True)):
            raise AssertionError(f"{what}:出错的日志是 {bad},路由是 {got.raw}")
        t.rec(what + ":日志", "\n".join(bad))
