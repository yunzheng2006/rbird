"""flowspec 的报文:我方发出的规则逐字节一样(含长度超过 240、两字节长度的);对端发来写错的规则,日志、NOTIFICATION、别的规则照官方。"""
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from common import head, link  # noqa: E402
from rawbgp import msg  # noqa: E402

COVERS = ["M6-flow-dst", "M6-flow6-dst", "BGP-022"]
MUTATE = ("route flow4 { dport 1; };", "route flow4 { dport 2; };")
T = "connect delay time 1; connect retry time 1; error wait time 1, 1;"
LONG = " || ".join(f"= {k}" for k in range(1000, 1090))
CONF = head() + f"""flow4 table f4; flow6 table f6;
protocol static s4 {{ flow4 {{ table f4; }};
  route flow4 {{ dport 1; }};
  route flow4 {{ dst 10.0.0.0/8; src 10.1.0.0/17; proto 6, 17; port 1..5, 300; sport > 1023 && < 70 || != 9; icmp type 8; icmp code 0; tcp flags 0x02/0x02 && !0x10/0x10 || 0x12/0x3f; length >= 1500; dscp 46; fragment is_fragment && !dont_fragment; }};
  route flow4 {{ dst 0.0.0.0/0; }};
  route flow4 {{ dst 192.0.2.1/32; dport true 0; sport false 0; }};
  route flow4 {{ dst 192.0.2.0/24; dport {LONG}; }};
}}
protocol static s6 {{ flow6 {{ table f6; }};
  route flow6 {{ dst 2001:db8:1:2::/64 offset 32; src 2001:db8::/33; next header 58; icmp type 128; label 5..70000; fragment first_fragment; }};
  route flow6 {{ dst ::/0; }};
  route flow6 {{ dst 2001:db8::1/128 offset 127; }};
}}
protocol bgp up {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; passive; {T}
  flow4 {{ table f4; import all; export where source = RTS_STATIC; }}; flow6 {{ table f6; import all; export where source = RTS_STATIC; }}; }}
"""
CAPS = "010400010085" + "010400020085" + "41040000fbf5"
ORG = "40010100" + "40020602010000fbf5"


def attr(code, body):
    return f"90{code:02x}{len(body) // 2:04x}" + body


def upd(a):
    return msg(2, bytes.fromhex("0000" + f"{len(a) // 2:04x}" + a)).hex()


def reach(nlri, afi=1, nh="", extra=""):
    return upd(ORG + extra + attr(14, f"{afi:04x}85{len(nh) // 2:02x}{nh}00" + nlri))


def gone(nlri, afi=1):
    return upd(attr(15, f"{afi:04x}85" + nlri))


def r(body):
    n = len(body) // 2
    return (f"{n:02x}" if n < 240 else f"{0xf000 | n:04x}") + body


OK = r("0118c63364" + "058150")  # dst 198.51.100.0/24; dport 80
OK6 = r("012000" + "20010db8" + "058150")
BAD = {
    "好的": reach(OK), "好的 v6": reach(OK6, 2), "好的,带下一跳": reach(OK, 1, "c0000202"), "两条一起": reach(OK + r("0118cb0071" + "048106")), "撤一条": gone(OK), "撤一条没有的": gone(r("058163")),
    "空的": reach(""), "长度是 0": reach("00"), "长度超出": reach("20" + OK[2:]), "两字节长度写短的": reach("f00a" + OK[2:]), "两字节长度只有一半": reach("f0"),
    "未知的一项": reach(r("0e8101")), "第 0 项": reach(r("008101")), "次序反了": reach(r("058150" + "0118c63364")), "同一项两次": reach(r("058150058151")), "前缀 33 位": reach(r("0121c633640000")),
    "前缀后面有多余的位": reach(r("0117c63365")), "前缀少字节": reach(r("0118c633")), "没有结束标记": reach(r("0501500151")), "第一个带 and": reach(r("05c150")), "保留位": reach(r("058950")),
    "值太长": reach(r("03910001")), "dscp 两字节": reach(r("0b910001")), "端口四字节": reach(r("05a100000050")), "tcp flags 保留位": reach(r("098402")), "tcp flags 四字节": reach(r("09a100000002")),
    "fragment 高位": reach(r("0c8130")), "fragment 两字节": reach(r("0c910001")), "v4 里的 label": reach(r("0d8105")), "v6 偏移大于长度": reach(r("01202120010db8"), 2), "v6 前缀 129": reach(r("018100" + "00" * 17), 2),
    "v6 的 fragment 不分片": reach(r("0c8101"), 2), "v6 label 两字节": reach(r("0d910005"), 2), "先好后坏": reach(OK + r("0e8101")), "先坏后好": reach(r("0e8101") + OK), "撤一条写错的": gone(r("0e8101")),
    "很长的": reach(r("01180a0000" + "05" + "0101" * 700 + "8101")), "长到装不下一格": reach(r("01180a0000" + "05" + "0101" * 1900 + "8101")), "带流量动作": reach(OK, 1, "", "c010108006000000000000" + "8008fbf400000064"),
    "路径空的": upd("40010100" + "400200" + attr(14, "0001850000" + OK)),
}


def rules(x):
    """MP_REACH / MP_UNREACH 里的规则排好序,一条报文装几条、什么次序不作要求。"""
    rows = []
    for line in x.split("\n"):
        m = re.search(r"([89]0)0e(\w+)", line)
        if "收 UPDATE" not in line or not m:
            rows.append(line)
            continue
        body = bytes.fromhex(m[2])
        body = body[2 if m[1] == "90" else 1:]
        fam, d = body[:5].hex(), body[5:]
        while d:
            n, h = (d[0], 1) if d[0] < 240 else (int.from_bytes(d[:2], "big") & 0xfff, 2)
            rows.append(f"收 规则 {line[:m.start()]}{fam} {d[:h + n].hex()}")
            d = d[h + n:]
    return "\n".join(x for x in rows if x and not x.startswith("收 规则")) + "\n" + "\n".join(sorted(x for x in rows if x.startswith("收 规则")))


def run(t):
    import lab
    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"])
    d = t.dut(a, CONF)
    ready = lambda: lab.wait_until("等对端", lambda: (d("show protocols up").text.split("\n")[1].split() + ["", ""])[6] in ("Passive", "Active"), 20)

    def play(k, steps):
        f = f"{b.dir}/p{k}"
        with open(f, "w") as fh:
            json.dump([{"as": 64501, "id": "192.0.2.2", "hold": 90}, *steps], fh)
        pid = b.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "../rawbgp.py"), "192.0.2.2", "192.0.2.1", f, f + ".out"], cwd="/", output="/dev/null")["pid"]
        read = lambda: open(f + ".out").read() if os.path.exists(f + ".out") else ""
        return pid, read

    ready()
    pid, read = play("own", [["connect"], ["open", CAPS], ["ka"], ["recv", 3], ["close"]])
    lab.wait_until("演完", lambda: b.ask(op="poll", pid=pid)["rc"] is not None, 30)
    got = rules(read())
    if got.count("收 规则") != 8:
        raise lab.Short(f"应发 8 条规则:{got}")
    t.rec("我方发出的", got)
    t.routes("自己的规则", d("show route table f4").raw + d("show route table f6").raw)
    keep = reach(r("0118cb0071"))
    for k, (name, m) in enumerate(BAD.items()):
        if len(m) // 2 > 4096:
            raise lab.Fail(f"{name}:报文超过 4096 字节")
        ready()
        n = len(d.log())
        pid, read = play(k, [["connect"], ["open", CAPS], ["ka"], ["recv", 0.6], ["send", keep], ["wait", 0.3], ["mark", "送出"], ["send", m], ["recv", 1.0], ["wait", 1.5], ["close"]])
        lab.wait_until("送出", lambda: "== 送出" in read() or "完" in read(), 20)
        time.sleep(0.7)
        up = "Established" in d("show protocols up").text
        rt = d("show route table f4 protocol up all").raw + d("show route table f6 protocol up all").raw
        lab.wait_until("演完", lambda: b.ask(op="poll", pid=pid)["rc"] is not None, 20)
        t.rec(name + ":对端收到", rules(read().split("== 送出\n")[-1]))
        t.rec(name + ":会话还在", up)
        t.routes(name + ":路由", rt)
        t.rec(name + ":日志", "\n".join(re.sub(r"^\S+ \S+ ", "", x) for x in d.log()[n:].split("\n") if re.search("<(WARN|ERR|RMT|BUG)>", x)))
