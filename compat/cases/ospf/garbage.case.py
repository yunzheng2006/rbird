"""邻居地址发来的坏 OSPF 与 BFD 报文:丢掉、记日志,邻居与会话不断,进程不受影响。"""
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

COVERS = []
MUTATE = ("hello 2;", "hello 3;")
EMPTY_OK = {"对端看到 BFD 掉过": "一次都不许掉;结尾真断一次,看不到就报错"}
IF = "type ptp; cost 10; hello 2; dead 20; bfd yes;"
BFD = 'protocol bfd { interface "*" { min rx interval 300 ms; min tx interval 300 ms; multiplier 5; }; }\n'
conf = lambda n, extra="": head(n) + extra + BFD + f"""protocol static s {{ ipv4; route 198.18.{n}.0/24 unreachable; }}
protocol ospf v2 o4 {{ ipv4 {{ import all; export where source = RTS_STATIC; }}; area 0 {{ interface "eth0" {{ {IF} }}; }}; }}
protocol ospf v3 o6 {{ ipv6 {{ import all; export none; }}; area 0 {{ interface "eth0" {{ {IF} }}; }}; }}
"""
SEND = r"""
import json, socket, struct, sys, time
def csum(b):
    b += b"\0" * (len(b) % 2)
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16: s = (s & 65535) + (s >> 16)
    return ~s & 65535
RID = socket.inet_aton("192.0.2.2")
def v2(typ, body, length=None, ver=2, area=0, au=0, bad=False, rid=RID):
    h = struct.pack("!BBH4sIHH", ver, typ, 24 + len(body) if length is None else length, rid, area, 0, au)
    c = csum(h + body) ^ (0x55 if bad else 0)
    return h[:12] + struct.pack("!H", c) + h[14:] + b"\0" * 8 + body
hello = lambda mask=0xfffffffc, hi=2, dead=20: struct.pack("!IHBBI", mask, hi, 2, 1, dead) + b"\0" * 8 + socket.inet_aton("192.0.2.1")
lsa = lambda n: struct.pack("!HBB4s4sIHH", 1, 2, 1, RID, RID, 0x80000005, 0, n)
P = {
 "空": b"", "只有 10 字节": b"\2\1" + b"\0" * 8, "版本 9": v2(1, hello(), ver=9), "长度大于实际": v2(1, hello(), length=900), "长度小于头": v2(1, hello(), length=8),
 "校验和错": v2(1, hello(), bad=True), "别的区域": v2(1, hello(), area=7), "带口令": v2(1, hello(), au=1), "类型 9": v2(9, b"\0" * 20), "路由器编号与本机相同": v2(1, hello(), rid=socket.inet_aton("192.0.2.1")),
 "hello 太短": v2(1, b"\0" * 4), "hello 间隔不同": v2(1, hello(hi=7)), "DBD 太短": v2(2, b"\0" * 3), "请求半条": v2(3, b"\0" * 7),
 "更新:说有 5000 条": v2(4, struct.pack("!I", 5000)), "更新:LSA 长度 5": v2(4, struct.pack("!I", 1) + lsa(5)), "更新:LSA 长度 60000": v2(4, struct.pack("!I", 1) + lsa(60000)), "确认半条": v2(5, b"\0" * 11),
}
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, 89); s.bind(("192.0.2.2", 0)); s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 1)
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("192.0.2.2", 50001)); u.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 255)
B = {"BFD 空": b"", "BFD 半个": b"\x20\xc0\5", "BFD 版本 7": b"\xe0\xc0\5\x18" + b"\1" * 20, "BFD 长度 200": b"\x20\xc0\5\xc8" + b"\1" * 20, "BFD 倍数 0": b"\x20\xc0\0\x18" + b"\1" * 20, "BFD 对不上的编号": b"\x20\xc0\5\x18" + b"\x77" * 8 + b"\0" * 12}
n = sys.argv[1]
if n == "list": print(json.dumps([*P, *B]))
elif n in P:
    for _ in range(int(sys.argv[2]) if len(sys.argv) > 2 else 1): s.sendto(P[n], ("192.0.2.1", 0))
else: u.sendto(B[n], ("192.0.2.1", 3784))
"""


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"])
    d, p = t.dut(a, conf(1)), t.peer(b, conf(2, "debug protocols { events };\n"))
    up = lambda x: x("show ospf neighbors").text.count("Full/") == 2 and x("show bfd sessions").text.count("Up") >= 2
    lab.wait_until("邻居", lambda: up(d) and up(p) and "198.18.1.0" in p("show route").text and "198.18.2.0" in d("show route").text, 60)
    time.sleep(1)
    with open(f"{b.dir}/send.py", "w") as f:
        f.write(SEND)
    go = lambda x: b.sh(["python3", f"{b.dir}/send.py", x])
    pid, mark = d.pid(), len(p.log())
    for x in json.loads(go("list")):
        n = len(d.log())
        go(x)
        time.sleep(1.2)  # 官方每秒只记一条(攒 5 条),发得慢才看得到每条的原文
        t.rec(x, "\n".join(sorted({re.sub(r"^\S+ \S+ ", "", y) for y in d.log()[n:].split("\n") if re.search("<(WARN|ERR|RMT|AUTH|BUG)>", y)})))
    # 限速:一口气发 40 个,记满额度后只记一行省略
    time.sleep(6)
    n = len(d.log())
    b.sh(["python3", f"{b.dir}/send.py", "hello 太短", "40"])  # 同一个进程连着发,不受机器忙闲影响
    time.sleep(0.5)
    got = [re.sub(r"^\S+ \S+ ", "", y) for y in d.log()[n:].split("\n") if "<RMT>" in y]
    t.rec("限速:出现过的行", "\n".join(sorted(set(got))))
    t.rec("限速:记了,没有记满 40 条", 0 < len(got) < 20)
    time.sleep(2)
    t.rec("进程没换、都还在", (d.pid() == pid, up(d), up(p)))
    cut = lambda m, k: re.findall(rf"\w+: \S+ .*changed state from {k}.*", p.log()[m:])
    # 冒充邻居发的坏 DBD、坏请求、坏确认会让邻接退回 ExStart 重来,官方也这样;BFD 不许掉
    t.rec("对端看到邻接重来几次", cut(mark, "Full"))
    t.rec("对端看到 BFD 掉过", cut(mark, "Up"))
    t.routes("路由", d("show route where source ~ [ RTS_OSPF, RTS_OSPF_EXT1, RTS_OSPF_EXT2 ]").raw)
    # 靠"日志里没有"来判:真断一次,两种都必须看得到,否则上面不算数
    mark = len(p.log())
    a.sh(["nft", "add table inet z; add chain inet z i { type filter hook input priority 0; policy drop; }; add chain inet z o { type filter hook output priority 0; policy drop; }"])
    lab.wait_until("真断时对端日志里看得到", lambda: cut(mark, "Full") and cut(mark, "Up"), 40)
