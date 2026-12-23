"""对端送来无效的前缀(环回、组播、保留段、链路本地)与边角长度:哪些丢、哪些留、日志写什么。"""
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402
from rawbgp import msg  # noqa: E402

COVERS = ["RIB-010"]
MUTATE = ("preference 90;", "preference 91;")
DUT = head() + """protocol bgp up { local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; passive; hold time 90;
  ipv4 { preference 90; import all; export none; }; ipv6 { preference 90; import all; export none; }; }
"""
V4 = ["0.0.0.0/0", "0.0.0.0/8", "0.1.0.0/16", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "127.0.0.1/32", "127.1.2.0/24", "126.0.0.0/7", "169.254.0.0/16", "192.0.2.64/26", "198.51.100.0/24", "198.51.100.1/32",
      "223.255.255.0/24", "224.0.0.0/4", "224.0.0.0/3", "239.1.1.0/24", "240.0.0.0/4", "240.1.0.0/16", "255.255.255.255/32", "128.0.0.0/1"]
V6 = ["::/0", "::/8", "::1/128", "::/128", "::ffff:0:0/96", "::ffff:192.0.2.0/120", "64:ff9b::/96", "100::/64", "2001:db8:1::/48", "2001:db8:1::1/128", "fc00::/7", "fe80::/10", "fe80::/64", "fe80::1/128", "fec0::/10", "ff00::/8",
      "ff02::1/128", "ff0e::/16", "8000::/1", "2002::/16"]


def nlri(x):
    import ipaddress

    n = ipaddress.ip_network(x)
    return bytes([n.prefixlen]) + n.network_address.packed[: (n.prefixlen + 7) // 8]


def update(v4=(), v6=()):
    a = bytes.fromhex("40010100" + "40020602010000fbf5") + (bytes.fromhex("400304c0000202") if v4 else b"")
    if v6:
        m = bytes.fromhex("0002011020010db800000000000000000000000200") + b"".join(map(nlri, v6))
        a += bytes([0x90, 14]) + len(m).to_bytes(2, "big") + m
    return msg(2, b"\0\0" + len(a).to_bytes(2, "big") + a + b"".join(map(nlri, v4))).hex()


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/24", "2001:db8::1/64"], ["192.0.2.2/24", "2001:db8::2/64"])
    d = t.dut(a, DUT)
    # 主机位不为 0 的前缀:多出来的位要抹掉
    odd = bytes([22]) + bytes.fromhex("c63367")
    s = [{"as": 64501, "id": "192.0.2.2"}, ["connect"], ["open", "010400010001" + "010400020001" + "41040000fbf5"], ["ka"], ["recv", 2]]
    s += [["send", update([x])] for x in V4] + [["send", update((), [x])] for x in V6]
    base = bytes.fromhex("40010100" + "40020602010000fbf5" + "400304c0000202")
    s += [["send", msg(2, b"\0\0" + len(base).to_bytes(2, "big") + base + odd).hex()], ["recv", 25]]
    with open(f"{b.dir}/s.json", "w") as f:
        json.dump(s, f)
    raw = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../rawbgp.py")
    b.ask(op="spawn", argv=["python3", "-B", raw, "192.0.2.2", "192.0.2.1", f"{b.dir}/s.json", f"{b.dir}/o"], cwd="/", output=f"{b.dir}/e")
    lab.wait_until("最后一条到了", lambda: "198.51.100.0/22" in d("show route protocol up").text, 15)
    time.sleep(1)
    for x in ("master4", "master6"):
        t.routes(x, d(f"show route table {x} all").raw)
    t.rec("日志", "\n".join(re.sub(r"^\S+ \S+ ", "", x) for x in d.log().split("\n") if re.search("<(WARN|ERR|RMT|BUG)>", x)))
    t.times("计数", d("show protocols all up").raw)
    with open(f"{b.dir}/o") as f:
        t.rec("对端没被断开", "NOTIFICATION" in f.read())
