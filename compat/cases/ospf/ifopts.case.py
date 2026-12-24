"""OSPF 接口选项:两台之间每个选项一条链路,比接口与邻居状态、数据库、路由;谈不拢的(认证不符、计时器不同)也各一条。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

COVERS = [
    "M6-ospf-hello", "M6-ospf-poll", "M6-ospf-retransmit", "M6-ospf-transmit-delay", "M6-ospf-priority", "M6-ospf-wait", "M6-ospf-dead-count", "M6-ospf-dead",
    "M6-ospf-rx-buffer", "M6-ospf-tx-length", "M6-ospf-type-nbma", "M6-ospf-type-ptmp", "M6-ospf-link-lsa-suppression", "M6-ospf-strict-nonbroadcast",
    "M6-ospf-real-broadcast", "M6-ospf-check-link", "M6-ospf-ttl-security", "M6-ospf-tx-class", "M6-ospf-ecmp-weight", "M6-ospf-auth-none",
    "M6-ospf-auth-simple", "M6-ospf-auth-cryptographic", "M6-ospf-pass", "M6-ospf-neighbors"]
MUTATE = ("dead count 5;", "dead count 6;")
H = "hello 1; dead 5; wait 3; retransmit 2;"
# 名字: (甲方, 乙方, 邻居应到 Full);{A} {B} 换成两端地址,v3 用链路本地地址
V2 = {
    "plain": (f"type ptp; {H}", f"type ptp; {H}", True),
    "deadc": ("type ptp; hello 1; dead count 5;", "type ptp; hello 1; dead 5;", True),
    "timers": (f"type ptp; {H} transmit delay 7;", f"type ptp; {H} transmit delay 3;", True),
    "badhello": ("type ptp; hello 1; dead 5;", "type ptp; hello 2; dead 5;", False),
    "prio": (f"type broadcast; priority 200; {H}", f"type broadcast; priority 3; {H}", True),
    "realb": (f"type broadcast; real broadcast; {H}", f"type broadcast; real broadcast; {H}", True),
    "nbma": (f"type nonbroadcast; poll 2; neighbors {{ {{B}} eligible; }}; {H}", f"type nbma; poll 2; neighbors {{ {{A}} eligible; }}; {H}", True),
    "strict": (f"type nbma; strict nonbroadcast; poll 2; neighbors {{ 192.0.2.250; }}; {H}", f"type nbma; poll 2; neighbors {{ {{A}} eligible; }}; {H}", False),
    "ptmp": (f"type ptmp; poll 2; neighbors {{ {{B}}; }}; {H}", f"type pointomultipoint; poll 2; neighbors {{ {{A}}; }}; {H}", True),
    "simple": (f'type ptp; authentication simple; password "abc"; {H}', f'type ptp; authentication simple; password "abc"; {H}', True),
    "simplebad": (f'type ptp; authentication simple; password "abc"; {H}', f'type ptp; authentication simple; password "abd"; {H}', False),
    "none": (f"type ptp; authentication none; {H}", f'type ptp; authentication simple; password "abc"; {H}', False),
    "md5": (f'type ptp; authentication cryptographic; password "k1" {{ id 7; }}; {H}', f'type ptp; authentication cryptographic; password "k1" {{ id 7; }}; {H}', True),
    "sha": (f'type ptp; authentication cryptographic; password "k1" {{ id 7; algorithm hmac sha256; }}; password "k2" {{ id 8; algorithm hmac sha512; }}; {H}', f'type ptp; authentication cryptographic; password "k1" {{ id 7; algorithm hmac sha256; }}; {H}', True),
    "keyid": (f'type ptp; authentication cryptographic; password "k1" {{ id 7; }}; {H}', f'type ptp; authentication cryptographic; password "k1" {{ id 9; }}; {H}', False),
    "ttl": (f"type ptp; ttl security; {H}", f"type ptp; ttl security tx only; {H}", True),
    "ttlbad": (f"type ptp; ttl security; {H}", f"type ptp; {H}", False),
    "class": (f"type ptp; tx class 0xb8; tx priority 5; rx buffer large; tx length 600; {H}", f"type ptp; rx buffer 9000; {H}", True),
    "weight": (f"type ptp; ecmp weight 7; {H}", f"type ptp; {H}", True),
    "check": (f"type ptp; check link; {H}", f"type ptp; {H}", True),
    "nocheck": (f"type ptp; check link off; {H}", f"type ptp; {H}", True),
}
V3 = {
    "suppress": (f"type ptp; link lsa suppression; {H}", f"type ptp; link lsa suppression; {H}", True),
    "nosup": (f"type ptp; {H}", f"type ptp; {H}", True),
    "auth3": (f'type ptp; authentication cryptographic; password "k1" {{ id 7; algorithm hmac sha256; }}; {H}', f'type ptp; authentication cryptographic; password "k1" {{ id 7; algorithm hmac sha256; }}; {H}', True),
    "auth3bad": (f'type ptp; authentication cryptographic; password "k1" {{ id 7; algorithm hmac sha256; }}; {H}', f'type ptp; {H}', False),
    "nbma3": (f"type nbma; poll 2; neighbors {{ {{B}} eligible; }}; {H}", f"type nbma; poll 2; neighbors {{ {{A}} eligible; }}; {H}", True),
}
ALL = {**V2, **V3}
NUM = {n: i + 1 for i, n in enumerate(ALL)}


def conf(me):
    k = 0 if me == "a" else 1
    out = head(k + 1) + "protocol kernel { kernel table 3100; merge paths; ipv4 { import none; export where source ~ [ RTS_OSPF, RTS_OSPF_EXT2 ]; }; }\n"
    for ver, fam, ls in (("v2", 4, V2), ("v3", 6, V3)):
        body = ""
        for n, v in ls.items():
            i = NUM[n]
            two = [f"192.0.2.{4 * i + 1}", f"192.0.2.{4 * i + 2}"] if fam == 4 else [f"fe80::ff:fe00:{i:x}01", f"fe80::ff:fe00:{i:x}02"]
            body += f'    interface "{n}" {{ cost {10 + i}; {v[k].replace("{A}", two[0]).replace("{B}", two[1])} }};\n'
        lo = f"198.18.255.{k + 1}/32" if fam == 4 else f"2001:db8:ffff::{k + 1}/128"
        out += f"protocol ospf {ver} o{fam} {{ ipv{fam} {{ import all; export none; }}; area 0 {{\n    stubnet {lo};\n{body}  }}; }}\n"
    return out


def run(t):
    import lab
    import norm

    a, b = t.lab.node("a"), t.lab.node("b")
    for n, i in NUM.items():
        link(a, b, n, n, [f"192.0.2.{4 * i + 1}/30"], [f"192.0.2.{4 * i + 2}/30"], i)
    d, p = t.dut(a, conf("a")), t.peer(b, conf("b"))
    good = {4: sum(v[2] for v in V2.values()), 6: sum(v[2] for v in V3.values())}
    for f in (4, 6):
        lab.wait_until(f"o{f} 的邻居", lambda: d(f"show ospf neighbors o{f}").text.count("Full/") >= good[f], 60)
    time.sleep(12)

    def snap(w):
        for f in (4, 6):
            t.times(f"{w}:o{f} 接口", d(f"show ospf interface o{f}").raw)
            for x, n in ((d, "本机"), (p, "对端")):
                t.rec(f"{w}:o{f} 邻居({n})", "\n".join(sorted(norm.times(x(f"show ospf neighbors o{f}").raw).split("\n"))))
            t.cmd(d, f"show ospf state all o{f}")
        t.routes(w + ":路由", d("show route all").raw)
        t.rec(w + ":内核", a.routes(3100))

    snap("稳定")
    # 发出的报文:TTL、TOS、目的地址(real broadcast、nbma 与组播不同)
    out = []
    for n in ("plain", "ttl", "class", "realb", "nbma", "ptmp"):
        r = b.run(["sh", "-c", f"timeout 4 tcpdump -lnnvi {n} 'ip proto 89 and src host 192.0.2.{4 * NUM[n] + 1}' 2>/dev/null | paste - - | grep Hello | sed -n 's/.*tos \\(0x[0-9a-f]*\\).*ttl \\([0-9]*\\),.* > \\([0-9.]*\\): .*/{n} tos \\1 ttl \\2 到 \\3/p' | sort -u"], timeout=20)
        out.append(r["out"].strip())
    t.rec("发出的 hello", "\n".join(out))
    # 对端那头放倒:check link 的当场离开,关了的等邻居超时
    for n in ("check", "nocheck"):
        b.ip(f"link set {n} down")
    lab.wait_until("两个邻居都没了", lambda: d("show ospf neighbors o4").text.count("Full/") == good[4] - 2, 30)
    time.sleep(6)
    snap("断链后")
    # strict 那条每轮轮询来一次,又有总的限速,写没写全看时机;读配置的提示官方只写到标准错误
    bad = lambda x: re.search("<(AUTH|ERR|WARN|RMT)>", x) and " on strict " not in x and "bird.conf:" not in x and not x.endswith("<RMT> ...")
    t.rec("日志", "\n".join(sorted({re.sub(r"^\S+ \S+ ", "", x) for x in d.log().split("\n") if bad(x)})))
