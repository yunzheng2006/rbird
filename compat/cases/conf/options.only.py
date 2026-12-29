"""官方语法里的每个协议与选项逐条试:官方接受的,rbird 要么也接受,要么在 REFUSED 里登记并报错、给出文件与行列;绝不静默忽略。"""
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head  # noqa: E402

COVERS = ["CFG-014"]
z = lambda x: x + "; " if x else ""


def bgp(peer="64501", opt="", chan="", more=""):
    return f"protocol bgp b {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as {peer}; {z(opt)}ipv4 {{ import all; export none; {z(chan)}}}; {more} }}"


def ospf(v="v2", opt="", area="0", aopt="", iopt=""):
    return f'protocol ospf {v} o {{ {z(opt)}ipv{4 if v == "v2" else 6} {{ import all; export none; }}; area {area} {{ {z(aopt)}interface "eth0" {{ {z(iopt)}}}; }}; }}'


b = lambda x, n="64501": bgp(n, x)
c = lambda x: bgp(chan=x)
fam = lambda x: bgp(more=x)
o = lambda x, v="v2": ospf(v, x)
ar = lambda x: ospf(area="1", aopt=x)
i = lambda x, v="v2": ospf(v, iopt=x)
st = lambda x: "protocol static s { ipv4; %s }" % x
# 官方支持、rbird 还不支持的:必须报错。补上一项就从这里挪走
REFUSED = {
    'mpls 通道': fam("ipv4 mpls { import all; export none; };"),
    'babel': "protocol babel { ipv4 { import all; export all; }; interface \"eth0\" { type wired; }; }",
    'rip': "protocol rip { ipv4 { import all; export all; }; interface \"eth0\"; }",
    'radv': "protocol radv { interface \"eth0\" { prefix 2001:db8::/64; }; }",
    'aggregator': "ipv4 table t2; protocol aggregator { table t2; peer table master4; aggregate on net, bgp_med; merge by { accept; }; export all; }",
    'sadr 表': "ipv6 sadr table sd;",
    'TCP-AO': b("authentication ao; keys { key { send id 1; recv id 1; secret \"x\"; algorithm hmac sha1; }; }"),
    'OSPF 虚链路': "protocol ospf v2 o { ipv4 { import all; export none; }; area 0 { interface \"eth1\"; }; area 1 { interface \"eth0\"; virtual link 192.0.2.9 { hello 5; }; }; }",
    'perf': 'protocol perf p { ipv4; exp from 5; exp to 6; repeat 1; }',
}
# 解析了、但没有任何模块使用的设置:要么真的实现,要么报错,要么在标准错误里点名说明不起作用
NOOP = {
    "disable rx": b("disable rx"),
    "setkey": b('password "abc"; setkey no'),
    "netlink rx buffer": "protocol kernel { ipv4; netlink rx buffer 100000; }",
    "watchdog warning": "watchdog warning 3 s;",
    "watchdog timeout": "watchdog timeout 9 s;",
    "debug latency": "debug latency on; debug latency limit 5 s;",
    "gc threshold": "ipv4 table g { gc threshold 10; };",
    "gc period": "ipv4 table g { gc period 5 s; };",
}
SAME = [
    o("graceful restart yes"),
    "aspa table as1;",
    "aspa table as1; protocol static { aspa { table as1; }; route aspa 64500 providers 64501, 64502; }",
    "flow4 table f; flow6 table g;",
    fam("flow4 { table f; import all; export none; base table tt; validate; };").replace("protocol bgp", "ipv4 table tt { trie yes; }; flow4 table f; protocol bgp"),
    "roa4 table r4; protocol rpki { roa4 { table r4; }; remote \"192.0.2.9\" port 22; transport ssh { bird private key \"/x\"; remote public key \"/y\"; user \"u\"; }; }",
    "protocol mrt { table \"master4\"; filename \"/tmp/x\"; period 300; }",
    "protocol bgp b { local as 64500; neighbor range 192.0.2.0/24 as 64501; ipv4 { import all; export none; }; }",
    'mrtdump "/tmp/x"; mrtdump protocols all;',
    b('rr client', '64500'),
    b('rr cluster id 192.0.2.9', '64500'),
    b('rs client'),
    b('confederation 65000'),
    b('confederation 65000; confederation member yes'),
    b('hold time 30'),
    b('min hold time 5'),
    b('startup hold time 100'),
    b('direct'),
    b('multihop'),
    b('multihop 5'),
    b('strict bind'),
    b('free bind'),
    b('path metric no'),
    b('med metric yes'),
    b('igp metric no'),
    b('prefer older yes'),
    b('deterministic med yes'),
    b('default bgp_med 5'),
    b('default bgp_local_pref 200'),
    b('source address 192.0.2.1'),
    b('start delay time 3'),
    b('connect delay time 3'),
    b('connect retry time 9'),
    b('keepalive time 9'),
    b('min keepalive time 2'),
    b('send hold time 100'),
    b('error forget time 100'),
    b('error wait time 3, 9'),
    b('disable after error'),
    b('disable after cease yes'),
    b('disable after cease { prefix limit hit, administrative shutdown, out of resources }'),
    b('enable route refresh no'),
    b('enable enhanced route refresh no'),
    b('enable as4 no'),
    b('enable extended messages yes'),
    b('advertise hostname yes'),
    b('require route refresh'),
    b('require enhanced route refresh'),
    b('require as4'),
    b('enable extended messages; require extended messages'),
    b('require hostname'),
    b('require graceful restart'),
    b('require long lived graceful restart'),
    b('capabilities no'),
    b('authentication none'),
    b('authentication md5; password "x"'),
    b('password "abc"'),
    b('passive'),
    b('interpret communities no'),
    b('allow local as'),
    b('allow local as 3'),
    b('allow bgp_local_pref'),
    b('allow bgp_med'),
    b('allow as sets no'),
    b('graceful restart'),
    b('graceful restart aware'),
    b('graceful restart time 100'),
    b('min graceful restart time 5'),
    b('max graceful restart time 500'),
    b('long lived graceful restart'),
    b('long lived graceful restart aware'),
    b('long lived stale time 100'),
    b('min long lived stale time 5'),
    b('max long lived stale time 500'),
    b('ttl security yes'),
    b('check link'),
    b('bfd'),
    b('bfd graceful'),
    b('bfd { min rx interval 100 ms; min tx interval 100 ms; idle tx interval 1 s; multiplier 4; passive yes; }'),
    b('enforce first as'),
    b('local role customer'),
    b('local role rs_client; require roles yes'),
    b('description "x"'),
    b('vrf default'),
    b('interface "eth0"'),
    b('dynamic name "x"'),
    b('router id 192.0.2.7'),
    b('mrtdump all'),
    b('debug all'),
    b('disabled'),
    b('local port 1179'),
    b('neighbor port 1179'),
    b('local as 64500'),
    c('next hop self'),
    c('next hop self ebgp'),
    c('next hop keep'),
    c('next hop keep ibgp'),
    c('next hop prefer global'),
    c('next hop address 192.0.2.9'),
    c('mandatory'),
    c('gateway direct'),
    c('gateway recursive'),
    c('extended next hop'),
    c('require extended next hop; extended next hop'),
    c('add paths'),
    c('add paths rx'),
    c('add paths tx'),
    c('require add paths; add paths'),
    c('aigp'),
    c('aigp originate'),
    c('cost 5'),
    c('graceful restart no'),
    c('long lived graceful restart no'),
    c('long lived stale time 50'),
    c('min long lived stale time 5'),
    c('max long lived stale time 500'),
    c('import table'),
    c('export table'),
    c('igp table master4'),
    c('preference 77'),
    c('import limit 5 action warn'),
    c('import limit 5 action restart'),
    c('receive limit 5 action disable'),
    c('export limit 5 action block'),
    c('import keep filtered'),
    c('rpki reload no'),
    c('table master4'),
    c('import none'),
    c('export filter { accept; }'),
    c('debug all'),
    c("secondary; table q").replace("protocol bgp", "ipv4 table q sorted; protocol bgp"),
    fam("ipv6 { import all; export none; };"),
    o('rfc1583compat'),
    o('stub router'),
    o('graceful restart aware'),
    o('ecmp'),
    o('ecmp yes limit 8'),
    o('ecmp no'),
    o('merge external'),
    o('tick 2'),
    o('instance id 5'),
    o('vpn pe'),
    o('router id 192.0.2.8'),
    o("rfc5838 no", "v3"),
    "vpn4 table v4;",
    "mpls table m;",
    o("graceful restart time 50"),
    ar('stub'),
    ar('nssa'),
    ar('stub; summary no'),
    ar('stub; default cost 9'),
    ar('nssa; summary yes; default nssa yes'),
    ar('nssa; summary yes; default nssa yes; default cost2 9'),
    ar('nssa; translator yes'),
    ar('nssa; translator stability 9'),
    ar('networks { 192.0.2.0/24; 198.51.100.0/24 hidden; }'),
    ar('nssa; external { 192.0.2.0/24 tag 5; }'),
    ar('stubnet 198.18.0.0/16 { hidden; summary; cost 5; }'),
    i('cost 5'),
    i('hello 5'),
    i('poll 9'),
    i('retransmit 3'),
    i('priority 0'),
    i('wait 9'),
    i('dead count 3'),
    i('dead 9'),
    i('tx length 1000'),
    i('type nbma; neighbors { 192.0.2.2 eligible; 192.0.2.3; }'),
    i('type nonbroadcast; strict nonbroadcast yes'),
    i('type ptmp'),
    i('type broadcast'),
    i('type bcast; real broadcast yes'),
    i('type ptp; ptp netmask no; ptp address yes'),
    i('transmit delay 2'),
    i('stub'),
    i('check link no'),
    i('ecmp weight 3'),
    i('ttl security'),
    i('ttl security tx only'),
    i('rx buffer large'),
    i('rx buffer 9000'),
    i('tx class 0xc0'),
    i('tx priority 7'),
    i('tx dscp 5'),
    i('bfd'),
    i('authentication none'),
    i('authentication simple; password "x"'),
    i('authentication cryptographic; password "x" { id 3; algorithm hmac sha256; generate from "2020-01-01"; generate to "2030-01-01"; }'),
    i('link lsa suppression yes', 'v3'),
    ospf('v3').replace('"eth0" {', '"eth0" instance 5 {'),
    st('check link;'),
    st('igp table master4;'),
    st('route 198.18.0.0/16 blackhole;'),
    st('route 198.18.0.0/16 prohibit;'),
    st('route 198.18.0.0/16 via 192.0.2.2 weight 3 via 192.0.2.3;'),
    st('route 198.18.0.0/16 via 192.0.2.2 bfd yes;'),
    st('route 198.18.0.0/16 via "eth0";'),
    st('route 198.18.0.0/16 via 192.0.2.2 dev "eth0" onlink;'),
    st('route 198.18.0.0/16 recursive 192.0.2.9;'),
    st('route 198.18.0.0/16 via 192.0.2.2 mpls 5;'),
    st('route 198.18.0.0/16 unreachable { preference = 5; };'),
    'protocol kernel { ipv4; learn; persist; scan time 9; graceful restart; }',
    'protocol kernel { ipv4 { export all; }; merge paths yes limit 4; kernel table 9; }',
    'protocol direct { ipv4; interface -"x*", "*"; check link; }',
    'ipv4 table g { sorted; trie; min settle time 1 s; max settle time 9 s; }',
    'roa4 table r4; roa6 table r6; protocol static { roa4 { table r4; }; route 192.0.2.0/24 max 26 as 5; }',
    'eval 1 + 2;',
    'define A = 5; attribute int zz;',
    'debug commands 2;',
    'graceful restart wait 100;',
    'hostname "x";',
    'timeformat base "%F" 5 "%T";',
    'template bgp x { local as 64500; } protocol bgp y from x { neighbor 192.0.2.2 as 64501; ipv4 { import all; export none; }; }',
    'roa4 table r4; protocol rpki { roa4 { table r4; }; remote 192.0.2.9 port 323; transport tcp { authentication md5; password "x"; }; min version 0; max version 1; refresh keep 100; retry 50; expire keep 1000; ignore max length; local address 192.0.2.1; }',
    'protocol bfd { accept ipv4 direct; strict bind; neighbor 192.0.2.2 local 192.0.2.1 multihop yes; multihop { passive; }; interface "*" { authentication simple; password "x"; }; }',
    "protocol mrt { table \"master4\"; filename \"/tmp/x\"; period 300; }",
    "protocol bgp b { local as 64500; neighbor range 192.0.2.0/24 as 64501; ipv4 { import all; export none; }; }",
    'mrtdump "/tmp/x"; mrtdump protocols all;',
]


def run(t):
    import lab

    a = t.lab.node("a")
    d = a.daemon("rbird", head(), start=False)

    def check(binary, text):
        d.write(head() + "# 第八行是注释\n" + text + "\n")
        r = subprocess.run([binary, "-p", "-c", "bird.conf"], cwd=d.dir, capture_output=True, text=True, timeout=20)
        return r.returncode, r.stderr.strip()

    bad, tried = [], {"不起作用但有提示": 0, "登记为不支持且报错": 0, "都接受且提示相同": 0}
    for name, text in NOOP.items():
        o, r = check(lab.BIRD, text), check(lab.rbird_path(), text)
        if o[0] != 0:
            bad.append(f"[用例写错,官方也不接受] {name}\n    {o[1]}")
        elif r[0] == 0 and name.split()[0] not in r[1]:
            bad.append(f"[静默忽略:没有实现,也不提示] {name}")
        else:
            tried["不起作用但有提示"] += 1
    for name, text in [*REFUSED.items(), *((x if isinstance(x, str) else str(x), x) for x in SAME)]:
        o, r = check(lab.BIRD, text), check(lab.rbird_path(), text)
        if o[0] != 0:
            bad.append(f"[用例写错,官方也不接受] {name}\n    {o[1]}")
        elif name in REFUSED:
            if r[0] == 0:
                bad.append(f"[登记为不支持,却没有报错] {name}\n    {r[1]}")
            elif not re.search(r"bird\.conf:9:\d+", r[1]):
                bad.append(f"[报错没有正确的行列] {name}\n    {r[1]}")
            else:
                tried["登记为不支持且报错"] += 1
        elif r[0] != 0:
            bad.append(f"[官方接受,rbird 拒绝] {name}\n    {r[1]}")
        elif r[1] != o[1].replace("bird: ", "rbird: ") and r[1] != o[1]:
            bad.append(f"[都接受,但提示不同] {name}\n    官方 {o[1]}\n    rbird {r[1]}")
        else:
            tried["都接受且提示相同"] += 1
    if bad:
        raise AssertionError(f"{len(bad)} 条不符:\n" + "\n".join(bad))
    want = [len(NOOP), len(REFUSED), len(SAME)]
    if list(tried.values()) != want:
        raise lab.Fail(f"没有逐条试全:{tried},应是 {want}")
    t.rec("试过几条", tried)
