"""会话与通道的其余选项:每项一条会话,同时跑;比两边收到的路由、能力与协商结果、谈不拢时的状态与日志。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

COVERS = [
    "M6-bgp-add-paths", "M6-bgp-advertise-hostname", "M6-bgp-aigp", "M6-bgp-allow-local-pref", "M6-bgp-allow-med", "M6-bgp-capabilities",
    "M6-bgp-check-link", "M6-bgp-confederation", "M6-bgp-confederation-member", "M6-bgp-connect-delay-time", "M6-bgp-cost", "M6-bgp-default-local-pref",
    "M6-bgp-default-med", "M6-bgp-disable-after-cease", "M6-bgp-disable-after-error", "M6-bgp-enable-as4", "M6-bgp-enable-enhanced-route-refresh",
    "M6-bgp-enable-extended-messages", "M6-bgp-enable-route-refresh", "M6-bgp-enforce-first-as", "M6-bgp-export-table", "M6-bgp-gateway",
    "M6-bgp-graceful-restart-c", "M6-bgp-graceful-restart-time", "M6-bgp-import-table", "M6-bgp-local-role", "M6-bgp-long-lived-graceful-restart",
    "M6-bgp-long-lived-graceful-restart-c", "M6-bgp-long-lived-stale-time", "M6-bgp-long-lived-stale-time-c", "M6-bgp-mandatory",
    "M6-bgp-max-graceful-restart-time", "M6-bgp-max-long-lived-stale-time", "M6-bgp-max-long-lived-stale-time-c", "M6-bgp-min-graceful-restart-time",
    "M6-bgp-min-hold-time", "M6-bgp-min-keepalive-time", "M6-bgp-min-long-lived-stale-time", "M6-bgp-min-long-lived-stale-time-c",
    "M6-bgp-next-hop-address", "M6-bgp-otc", "M6-bgp-require-add-paths", "M6-bgp-require-as4", "M6-bgp-require-enhanced-route-refresh",
    "M6-bgp-require-extended-messages", "M6-bgp-require-extended-next-hop", "M6-bgp-require-graceful-restart", "M6-bgp-require-hostname",
    "M6-bgp-require-long-lived-graceful-restart", "M6-bgp-require-roles", "M6-bgp-require-route-refresh", "M6-bgp-rr-cluster-id",
    "M6-bgp-send-hold-time", "M6-bgp-startup-hold-time"]
MUTATE = ("default bgp_local_pref 77;", "default bgp_local_pref 78;")
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
IMP, EXP = "import all;", 'export where proto ~ "s*";'
LAST = "import all; export none;"
# 名字: (要求编号, 甲方 AS, 乙方 AS, 甲方选项, 乙方选项, 甲方通道, 乙方通道, 建不建得起来)
S = {}


def add(name, ids, a="", b="", ca="", cb="", asa=64500, asb=64501, up=True):
    # 名字加前缀:`role`、`cluster` 之类是关键字
    S["v" + name] = (ids.split(), asa, asb, a, b, ca, cb, up)


add("base", "connect-delay-time")
add("confed", "confederation confederation-member", "confederation 64999; confederation member;", "confederation 64999; confederation member;")
# 联盟外的对端看到的是联盟号
add("confout", "confederation", "confederation 64999;", "", asb=64501)
add("cluster", "rr-cluster-id", "rr client; rr cluster id 192.0.2.99;", "", asb=64500)
add("lpref", "allow-local-pref", "allow bgp_local_pref;", "allow bgp_local_pref;")
add("medoff", "allow-med", "", "allow bgp_med off;")
add("firstas", "enforce-first-as", "enforce first as;", "rs client;")
add("nofirst", "enforce-first-as", "enforce first as off;", "rs client;")
add("norefresh", "enable-route-refresh", "enable route refresh off;")
add("reqrefresh", "require-route-refresh", "require route refresh;", "enable route refresh off;", up=False)
add("noenh", "enable-enhanced-route-refresh", "enable enhanced route refresh off;")
add("reqenh", "require-enhanced-route-refresh", "require enhanced route refresh;", "enable enhanced route refresh off;", up=False)
add("grtime", "graceful-restart-time", "graceful restart; graceful restart time 77;", "graceful restart; graceful restart time 33;")
add("grrange", "min-graceful-restart-time max-graceful-restart-time", "graceful restart; min graceful restart time 40; max graceful restart time 50;", "graceful restart; graceful restart time 90;")
add("reqgr", "require-graceful-restart", "graceful restart; require graceful restart;", "graceful restart off;", up=False)
add("llgr", "long-lived-graceful-restart long-lived-stale-time min-long-lived-stale-time max-long-lived-stale-time",
    "graceful restart; long lived graceful restart; long lived stale time 500; min long lived stale time 100; max long lived stale time 900;", "graceful restart; long lived graceful restart; long lived stale time 700;")
add("reqllgr", "require-long-lived-graceful-restart", "graceful restart; long lived graceful restart; require long lived graceful restart;", "graceful restart; long lived graceful restart off;", up=False)
add("chgr", "graceful-restart-c long-lived-graceful-restart-c long-lived-stale-time-c min-long-lived-stale-time-c max-long-lived-stale-time-c", "graceful restart; long lived graceful restart;", "graceful restart; long lived graceful restart;",
    "graceful restart off; long lived graceful restart; long lived stale time 300; min long lived stale time 10; max long lived stale time 400;", "graceful restart; long lived stale time 350;")
add("noas4b", "enable-as4", "enable as4 off;")
add("reqas4", "require-as4", "require as4;", "enable as4 off;", up=False)
add("ext", "enable-extended-messages", "enable extended messages;", "enable extended messages;")
add("reqext", "require-extended-messages", "enable extended messages; require extended messages;", "", up=False)
add("nocaps", "capabilities", "capabilities off;", "capabilities off;")
add("host", "advertise-hostname", "advertise hostname;", "advertise hostname;")
add("reqhost", "require-hostname", "advertise hostname; require hostname;", "", up=False)
add("diserr", "disable-after-error", "disable after error; require route refresh;", "enable route refresh off;", up=False)
add("minhold", "min-hold-time", "min hold time 30;", "hold time 20;", up=False)
add("minka", "min-keepalive-time", "min keepalive time 10; hold time 60;", "hold time 21;", up=False)
add("sendhold", "send-hold-time startup-hold-time", "send hold time 300; startup hold time 100; keepalive time 7; hold time 60;")
add("defmed", "default-med default-local-pref", "default bgp_med 55; default bgp_local_pref 77;")
add("role", "local-role", "local role provider;", "local role customer;")
add("rolebad", "local-role", "local role provider;", "local role provider;", up=False)
add("reqrole", "require-roles", "local role peer; require roles;", "", up=False)
add("mand", "mandatory", ca="mandatory;", cb="", up=True)
add("mandbad", "mandatory", b="", ca="", cb="", up=False)
add("nhaddr", "next-hop-address", cb="next hop address 192.0.2.123;")
add("gwdir", "gateway", ca="gateway direct;")
add("gwrec", "gateway", ca="gateway recursive; igp table master4;")
add("intab", "import-table", ca="import table;")
add("outtab", "export-table", ca="export table;", cb="export table;")
add("addp", "add-paths", ca="add paths rx;", cb="add paths tx;")
add("addboth", "add-paths", ca="add paths;", cb="add paths;")
add("reqaddp", "require-add-paths", ca="add paths rx; require add paths;", cb="", up=False)
add("reqenc", "require-extended-next-hop", ca="extended next hop; require extended next hop;", cb="", up=False)
add("aigp", "aigp cost", ca="aigp; cost 13;", cb="aigp originate;")
add("chklink", "check-link", "direct; check link;", "direct;")
ORDER = {n: i + 1 for i, n in enumerate(S)}


def addr(n, me):
    return f"198.18.{ORDER[n]}.{1 if me == 'a' else 2}"


def side(me):
    out = []
    for n, (_, asa, asb, oa, ob, ca, cb, _) in S.items():
        m, y, o, c = (asa, asb, oa, ca) if me == "a" else (asb, asa, ob, cb)
        other = "b" if me == "a" else "a"
        if n == "vconfout" and me == "b":
            y = 64999
        extra = ""
        if n == "vmandbad" and me == "a":
            extra = f"ipv6 {{ {LAST} mandatory; next hop address 2001:db8::1; }};"
        # 甲方每条会话学进自己的表:同一批前缀不互相挡
        table = f"table t_{n};" if me == "a" else ""
        exp = "export none;" if me == "a" else ('export where proto = "s1" || proto = "s2";' if "add" in n else 'export where proto ~ "s*";')
        out.append(f"protocol bgp {n} {{ {'passive;' if me == 'a' else ''} local {addr(n, me)} as {m}; neighbor {addr(n, other)} as {y}; {T} {o}\n  ipv4 {{ {table} import all; {exp} {c} }}; {extra} }}")
    return "\n".join(out)


STATICS = """
protocol static s1 { ipv4; route 198.51.100.0/24 unreachable { bgp_med = 70; bgp_local_pref = 333; bgp_community.add((64501, 5)); }; route 198.51.101.0/24 unreachable; }
protocol static s2 { ipv4 { preference 150; }; route 198.51.100.0/24 unreachable { bgp_path.prepend(65010); }; route 198.51.102.0/24 unreachable { bgp_path.prepend(65010); bgp_large_community.add((64501, 1, 2)); bgp_ext_community.add((rt, 64501, 3)); }; }
"""
DUT = head(1) + "hostname \"dut\";\n" + "\n".join(f"ipv4 table t_{n};" for n in S) + "\n" + side("a")
PEER = head(2) + "hostname \"peer\";\n" + STATICS + side("b")


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/24", "2001:db8::1/64"] + [f"{addr(n, 'a')}/30" for n in S], ["192.0.2.2/24", "2001:db8::2/64"] + [f"{addr(n, 'b')}/30" for n in S])
    d, p = t.dut(a, DUT), t.peer(b, PEER)
    line = lambda n: d(f"show protocols {n}").text.split("\n")[1]
    for n, v in S.items():
        if v[7]:
            try:
                d.wait_proto(n, timeout=40)
            except lab.Fail:
                t.rec(f"{n}:没建起来", " ".join(line(n).split()[3:4] + line(n).split()[6:]))
    time.sleep(8)
    skip = re.compile(r"messages|elapsed|timer|bytes|Created|Export (updates|withdraws)|Import (updates|withdraws)")
    for n, v in S.items():
        if v[7]:
            t.times(f"{n}:详情", "\n".join(x for x in d(f"show protocols all {n}").raw.split("\n") if not skip.search(x)))
            t.routes(f"{n}:收到", d(f"show route all table t_{n}").raw)
        else:
            i = line(n).split()
            t.rec(f"{n}:谈不拢", f"{i[3]} {'established' if 'Established' in i else 'not established'}")
    # 对端说的原因:每条会话出现过的断开原因(次数看时机,不比)
    def why(x):
        return "\n".join(sorted({re.sub(r"^\S+ \S+ ", "", y) for y in x.log().split("\n") if re.search(r"(Received|Error|Required|required|Hold|Capab|cap)", y) and "<TRACE>" not in y}))

    t.rec("被测方日志", why(d))
    t.rec("对端日志", why(p))
    # 角色:从 provider 学来的带 OTC,再往 peer/provider 送要被拦;这里看学到的属性
    t.routes("角色带来的 OTC(对端侧)", p("show route all protocol vrole").raw)
    # 停在 cease 上:对端停用会话,这边 disable after cease 的不再起
    # 配置里没有写它,原地加上再看
    d.write(DUT.replace("protocol bgp vbase { passive;", "protocol bgp vbase { passive; disable after cease;"))
    d("configure")
    d.wait_proto("vbase")
    p("disable vbase")
    lab.wait_until("因 cease 停用", lambda: line("vbase").split()[3] == "down", 20)
    t.rec("disable after cease", " ".join(line("vbase").split()[3:4] + line("vbase").split()[6:]))
