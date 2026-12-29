#!/usr/bin/env python3
"""生成 cases.txt:一批小配置,合法的和写错的都有。

每个用例以 `### 名字` 开头;除非名字以 `!` 结尾,末尾都补一行 `protocol device {}`。
期望结果 cases.golden 由官方 bird 生成(见 golden.sh),不手写。
"""
import sys
out = []
def c(name, text):
    out.append((name, text.strip("\n")))

# ---- 词法 ----
for i, t in enumerate(["1", "0x1f", "0X1f", "4294967295", "4294967296", "0xffffffff", "0x100000000", "007",
    "1.2.3.4", "1.2.3.256", "01.02.03.04", "1.2.3", "::", "::1", "1::", "1::2::3", "1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7:8:9",
    "1:2:3:4:5:6:7::", "::ffff:192.0.2.1", "::192.0.2.1", "::ffff:192.0.2.300", "2001:db8::12345", "g::1", "1:2", "65536:65536", "65536:1",
    "0:1:2", "2:1:2", "2:65536:65536", "3:1:2", "192.0.2.1:5", "192.0.2.1:65536", "4294967296:1", "hex:", "hex:0", "hex:01", "hex:01:02", "hex:01:2",
    "0123456789abcdef0123456789abcdef", "0123456789abcdef0123456789abcde", "00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff",
    "\"abc\"", "\"a\\\"b\"", "\"abc", "'a-b.c:d'", "'a b'", "'abc", "true", "yes", "$", "@", "&", "1 && 2", "a", "-1", "- 1", "+1",
    "192.0.2.0/24", "192.0.2.1/24", "192.0.2.0/33", "2001:db8::/32", "2001:db8::1/32", "2001:db8::/129", "192.0.2.0/ 24", "1:2 192.0.2.0/24",
    "192.0.2.0/24 max 24 as 64500", "192.0.2.0/24 max 23 as 64500", "192.0.2.0/24 max 33 as 64500", "2001:db8::/32 from 2001:db8:1::/48", "2001:db8::/32 from ::/0",
    "mpls 100", "flow4 { dst 192.0.2.0/24; }", "flow4 { dst 2001:db8::/32; }", "flow6 { dst 2001:db8::/32 offset 8; }", "flow4 { dscp 64; }", "flow4 { port 65536; }",
    "flow4 { fragment !is_fragment, last_fragment; }", "flow4 { tcp flags 0x1/0x3 || 0x2/0x2; }", "flow4 { tcp flags 0x4/0x3; }", "flow4 { proto 1..5,7; dport > 5 && < 9; }",
    ]):
    c(f"lex {i} {t}", f"define x = {t};")
c("comment", "# a\n/* b\n c */ define x = 1; /* d */\n// e")
c("comment nested", "/* a /* b */ */")
c("comment open!", "protocol device {}\n/* a")
c("sym long", "define " + "a" * 65 + " = 1;")
c("sym 64", "define " + "a" * 64 + " = 1;")
c("empty!", "")
c("no proto!", "define x = 1;")
c("template only!", "template static { ipv4; }")

# ---- 名字与关键字 ----
for w in ["in", "v2", "v3", "ng", "metric", "table", "ipv4", "define", "RTS_BGP", "NET_IP4", "RTS_FOO", "bgp_path", "net", "s", "master4", "x"]:
    c(f"name {w}", f"define {w} = 1;")
c("shadow kw", "define metric = 5;\nprotocol kernel { ipv4; metric 7; }")
c("shadow kw2", "define metric = 5;\nprotocol kernel { ipv4; kernel table metric; }")
c("twice", "define x = 1;\ndefine x = 2;")
c("twice fn", "function f() {}\nfunction f() {}")
c("table twice", "ipv4 table t;\nipv4 table t;")
c("master redefine", "ipv4 table master4;\nipv6 table master6;")
c("master wrong type", "ipv6 table master4;")
c("undefined", "define x = y;")
c("self", "define x = x;")

# ---- 表达式类型与优先级 ----
for i, t in enumerate(["1 + 2 * 3", "(1 + 2) * 3", "1 / 0", "1 + \"a\"", "true && 1", "1 && true", "true || 1", "! 1", "! true", "!true && false",
    "1 < 2 < 3", "1 = 1 = true", "1 < \"a\"", "1 = \"a\"", "1.2.3.4 = 1", "(1,2)", "(1,65536)", "(65536,1)", "(1,2,3)", "(1,2,3,4)", "(1,true)", "(rt,1,2)", "(rt,1.2.3.4,65536)",
    "(rt,65536,65536)", "(foo,1,2)", "(unknown 5,1,2)", "(generic,1,2)", "[1,2..5]", "[5..2]", "[1,\"a\"]", "[1,(1,2)]", "[(1,2)]", "[(1,*)]", "[(*,*)]", "[(*,1..2)]", "[(1..2,*)]", "[(2..1,*)]", "[(1..2,3..4)]",
    "[(1,2)..(3,4)]", "[(1..2,3)..(3,4)]", "[(1,2,*)]", "[(1,2..3,*)]", "[(1,2..3,4)]", "[(1,*,*)]", "[(*,*,*)]", "[(*,1,*)]", "[(1..2,*,*)]", "[(1,2,3)..(4,5,6)]", "[(rt,1,*)]", "[(rt,1,2..3)]", "[(rt,*,*)]", "[(rt,65536,65536)]",
    "[]", "[,]", "[1,]", "[192.0.2.0/24]", "[192.0.2.0/24+]", "[192.0.2.0/24-]", "[192.0.2.0/24{24,32}]", "[192.0.2.0/24{32,24}]", "[192.0.2.0/24{24,33}]", "[192.0.2.0/24{0,8}]", "[192.0.2.0/24, 2001:db8::/32]",
    "[192.0.2.1, 192.0.2.5..192.0.2.9]", "[192.0.2.0/24, 1]", "[1, 192.0.2.0/24]", "[NET_IP4, NET_IP6]", "[1:2, 3:4]", "[ true ]", "[ (true) ]",
    "[= 1 2 3 =]", "[= * =]", "[= + =]", "[= 1+ =]", "[= 1..5 ? =]", "[= [1,2] =]", "[= [(1,2)] =]", "[= \"a\" =]", "[= (1+1) =]", "[= (true) =]",
    "+empty+", "-empty-", "--empty--", "---empty---", "- empty --", "+ empty", "-empty-.add((1,2))", "-empty-.add(1)", "-empty-.add(1.2.3.4)", "-empty-.add(::1)", "-empty-.add(true)", "-empty-.add()", "-empty-.add((1,2),(3,4))", "-empty-.foo", "-empty-.len", "-empty-.len()",
    "+empty+.prepend(5)", "+empty+.prepend(true)", "+empty+.first", "1.len", "\"a\".len", "192.0.2.0/24.len", "192.0.2.0/24.ip", "192.0.2.0/24.maxlen", "192.0.2.0/24.type", "192.0.2.0/24.from", "1.2.3.4.mask(8)", "(1,2).asn", "(1,2,3).data1", "(1,2).data1",
    "add(-empty-, (1,2))", "add(1, 2)", "prepend(+empty+, 1)", "delete(-empty-, [(1,2)])", "filter(-empty-, [1])", "filter(-empty-, 1)", "defined(1)", "defined(-empty-)", "format(1)", "format(1,2)", "from_hex(\"0a0b\")", "from_hex(\"0\")", "from_hex(1)",
    "net", "net.len", "bgp_path", "from", "roa_check(master4)", "roa_check(foo)", "roa_check(master4, 192.0.2.0/24, 1)", "1 ~ 2", "1 ~ [1]", "true ~ [1]", "\"abc\" ~ \"a*\"", "192.0.2.1 ~ 192.0.2.0/24", "192.0.2.0/25 ~ [192.0.2.0/24+]", "192.0.2.0/25 ~ [1]", "1 !~ []", "RTS_BGP", "RTS_BGP ~ [RTS_BGP]", "RTS_BGP ~ [NET_IP4]"]):
    c(f"term {i} {t}", f"define x = {t};")
c("cnum bool", "define x = [(1, true)];")
c("eval", "eval 1 + 1;\neval 1 + 1")
c("eval bad", "eval true;")

# ---- 语句 ----
def f(name, body, pre=""):
    c("f " + name, f"{pre}filter t {{\n{body}\n}}")
f("empty", "")
f("accept", "accept;")
f("accept msg", "accept \"a\", 1, net;")
f("no semi", "accept")
f("print", "print; print 1, 2; printn \"x\";")
f("if", "if net.len > 5 then accept; else reject;")
f("if no then", "if net.len > 5 accept;")
f("if int", "if 1 then accept;")
f("if ip", "if net.ip then accept;")
f("dangling", "if true then if false then accept; else reject;")
f("var", "int x = 5; x = x + 1; string s = \"a\"; s = 5;")
f("var2", "int x = 5;\nint x = 6;")
f("var scope", "int x = 5; { int x = 6; { int x; } } x = 1;")
f("var in if", "if true then int x = 5;")
f("var undefined", "x = 5;")
f("var kw", "int metric = 5; metric = 6; if metric > 5 then accept;")
f("var type", "int x = true;")
f("var ip quad", "quad q = 1.2.3.4; q = 5;")
f("var set", "int set s = [1,2]; s = [];")
f("var pset", "prefix set s = []; s = [192.0.2.0/24]; s = [1];")
f("bad set", "string set s;")
f("bad enum", "enum foo x;")
f("enum", "enum rts x = RTS_BGP; x = RTD_UNICAST;")
f("case", "case net.type { NET_IP4: accept; NET_IP6, NET_VPN6: { reject; } else: reject; }")
f("case var", "case net.len { 1..5: int x = 5; x = 6; 6: x = 1; }")
f("case const", "case net.len { five: accept; }", "define five = 5;\n")
f("case const2", "case net.len { (five): accept; (five)..(five+1): reject; }", "define five = 5;\n")
f("case else space", "case net.len { 1: accept; else : reject; }")
f("case empty", "case net.len { }")
f("case pfx", "case net { 192.0.2.0/24: accept; }")
f("for", "for int x in bgp_path do { print x; } for pair c in bgp_community do print c;")
f("for type", "for pair x in bgp_path do print x;")
f("for int", "for int x in 5 do print x;")
f("for reuse", "int x; for x in bgp_path do print x;")
f("for shadow", "for int bgp_med in bgp_path do print bgp_med;")
f("return", "return 1;")
f("attrs", "bgp_path.prepend(5); bgp_med = 5; bgp_community.add((1,2)); bgp_large_community = -empty-;")
f("attrs2", "bgp_origin = ORIGIN_IGP; bgp_next_hop = 192.0.2.1; krt_prefsrc = 192.0.2.1; ospf_metric1 = 5; preference = 7; igp_metric = 5;")
f("attr type", "bgp_med = true;")
f("attr type2", "bgp_path = 5;")
f("attr opaque", "bgp_atomic_aggr = 5;")
f("attr opaque2", "if defined(bgp_atomic_aggr) then unset(bgp_atomic_aggr);")
f("ro net", "net = 192.0.2.0/24;")
f("ro proto", "proto = \"a\";")
f("ro source", "source = RTS_BGP;")
f("unset", "unset(bgp_med); unset(krt_mtu); unset(krt_lock_mtu);")
f("unset static", "unset(preference);")
f("unset var", "int x; unset(x);")
f("bits", "krt_lock_mtu = true; krt_feature_ecn = false; krt_lock_mtu = 1;")
f("sstresh", "krt_sstresh = 5;")
f("congctl", "krt_congctl = \"bbr\";")
f("custom", "my = 5; my2.add((1,2)); unset(my);", "attribute int my;\nattribute clist my2;\n")
f("custom type", "my = true;", "attribute int my;\n")
f("method stmt", "bgp_community.len;")
f("method stmt2", "net.len;")
f("const stmt", "x.add(5);", "define x = -empty-;\n")
f("const assign", "x = 5;", "define x = 1;\n")
f("dest", "dest = RTD_BLACKHOLE; gw = 192.0.2.1; ifname = \"eth0\"; onlink = true; weight = 5; gw_mpls = 100; scope = SCOPE_LINK; from = ::1;")
f("rip", "rip_metric = 5; rip_tag = 1; babel_metric = 1;")
f("old vars", "accept;", "")
c("f oldstyle", "filter t\nint x;\nip y;\n{ x = 5; accept; }")
c("f oldstyle dup", "filter t\nint x;\n{ int x = 5; accept; }")
c("attr dup type", "attribute int a;\nattribute ip b;\nattribute quad c;\nattribute bgppath d;\nattribute string e;\nattribute bytestring f;")
c("attr bad", "attribute bool a;")
c("attr bgp", "attribute bgp 200 bytestring a;")
c("attr bgp known", "attribute bgp 2 bytestring a;")
c("attr bgp range", "attribute bgp 256 bytestring a;")
c("attr bgp type", "attribute bgp 200 int a;")

# ---- 函数 ----
c("fn", "function f(int a; int b) -> int { return a + b; }\ndefine x = f(1,2);")
c("fn args few", "function f(int a; int b) -> int { return a + b; }\ndefine x = f(1);")
c("fn args type", "function f(int a) -> int { return a; }\ndefine x = f(true);")
c("fn quad", "function f(quad a) -> quad { return a; }\ndefine x = f(1.2.3.4);")
c("fn ret type", "function f(int a) -> int { return true; }")
c("fn ret infer", "function f(int a) { return a; }\ndefine x = f(1) + 1;")
c("fn ret infer2", "function f(int a) { if a > 1 then return a; return true; }")
c("fn void", "function f(int a) { }\ndefine x = f(1);")
c("fn void add", "function f(int a) { }\ndefine x = f(1) + 1;")
c("fn rec", "function f(int a) -> int { if a = 0 then return 0; return f(a - 1); }\ndefine x = f(100);")
c("fn accept in define", "function f() -> int { accept; }\ndefine x = f();")
c("fn route in define", "function f() -> int { return net.len; }\ndefine x = f();")
c("fn call const", "define c = 1;\ndefine x = c(1);")
c("fn comma args", "function f(int a, int b) -> int { return a; }")
c("fn dup arg", "function f(int a; int a) -> int { return a; }")
c("fn unknown", "define x = g(1);")
c("fn later", "function f() -> int { return g(); }\nfunction g() -> int { return 1; }")
c("fn stmt", "function f() { print 1; }\nfunction g() { f(); f() ; }")
c("fn semi", "function f() { };\n;;")

# ---- 全局项 ----
for i, t in enumerate(["router id 1.2.3.4;", "router id 5;", "router id ::1;", "router id (1+1);", "router id from \"eth*\";", "router id from -\"lo\", \"eth0\" 192.0.2.0/24, 2001:db8::1;", "router id from ;", "router id 1.2.3.4",
    "hostname \"a\";", "hostname a;", "graceful restart wait 5;", "graceful restart;", "threads 4;", "threads 4",
    "log syslog all;", "log syslog name \"x\" all;", "log stderr { info, warning };", "log stderr { info warning };", "log stderr off;", "log stderr { foo };", "log \"/tmp/x\" all;", "log \"/tmp/x\" 20000 \"/tmp/y\" all;", "log \"/tmp/x\" 2000 \"/tmp/y\" all;", "log udp 192.0.2.1 port 5514 all;", "log udp \"h\" all;", "log udp 192.0.2.1 port 65536 all;",
    "debug protocols all;", "debug protocols { states, routes };", "debug protocols off", "debug channels all;", "debug tables { events };", "debug commands 2;", "debug latency on;", "debug latency limit 5 ms;", "debug foo all;",
    "watchdog warning 5 s;", "watchdog timeout 5 s", "watchdog timeout 5;", "mrtdump \"/tmp/a\";", "mrtdump protocols all;", "mrtdump protocols { states, messages };",
    "timeformat base iso long;", "timeformat log iso short ms;", "timeformat route \"%F\" 5 \"%T\";", "timeformat protocol \"%F\";", "timeformat protocol iso;", "timeformat foo iso long;",
    "cli \"/tmp/a.ctl\";", "cli \"/tmp/a.ctl\" { restrict };", "cli \"/tmp/a.ctl\" { foo };",
    "ipv4 table t sorted;", "ipv4 table t { sorted; trie; gc threshold 5; gc period 5 s; min settle time 1 s; max settle time 5 s; debug all; };", "ipv4 table t { gc period 3601 s; };", "mpls table t { trie on; };", "roa4 table t { trie; }", "vpn4 table t;", "mpls table t;",
    "mpls domain d;", "mpls domain d { label range r { start 100; length 50; }; };", "mpls domain d { label range r { start 100; }; };", "mpls domain d { label range r { start 1048576; length 5; }; };", "mpls domain d { label range r { start 1048575; length 5; }; };", "mpls domain d { label range static { start 16; length 5; }; label range a { start 100; length 50; }; label range b { start 120; length 50; }; };",
    "foo;", "}", "1;", "define x 5;", "define x = 5", "include \"nonexistent.conf\";", "include \"nonexistent*.conf\";", "include \"nodir/*.conf\";", "include \"\";", "include \"a", "include 5;", " include \"nonexistent.conf\" ;"]):
    c(f"top {i} {t}", t)

# ---- 协议 ----
def p(name, text, tail=True):
    c("p " + name + ("" if tail else "!"), text)
def ps(kind, items, tail=True):
    for i, t in enumerate(items):
        p(f"{kind} {i} {t}", f"protocol {kind} {{\n{t}\n}}", tail)
ps("device", ["", "scan time 10;", "scan time 10", "interface \"eth*\";", "interface \"eth*\", -\"lo\" { preferred 192.0.2.1; preferred fe80::1; };", "interface 192.0.2.0/24;", "ipv4;", "disabled; debug all; vrf \"a\"; description \"x\";", ";", "foo;", "disabled yes no;"], False)
p("device twice", "protocol device {}")
p("name", "protocol static a { ipv4; }\nprotocol static a { ipv4; }")
p("name kw", "protocol static static { ipv4; }")
p("autoname", "protocol static { ipv4; }\nprotocol static static1 { ipv4; }")
p("autoname2", "protocol static static1 { ipv4; }\nprotocol static { ipv4; }")
p("proto semi", "protocol static { ipv4; };")
ps("direct", ["ipv4;", "ipv4; ipv6; interface \"eth*\", \"wg*\";", "interface 192.0.2.0/24; check link;", "roa4;", "ipv4; ipv4;", "", "ipv6 { import where source = RTS_DEVICE; };", "ipv4 { import none }"])
ps("static", ["", "ipv4;", "ipv4; ipv6;", "ipv4 { table master6; };", "ipv4 { table foo; };", "roa4;", "ipv4 { import all; export none; preference 5; };", "ipv4 { preference 65536; };", "ipv4 { import limit 5; export limit 5 action warn; receive limit 10 action block; import keep filtered; rpki reload off; debug all; };", "ipv4 { import limit off; import limit 5 action foo; };", "ipv4 { import foo; };", "ipv4 { import filter foo; };", "ipv4 { import filter { accept; }; };", "ipv4 { import filter { accept; } };", "ipv4 { import where net.len > 5; };", "ipv4 { import where 5; };",
    "ipv4; route 192.0.2.0/24 via 198.51.100.1;", "ipv4; route 192.0.2.0/24 via \"eth0\";", "ipv4; route 192.0.2.0/24 reject;", "ipv4; route 192.0.2.0/24 blackhole; route 192.0.2.0/24 prohibit; route 198.51.100.0/24 unreachable; route 203.0.113.0/24 drop;", "ipv4; route 192.0.2.0/24;", "ipv4; route 192.0.2.1/24 reject;", "ipv4; route 2001:db8::/32 reject;", "ipv6; route 2001:db8::/32 via fe80::1%eth0 onlink; route ::/0 via fe80::1 dev \"eth0\";",
    "ipv4; route 192.0.2.0/24 via 198.51.100.1 weight 5 bfd via 198.51.100.2 weight 256;", "ipv4; route 192.0.2.0/24 via 198.51.100.1 weight 257;", "ipv4; route 192.0.2.0/24 via 198.51.100.1 bfd onlink;", "ipv4; route 192.0.2.0/24 recursive 198.51.100.1;", "ipv4; route 192.0.2.0/24 recursive \"eth0\";", "ipv4; route 192.0.2.0/24 via 198.51.100.1 { bgp_med = 5; bgp_community.add((1,2)); };", "ipv4; route 192.0.2.0/24 reject { int x = 5; };", "ipv4; route 192.0.2.0/24 via 198.51.100.1 mpls 100/200;", "ipv4; route 192.0.2.0/24 mpls 100 via 198.51.100.1;", "ipv4; igp table master4; check link;", "ipv4; igp table foo;", "route 192.0.2.0/24 reject; ipv4;", "ipv4; route 192.0.2.0/24 via 198.51.100.1 reject;"])
p("static roa", "roa4 table r4;\nprotocol static { roa4; route 192.0.2.0/24 max 24 as 64500; route 192.0.2.0/24 max 25 as 64501; }")
p("static roa via", "roa4 table r4;\nprotocol static { roa4; route 192.0.2.0/24 max 24 as 64500 reject; }")
p("static vpn", "vpn4 table v4;\nprotocol static { vpn4; route 64500:1 192.0.2.0/24 via 198.51.100.1; }")
p("static mpls", "mpls domain md; mpls table mt;\nprotocol static { ipv4; mpls; route 192.0.2.0/24 mpls 100 via 198.51.100.1; }")
p("static mpls main", "mpls domain md; mpls table mt;\nprotocol static { mpls; route mpls 100 via 198.51.100.1 mpls 200; }")
p("static mpls nodomain", "mpls table mt;\nprotocol static { ipv4; mpls { label policy prefix; }; }")
p("static mpls range", "mpls domain md { label range r { start 100; length 50; }; }\nmpls domain m2;\nmpls table mt;\nprotocol static { ipv4; mpls { domain m2; label range r; }; }")
p("static const net", "define n = 192.0.2.0/24; define g = 198.51.100.1;\nprotocol static { ipv4; route n via g; }")
p("static const wrong", "define n = 5;\nprotocol static { ipv4; route n reject; }")
ps("kernel", ["", "ipv4;", "ipv4 { export all; }; learn; persist; scan time 20; graceful restart; merge paths on limit 8; kernel table 100; metric 5; netlink rx buffer 100000;", "ipv4; learn all;", "ipv4; merge paths limit 256;", "ipv4; merge paths off;", "ipv4; ipv6;", "ipv4; metric 0; scan time 0;", "vpn4;", "ipv4; kernel table foo;"])
p("kernel twice", "protocol kernel { ipv4; }\nprotocol kernel { ipv4; }")
p("kernel two tables", "ipv4 table t;\nprotocol kernel { ipv4; }\nprotocol kernel k2 { ipv4 { table t; }; kernel table 5; }")
p("kernel template", "template kernel k { ipv4; metric 5; }\nprotocol kernel a from k { ipv4 { export all; }; }")
ps("mrt", ["", "table master4;", "table master4; filename \"/tmp/x\";", "table master4; filename \"/tmp/x\"; period 5;", "table \"*\"; filename \"/tmp/%N\"; period 5 ;", "filename \"/tmp/x\"; period 5;", "table master4; period 5;",
    "table master4; filename \"/tmp/x\"; period 0;", "table master4; filename \"/tmp/x\"; period 2+3; always add path;", "table master4; filename \"/tmp/x\"; period 5; always add path off;", "table master4; filename \"/tmp/x\"; period 5; always add paths;", "table foo; filename \"/tmp/x\"; period 5;",
    "table master4; filename \"/tmp/x\"; period 5; where net.len > 5;", "table master4; filename \"/tmp/x\"; period 5; filter { accept; };", "table master4; filename \"/tmp/x\"; period 5; filter foo;", "table master4; filename \"/tmp/x\"; period 5; where 5;", "ipv4;", "table master4; table \"a*\"; filename \"/tmp/x\"; period 5;",
    "table master4; filename /tmp/x; period 5;", "table master4; filename \"/tmp/x\"; period 5 s;", "disabled; debug all; mrtdump all; table master4; filename \"/tmp/x\"; period 5;"])
p("mrt template", "template mrt m { filename \"/tmp/x\"; period 5; table master4; }\nprotocol mrt a from m { period 7; }")
p("mrt template short", "template mrt m { filename \"/tmp/x\"; }\nprotocol mrt a from m { period 7; table master4; }")
p("pipe", "ipv4 table t;\nprotocol pipe { table master4; peer table t; import all; export where net.len > 5; }")
p("pipe no peer", "protocol pipe { table master4; }")
p("pipe no table", "ipv4 table t;\nprotocol pipe { peer table t; }")
p("pipe same", "protocol pipe { table master4; peer table master4; }")
p("pipe type", "protocol pipe { table master4; peer table master6; }")
p("pipe keep", "ipv4 table t;\nprotocol pipe { table master4; peer table t; import keep filtered; }")
p("pipe rx", "ipv4 table t;\nprotocol pipe { table master4; peer table t; receive limit 5; }")
p("pipe chan", "ipv4 table t;\nprotocol pipe { ipv4; peer table t; }")
p("pipe template", "ipv4 table t;\ntemplate pipe x { table master4; peer table t; }\nprotocol pipe from x { export all; }")
ps("bfd", ["", "interface \"*\" { interval 100 ms; min rx interval 5 ms; idle tx interval 1 s; multiplier 5; passive; };", "interface \"*\" { interval 100; };", "multihop { interval 1 s; };", "neighbor 192.0.2.1;", "neighbor 192.0.2.1 dev \"eth0\" local 192.0.2.2;", "neighbor 192.0.2.1 multihop;", "neighbor 192.0.2.1 local 192.0.2.2 multihop;", "neighbor 192.0.2.1 dev \"eth0\" local 192.0.2.2 multihop;", "neighbor fe80::1%eth0;", "accept ipv4 direct;", "accept;", "strict bind; zero udp6 checksum rx;", "interface 192.0.2.0/24;", "interface \"*\" { authentication keyed md5; password \"x\"; };", "interface \"*\" { authentication meticulous keyed sha1; password \"x\" { id 5; }; };", "interface \"*\" { password \"x\"; };", "interface \"*\" { authentication simple; password \"x\" { algorithm hmac sha1; }; };", "interface \"*\" { multiplier 300; };"])
B = "ipv4 { import all; export none; };"
bgp = ["", "local as 64500;", "local as 64500; neighbor 192.0.2.1 as 64501;", f"local as 64500; neighbor 192.0.2.1 as 64501; {B}", "local as 64500; neighbor 192.0.2.1 as 64500; ipv4;", "local as 64500; neighbor 192.0.2.1 as 64501; ipv4;", "local as 64500; neighbor 192.0.2.1 as 64501; ipv4 { import all; };",
    "local as 64500; neighbor 192.0.2.1; ", "local as 64500; neighbor 192.0.2.1 internal;", "local as 64500; neighbor 192.0.2.1 external;", "local as 64500; neighbor 192.0.2.1 as 64500 external;", "local as 64500; neighbor 192.0.2.1 as 64501 internal;", "neighbor 192.0.2.1 as 64501;",
    "local 192.0.2.2 as 64500; neighbor 192.0.2.1 port 1179 as 64501; local port 5;", "local 192.0.2.2 port 0 as 64500;", "local 192.0.2.2 port 65536 as 64500;", "local as 64500; neighbor 192.0.2.1 as 64501; neighbor 192.0.2.3 as 64501;", "local as 64500; neighbor range 192.0.2.0/24 as 64501; dynamic name \"x\"; dynamic name digits 5;", "local as 64500; neighbor range 192.0.2.0/24 as 64501; dynamic name \"x%\";", "local as 64500; neighbor range 192.0.2.0/24 external; dynamic name digits 11;",
    "local as 64500; neighbor fe80::1 as 64501;", "local as 64500; neighbor fe80::1%eth0 as 64501;", "local as 64500; neighbor fe80::1 as 64501; interface \"eth0\";", "local as 64500; neighbor fe80::1%eth0 as 64500;", "local as 64500; neighbor 192.0.2.1 as 64501; multihop; interface \"eth0\";", "local as 64500; neighbor 192.0.2.1 as 64501; multihop 0;", "local as 64500; neighbor 192.0.2.1 as 64501; multihop 256;", "local as 64500; neighbor 192.0.2.1 as 64501; multihop 5; check link;", "local as 64500; neighbor 192.0.2.1 as 64500; direct;", "local as 64500; neighbor 192.0.2.1 as 64501; multihop; bfd;", "local 192.0.2.5 as 64500; neighbor 192.0.2.1 as 64501; multihop; bfd;", "local as 64500; neighbor 192.0.2.1 as 64501; bfd graceful;", "local as 64500; neighbor 192.0.2.1 as 64501; bfd { interval 100 ms; multiplier 5; passive; graceful; };", "local as 64500; neighbor 192.0.2.1 as 64501; bfd off;",
    "local as 64500; neighbor 192.0.2.1 as 64501; hold time 2;", "local as 64500; neighbor 192.0.2.1 as 64501; hold time 0;", "local as 64500; neighbor 192.0.2.1 as 64501; hold time 65536;", "local as 64500; neighbor 192.0.2.1 as 64501; hold time 9; keepalive time 10;", "local as 64500; neighbor 192.0.2.1 as 64501; hold time 9; keepalive time 5;", "local as 64500; neighbor 192.0.2.1 as 64501; hold time 9; keepalive time 0;", "local as 64500; neighbor 192.0.2.1 as 64501; hold time 9; min hold time 10;", "local as 64500; neighbor 192.0.2.1 as 64501; hold time 9; min keepalive time 4;", "local as 64500; neighbor 192.0.2.1 as 64501; startup hold time 9; connect delay time 1; connect retry time 5; error wait time 5, 10; error forget time 5; send hold time 5;", "local as 64500; neighbor 192.0.2.1 as 64501; start delay time 1;",
    "local as 64500; neighbor 192.0.2.1 as 64501; graceful restart; graceful restart time 120; long lived graceful restart; long lived stale time 5;", "local as 64500; neighbor 192.0.2.1 as 64501; graceful restart off; long lived graceful restart;", "local as 64500; neighbor 192.0.2.1 as 64501; graceful restart time 4096;", "local as 64500; neighbor 192.0.2.1 as 64501; min graceful restart time 5; max graceful restart time 4;", "local as 64500; neighbor 192.0.2.1 as 64501; min long lived stale time 5; max long lived stale time 4;", "local as 64500; neighbor 192.0.2.1 as 64501; graceful restart aware; long lived graceful restart aware; require graceful restart; require long lived graceful restart;",
    "local as 64500; neighbor 192.0.2.1 as 64501; rr client;", "local as 64500; neighbor 192.0.2.1 as 64500; rr client; rr cluster id 1.2.3.4;", "local as 64500; neighbor 192.0.2.1 as 64500; rs client;", "local as 64500; neighbor 192.0.2.1 as 64501; rs client;", "local as 64500; neighbor 192.0.2.1 as 64501; confederation member;", "local as 64500; neighbor 192.0.2.1 as 64501; confederation 5; confederation member; ipv4;",
    "local as 64500; neighbor 192.0.2.1 as 64501; local role customer;", "local as 64500; neighbor 192.0.2.1 as 64500; local role customer;", "local as 64500; neighbor 192.0.2.1 as 64501; require roles;", "local as 64500; neighbor 192.0.2.1 as 64501; local role foo;", "local as 64500; neighbor 192.0.2.1 as 64501; confederation 5; confederation member; local role peer;",
    "local as 64500; neighbor 192.0.2.1 as 64501; password \"x\";", "local as 64500; neighbor 192.0.2.1 as 64501; authentication md5;", "local as 64500; neighbor 192.0.2.1 as 64501; authentication md5; password \"x\"; setkey off;", "local as 64500; neighbor 192.0.2.1 as 64501; authentication ao;", "local as 64500; neighbor 192.0.2.1 as 64501; authentication ao; keys { key { id 5; secret \"x\"; algorithm hmac sha256; preferred; }; key { send id 6; recv id 7; secret hex:0102; algorithm cmac aes128; deprecated; }; };", "local as 64500; neighbor 192.0.2.1 as 64501; authentication ao; keys { key { id 5; secret \"x\"; }; key { id 5; secret \"y\"; }; };", "local as 64500; neighbor 192.0.2.1 as 64501; authentication ao; keys { key { secret \"x\"; }; };", "local as 64500; neighbor 192.0.2.1 as 64501; authentication ao; keys { key { id 5; }; };", "local as 64500; neighbor 192.0.2.1 as 64501; authentication ao; keys { key { id 5; secret \"x\"; preferred; deprecated; }; };", "local as 64500; neighbor 192.0.2.1 as 64501; authentication ao; keys { key { id 5; secret \"" + "x" * 81 + "\"; }; };",
    "local as 64500; neighbor 192.0.2.1 as 64501; enable as4 off; require as4;", "local as 64500; neighbor 192.0.2.1 as 4200000000; enable as4 off;", "local as 64500; neighbor 192.0.2.1 as 64501; enable route refresh off; enable enhanced route refresh; enable extended messages; advertise hostname; require route refresh; require enhanced route refresh; require extended messages; require hostname; capabilities off;",
    "local as 64500; neighbor 192.0.2.1 as 64501; allow local as; allow local as 5; allow bgp_local_pref; allow bgp_med; allow as sets off; enforce first as; passive; ttl security; interpret communities off;", "local as 64500; neighbor 192.0.2.1 as 64500; enforce first as;", "local as 64500; neighbor 192.0.2.1 as 64501; path metric off; med metric; igp metric off; prefer older; deterministic med; default bgp_med 5; default bgp_local_pref 200;", "local as 64500; neighbor 192.0.2.1 as 64501; disable after error; disable after cease; disable after cease { cease, prefix limit hit, administrative shutdown, administrative reset, peer deconfigured, connection rejected, connection collision, configuration change, out of resources }; disable rx;", "local as 64500; neighbor 192.0.2.1 as 64501; disable after cease { foo };", "local as 64500; neighbor 192.0.2.1 as 64501; strict bind;", "local 192.0.2.5 as 64500; neighbor 192.0.2.1 as 64501; strict bind; free bind; source address 192.0.2.9;", "local as 64500; neighbor 192.0.2.1 as 64501; foo;", "local as 64500; neighbor 192.0.2.1 as 64501 foo;"]
ps("bgp", bgp)
CH = ["next hop self; next hop keep; next hop address 192.0.2.9; next hop prefer global;", "next hop self ibgp; next hop keep ebgp;", "next hop self foo;", "link local next hop format double;", "mandatory; missing lladdr self;", "gateway direct;", "gateway recursive;", "secondary;", "validate;", "graceful restart; long lived graceful restart; long lived stale time 5; min long lived stale time 1; max long lived stale time 9;", "min long lived stale time 10; max long lived stale time 9;", "long lived stale time 16777216;", "extended next hop; require extended next hop;", "require extended next hop;", "add paths; require add paths;", "add paths rx;", "add paths tx;", "add paths off; require add paths;", "import table; export table;", "aigp; aigp originate; cost 5;", "cost 0;", "igp table master4;", "igp table master6;", "igp table foo;", "base table master4;", "table t;", "import limit 5 action restart;", "foo;"]
for i, t in enumerate(CH):
    p(f"bgp ebgp4 {i} {t}", f"ipv4 table t sorted;\nprotocol bgp {{ local as 64500; neighbor 192.0.2.1 as 64501;\nipv4 {{ import all; export all; {t} }}; }}")
    p(f"bgp ibgp6 {i} {t}", f"ipv6 table t sorted;\nprotocol bgp {{ local as 64500; neighbor 192.0.2.1 as 64500;\nipv6 {{ {t} }}; }}")
L3 = "mpls domain md { label range vr { start 5000; length 100; }; }; mpls table mt; ipv4 table i4; ipv6 table i6; vpn4 table v4; vpn6 table v6;\ndefine N = 7;\n"
OK4 = "ipv4 { table i4; }; vpn4 { table v4; }; mpls;"
for i, t in enumerate([
    f"{OK4} rd 64500:1; route target (rt, 64500, 1);", f"{OK4} ipv6 {{ table i6; }}; vpn6 {{ table v6; }}; route distinguisher 192.0.2.1:1; import target [(rt, 64500, 1), (rt, 64500, 5..9)]; export target (rt, 192.0.2.1, 1);",
    "ipv4 { table i4; }; mpls; rd 64500:1; route target (rt, 64500, 1);", "vpn6 { table v6; }; mpls; rd 64500:1; route target (rt, 64500, 1);", "ipv4 { table i4; }; vpn4 { table v4; }; rd 64500:1; route target (rt, 64500, 1);",
    f"{OK4} route target (rt, 64500, 1);", f"{OK4} rd 0:0; route target (rt, 64500, 1);", f"{OK4} rd 64500:1;", f"{OK4} rd 64500:1; export target (rt, 64500, 1);", f"{OK4} rd 64500:1; import target (rt, 64500, 1);",
    f"{OK4} rd 64500:1; route target (ro, 64500, 1);", f"{OK4} rd 64500:1; route target [(rt, 64500, 1), (generic, 0x43000000, 1)];", f"{OK4} rd 64500:1; route target (generic, 0x20000, 1);", f"{OK4} rd 64500:1; route target (unknown 0x2, 64500, 1);",
    f"{OK4} rd 64500:1; route target (rt, 64500, *);", f"{OK4} rd 64500:1; route target [(rt, 4200000000, *)];", f"{OK4} rd 64500:1; route target (rt, 4200000000, 70000);", f"{OK4} rd 64500:1; route target (rt, 64500, N);", f"{OK4} rd 64500:1; route target (rt, N, (3 + 4));",
    f"{OK4} rd 64500:1; route target [];", f"{OK4} rd 64500:1; route target (64500, 1);", f"{OK4} rd 64500:1; route target [(64500, 1, 1)];", f"{OK4} rd 64500; route target (rt, 64500, 1);", f"{OK4} rd 1:64500:7; route target (rt, 64500, 1);", f"{OK4} rd 64500:1; route target (rt, 64500, 9..5);",
    f"{OK4} rd 64500:1; rd 64500:2; route target (rt, 64500, 1); import target (rt, 64500, 2);", f"{OK4} ipv4; rd 64500:1; route target (rt, 64500, 1);", f"{OK4} roa4; rd 64500:1; route target (rt, 64500, 1);",
    "ipv4 { table i4; import all; export where net.len < 25; preference 90; import limit 10; }; vpn4 { table v4; import none; }; mpls { label policy vrf; }; rd 64500:1; route target (rt, 64500, 1);", "ipv4 { table v4; }; vpn4 { table v4; }; mpls; rd 64500:1; route target (rt, 64500, 1);",
    "ipv4 { table i4; }; vpn4 { table v4; }; mpls { domain md; label range vr; label policy aggregate; }; rd 64500:1; route target (rt, 64500, 1);", "ipv4 { table i4; }; vpn4 { table v4; }; mpls { domain nope; }; rd 64500:1; route target (rt, 64500, 1);", "", f"{OK4} vrf \"red\"; disabled; description \"x\"; rd 64500:1; route target (rt, 64500, 1);",
    f"{OK4} rd 64500:1; target (rt, 64500, 1);", f"{OK4} rd 64500:1; import (rt, 64500, 1);", f"{OK4} rd 64500:1; route (rt, 64500, 1);",
]):
    p(f"l3vpn {i} {t}", f"{L3}protocol l3vpn {{ {t} }}")
p("l3vpn template bare", L3 + "template l3vpn t { mpls; rd 64500:1; route target (rt, 64500, 1); }\nprotocol l3vpn a from t { ipv4 { table i4; }; vpn4 { table v4; }; }")
p("l3vpn template short", L3 + "template l3vpn t { mpls; rd 64500:1; }\nprotocol l3vpn a from t { ipv4 { table i4; }; vpn4 { table v4; }; route target (rt, 64500, 1); }")
p("l3vpn nodomain", "mpls table mt; ipv4 table i4; vpn4 table v4;\nprotocol l3vpn { ipv4 { table i4; }; vpn4 { table v4; }; mpls; rd 64500:1; route target (rt, 64500, 1); }")
p("l3vpn nompls table", "mpls domain md; ipv4 table i4; vpn4 table v4;\nprotocol l3vpn { ipv4 { table i4; }; vpn4 { table v4; }; mpls; rd 64500:1; route target (rt, 64500, 1); }")
for i, t in enumerate(["ipv4; ipv4;", "ipv4 multicast; ipv6 multicast;", "ipv4 mpls;", "ipv4 mpls; mpls { label policy aggregate; };", "vpn4 mpls;", "vpn4;", "vpn6 multicast;", "roa4;", "ipv4 { table master6; };", "ipv6 { igp table master6; }; ipv4 { extended next hop; };"]):
    p(f"bgp chan {i} {t}", f"mpls domain md; mpls table mt; vpn4 table v4; vpn6 table v6;\nprotocol bgp {{ local as 64500; neighbor 192.0.2.1 as 64500;\n{t} }}")
p("bgp template", "template bgp t { local as 64500; ipv4 { import all; export none; }; hold time 9; }\nprotocol bgp a from t { neighbor 192.0.2.1 as 64501; ipv4 { export all; }; }\nprotocol bgp from t { neighbor 192.0.2.2 as 64501; }\nprotocol bgp b from a { ipv6 { import none; export none; }; }")
p("bgp template chan twice", "template bgp t { local as 64500; ipv4 { import all; export none; }; }\nprotocol bgp a from t { neighbor 192.0.2.1 as 64501; ipv4 { export all; }; ipv4; }")
p("bgp from proto nbr", "protocol bgp a { local as 64500; neighbor 192.0.2.1 as 64501; }\nprotocol bgp b from a { neighbor 192.0.2.2 as 64501; }")
p("bgp from wrong", "template static t { ipv4; }\nprotocol bgp a from t { }")
p("bgp from undefined", "protocol bgp a from t { }")
p("bgp from table", "protocol bgp a from master4 { }")
p("bgp template as kw", "define MY = 64500;\nprotocol bgp a { local as MY; neighbor 192.0.2.1 as (MY + 1); }")
p("bgp as expr", "define MY = 64500;\nprotocol bgp a { local as MY; neighbor 192.0.2.1 as MY + 1; }")
A = "area 0 { interface \"eth0\"; };"
ospf = ["", A, f"ipv4; {A}", f"ipv6; {A}", f"ipv4 {{ import all; export all; }}; {A}", "area 0 { };", "area 0.0.0.0 { interface \"eth0\" { cost 5; hello 5; dead 20; wait 20; dead count 4; retransmit 5; transmit delay 1; priority 5; type ptp; stub; check link; ecmp weight 5; bfd; }; };", "area 0 { interface \"eth0\" { cost 0; }; };", "area 0 { interface \"eth0\" { cost 65536; }; };", "area 0 { interface \"eth0\" { type foo; }; };", "area 0 { interface \"eth0\" { type nbma; poll 5; strict nonbroadcast; neighbors { 192.0.2.1; 192.0.2.2 eligible; }; }; };", "area 0 { interface \"eth0\" { hello 0; }; };", "area 0 { interface \"eth0\" { retransmit 1; }; };", "area 0 { interface \"eth0\" { priority 256; }; };", "area 0 { interface \"eth0\" { real broadcast; ptp netmask; ptp address off; }; };", "area 0 { interface \"eth0\" { rx buffer large; tx length 1000; tx class 5; tx dscp 10; tx priority 5; }; };", "area 0 { interface \"eth0\" { rx buffer 5; }; };", "area 0 { interface \"eth0\" { tx dscp 64; }; };", "area 0 { interface \"eth0\" { ttl security; }; interface \"eth1\" { ttl security tx only; }; };", "area 0 { interface \"eth0\" { link lsa suppression; }; };",
    "area 0 { interface \"eth0\" { authentication simple; password \"x\"; }; };", "area 0 { interface \"eth0\" { authentication cryptographic; password \"x\" { id 5; algorithm hmac sha256; generate from \"2020-01-01\"; accept to \"2020-01-01 10:00:00\"; }; }; };", "area 0 { interface \"eth0\" { authentication cryptographic; password \"x\" { algorithm keyed md5; }; }; };", "area 0 { interface \"eth0\" { password \"x\"; }; };", "area 0 { interface \"eth0\" { password \"x\" { algorithm hmac sha1; }; }; };", "area 0 { interface \"eth0\" { authentication cryptographic; passwords { password \"x\" { id 1; }; password \"y\" { from \"2020-01-01 10:00:00.5\"; to \"2021-13-01\"; }; }; }; };", "area 0 { interface \"eth0\" { authentication cryptographic; password \"x\" { id 256; }; }; };", "area 0 { interface \"eth0\" { authentication cryptographic; password \"" + "x" * 33 + "\" { algorithm blake2s256; }; }; };", "area 0 { interface \"eth0\" { hello 2; authentication cryptographic; password \"x\"; }; };",
    "area 0 { stub; };", "area 1 { stub; interface \"eth0\"; };", "area 1 { nssa; summary; default nssa; default cost2 5; translator; translator stability 5; interface \"eth0\"; };", "area 1 { nssa; default nssa; };", "area 1 { summary; };", "area 1 { default cost2 5; };", "area 1 { default cost 0; };", "area 1 { stub cost 5; };", "area 0 { networks { 192.0.2.0/24; 198.51.100.0/24 hidden; 203.0.113.0/24 tag 5; }; external { 192.0.2.0/24; }; stubnet 192.0.2.0/24; stubnet 198.51.100.0/24 { hidden; summary; cost 5; }; };", "area 0 { stubnet 192.0.2.1; };",
    f"{A} area 1 {{ virtual link 1.2.3.4 {{ hello 5; authentication none; }}; }};", "area 0 { virtual link 1.2.3.4; };", "area 1 { virtual link 1.2.3.4; };", "area 1 { interface \"eth0\"; }; area 2 { interface \"eth1\"; };",
    f"{A} rfc1583compat; vpn pe; stub router; graceful restart; graceful restart time 5; ecmp on limit 5; merge external; tick 5; instance id 5;", f"{A} graceful restart time 1801;", f"{A} tick 0;", f"{A} instance id 256;", f"{A} rfc5838;", "area 0 { interface \"eth0\" instance 5 { cost 5; }; };", "area 0 { interface 192.0.2.0/24; interface \"eth0\" 192.0.2.0/24; };", "area 0 { interface \"eth0\", \"eth1\"; interface -\"eth2\", \"*\"; };", "area foo { };", f"ecmp off; {A} foo;"]
ps("ospf", ospf)
ps("ospf v2", ospf[:4])
ps("ospf v3", ospf + ["ipv4; area 0 { interface \"eth0\" instance 64; };", "ipv4; area 0 { interface \"eth0\" instance 5; };", "ipv6; area 0 { interface \"eth0\" instance 200; };", "ipv4; rfc5838 off; area 0 { interface \"eth0\"; };", "ipv6 multicast; area 0 { interface \"eth0\"; };"])
p("ospf template", "template ospf t { area 0 { }; }\nprotocol ospf a from t { }")
R = "roa4; remote \"h\" port 8282;"
rp = ["", "roa4;", R, "remote \"h\";", "roa4; remote 192.0.2.1;", "roa4; remote h;", f"{R} remote \"b\";", f"{R} refresh 0;", f"{R} refresh 86401;", f"{R} refresh keep 5; retry keep 5; expire keep 600;", f"{R} retry 7201;", f"{R} expire 599;", f"{R} expire 172801;", f"{R} ignore max length; local address 192.0.2.1; port 5;", f"{R} min version 1; max version 2;", f"{R} min version 3;", f"{R} min version 2; max version 1;", f"{R} transport tcp;", f"{R} transport tcp {{ authentication md5; password \"x\"; }};", f"{R} transport tcp {{ authentication md5; }};", f"{R} transport tcp {{ password \"x\"; }};", f"{R} transport tcp; transport tcp;", "ipv4;", f"{R} port 65536;"]
for i, t in enumerate(rp):
    p(f"rpki {i} {t}", f"roa4 table r4;\nprotocol rpki {{\n{t}\n}}")

for n, t in out:
    print("###", n.replace("\n", " "))
    print(t)
