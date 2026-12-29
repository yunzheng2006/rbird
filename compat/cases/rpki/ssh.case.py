"""RTR 走 SSH:核对服务器公钥、用私钥登录、打开 rpki-rtr 子系统;公钥不对、私钥不对、文件不在、对方不是 SSH 服务器时起不来,
也不影响别的协议。

"文件里没有这个服务器"、公钥文件不在时官方只告警、照样连;rbird 拒绝:不然换一把没见过的钥匙就能冒充。"""
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from common import head, link, settle  # noqa: E402

COVERS = ["RPKI-002"]
MUTATE = ('/right"', '/changed"')
RTR = "retry 1; refresh 900; expire 172800;"
BAD = ("transport ssh { user \"u\"; }; transport tcp;", "transport ssh { };", "transport ssh { bird private key \"/x\"; };", "transport ssh;", "transport ssh { user \"u\"; password \"x\"; };",
       "transport ssh { user \"u\"; remote public key; };", "transport ssh { user \"u\"; }; port 22;", "transport ssh { user \"u\"; bird private key \"/x\"; remote public key \"/y\"; };")
BRIDGE = """import os, select, socket, sys
s = socket.create_connection(("127.0.0.1", 8282))
while True:
    r = select.select([0, s], [], [])[0]
    if 0 in r:
        d = os.read(0, 65536)
        if not d: sys.exit()
        s.sendall(d)
    if s in r:
        d = s.recv(65536)
        if not d: sys.exit()
        os.write(1, d)
"""


def run(t):
    import lab
    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"])
    b.up("lo")
    k = b.dir
    for n in ("host", "other", "user", "stranger"):
        b.sh(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", f"{k}/{n}"])
    pub = lambda n: open(f"{k}/{n}.pub").read().strip()

    def put(n, text, mode=0o600):
        with open(f"{k}/{n}", "w") as f:
            f.write(text)
        os.chmod(f"{k}/{n}", mode)

    put("right", f"[192.0.2.2]:2222 {pub('host')}\n")
    put("changed", f"[192.0.2.2]:2222 {pub('other')}\n")
    put("unknown", f"[192.0.2.99]:2222 {pub('host')}\n")
    put("junk", "这不是钥匙\n")
    put("right2", f"[192.0.2.2]:2222 {pub('host')}\n")
    b.sh(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", f"{k}/user2"])
    put("allowed", pub("user") + "\n" + pub("user2") + "\n")
    put("bridge.py", BRIDGE)
    put("sshd.conf", f"""Port 2222
ListenAddress 192.0.2.2
HostKey {k}/host
AuthorizedKeysFile {k}/allowed
PidFile none
StrictModes no
UsePAM no
PasswordAuthentication no
KbdInteractiveAuthentication no
Subsystem rpki-rtr {sys.executable} -B {k}/bridge.py
""")
    with open(f"{k}/db", "w") as f:
        json.dump({"serial": 5, "roas": [["203.0.113.0/24", 24, 64501], ["198.51.100.0/24", 25, 64502]]}, f)
    b.sh(["mkdir", "-p", "/run/sshd"])  # 节点有自己的 /run
    # 有的机器锁着 root,那样拿对了钥匙也不让进。只在这个节点里换一份,不动机器自己的
    put("shadow", "root:*:19000:0:99999:7:::\n")
    b.sh(["mount", "--bind", f"{k}/shadow", "/etc/shadow"])
    b.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "../rtr_server.py"), "8282", f"{k}/db", "1", f"{k}/log"], cwd="/", output=f"{k}/err")
    sshd = lambda: b.ask(op="spawn", argv=["/usr/sbin/sshd", "-D", "-e", "-f", f"{k}/sshd.conf"], cwd="/", output=f"{k}/sshd.log")["pid"]
    pid = sshd()

    def alive(when):
        """SSH 服务器没起来的话,两边都连不上,样样"一致",等于什么都没测到。"""
        said = lambda: open(f"{k}/sshd.log").read()
        try:
            lab.wait_until("sshd 开始听", lambda: "Server listening" in said(), 10)
        except lab.Timeout:
            raise lab.Fail(f"{when}:sshd 没起来:{said()[-1500:]}") from None

    alive("开头")

    def conf(key="right", mine="user", port=2222, user="root"):
        keys = (f'bird private key "{k}/{mine}"; ' if mine else "") + (f'remote public key "{k}/{key}"; ' if key else "")
        return head(1) + f"""roa4 table r4; roa6 table r6;
protocol static s {{ ipv4; route 198.51.100.0/24 unreachable; }}
protocol rpki rp {{ debug {{ events, states }}; roa4 {{ table r4; }}; roa6 {{ table r6; }}; remote 192.0.2.2 port {port}; {RTR} transport ssh {{ {keys}user "{user}"; }}; }}
"""

    d = t.dut(a, conf())
    write = lambda c: d.write(c.replace(*MUTATE) if t.mutate else c)
    up = lambda: "Established" in d("show protocols rp").text
    skip = ("Refresh timer", "Retry timer", "Expire timer", "Last update", "Status")

    def show(w):
        t.times(w + ":协议", "\n".join(x for x in d("show protocols all rp").raw.split("\n") if not any(s in x for s in skip)))
        t.routes(w + ":表", d("show route table r4").raw)

    if not settle("起来", up, 20) and not t.mutate:
        with open(f"{k}/sshd.log") as f:
            raise lab.Fail(f"都写对了也连不上。sshd:{f.read()[-1500:]}\n被测:{d.log()[-1500:]}")
    show("都对")
    fds = lambda: len(os.listdir(f"/proc/{d.pid()}/fd"))
    base = fds()

    def explained(w, f, n):
        """拒绝时要说清哪个文件、哪个服务器、怎么补。"""
        said = d.log()[n:]
        ok = f"{k}/{f}" in said and "ssh-keyscan -p 2222 192.0.2.2" in said and "refusing to connect" in said
        t.rec(w + ":日志说清了怎么补,官方除外", t.impl == "bird" or ok)

    for w, kw in (("公钥不对", {"key": "changed"}), ("公钥文件不在", {"key": "nofile"}), ("私钥不认", {"mine": "stranger"}), ("私钥文件不在", {"mine": "nofile"}),
                  ("私钥是乱写的", {"mine": "junk"}), ("用户不对", {"user": "nobody-here"}), ("不是 SSH 的端口", {"port": 8282})):
        n = len(d.log())
        write(conf(**kw))
        d("configure")
        if t.impl == "rbird" and not t.mutate:
            # 官方这时还拿旧配置里的钥匙重连(重连发生在换上新配置之前),要再断一次才用新的;我们当场用新的
            lab.wait_until(w + ":不用再断一次", lambda: not up(), 8)
        d("restart rp")
        time.sleep(8)
        if w == "公钥文件不在":
            # 官方代码里是要拒绝的,但 libssh 对没有的文件答"不认识这个服务器",于是只告警、照样连
            print(f"{t.impl}:{w},连上了:{up()};" + " ".join(x.split("> ", 1)[-1] for x in d.log()[n:].split("\n") if "SSH Identity" in x or "SSH as" in x)[:300])
            t.rec(w + ":不连;官方连", up() == (t.impl == "bird"))
            explained(w, "nofile", n)
        else:
            t.rec(w + ":起不来", not up())
        t.rec(w + ":有告警或报错", t.impl == "bird" or bool(re.search("<(WARN|ERR)> .*rp: ", d.log()[n:])))
        t.rec(w + ":别的照常", "198.51.100.0/24" in d("show route").text)
        write(conf())
        d("configure")
        d("restart rp")
        t.rec(w + ":改对了就起来", bool(settle("起来", up, 25)))
    # 会话好好的时候改:只换登录的钥匙接着增量,换核对服务器的文件要从头要一遍;期间记录一直在。只看我们:官方见文档
    if t.impl == "rbird" and not t.mutate:
        for w, kw, q in (("换私钥", {"mine": "user2"}, "类型 1"), ("换公钥文件", {"mine": "user2", "key": "right2"}, "类型 2")):
            n, few, at = len(open(f"{k}/log").read()), [], len(d.log())
            write(conf(**kw))
            d("configure")
            asked = lambda: open(f"{k}/log").read()[n:].strip().split("\n")[0]
            end = time.monotonic() + 15
            while time.monotonic() < end and not (asked() and up()):
                few.append(d("show route table r4 count").text)
            if q not in asked() or not few or any(not x.startswith("2 of 2") for x in few):
                with open(f"{k}/sshd.log") as f:
                    raise lab.Fail(f"{w}:问的是 {asked()!r},期间的条数 {sorted(set(few))}\n被测:{d.log()[at:][-3000:]}\nsshd:{f.read()[-1500:]}")
            print(f"{w}:问的是 {asked()},期间查了 {len(few)} 次,条数一直是 2")
    # 文件里没有这个服务器
    n = len(d.log())
    write(conf("unknown"))
    d("configure")
    d("restart rp")
    time.sleep(8)
    print(f"{t.impl}:文件里没有这个服务器,连上了:{up()}")
    t.rec("文件里没有这个服务器:不连;官方连", up() == (t.impl == "bird"))
    explained("文件里没有这个服务器", "unknown", n)
    # 前面失败了几十次:描述符不能一次漏一个
    time.sleep(1)
    print(f"{t.impl}:描述符 开头 {base},失败几十次之后 {fds()}")
    t.rec("描述符没有越攒越多", fds() <= base + 4)
    # 没写公钥:不核对,照样连
    n = len(d.log())
    write(conf(None))
    d("configure")
    d("restart rp")
    t.rec("没写公钥也连", bool(settle("起来", up, 25)))
    if t.impl != "bird" and "the server is not verified" not in d.log()[n:]:
        print("没找到告警,日志:" + d.log()[n:][-3000:])
    t.rec("没写公钥有告警,官方没有", t.impl == "bird" or "the server is not verified" in d.log()[n:])
    # 服务器没了再回来
    write(conf())
    d("configure")
    d("restart rp")
    settle("起来", up, 25)
    os.kill(pid, 9)
    b.run(["pkill", "-9", "-f", f"{k}/sshd.conf"])
    b.run(["pkill", "-9", "-f", "sshd-session"])
    lab.wait_until("看出断了", lambda: not up(), 30)
    sshd()
    t.rec("服务器回来", bool(settle("起来", up, 30)))
    show("服务器回来")
    # 几兆的数据从隧道里过:一条不少
    if not t.mutate:
        rows = [[f"10.{i >> 8}.{i & 255}.0/24", 24 + i % 9, 64500 + i % 700] for i in range(50000)]
        with open(f"{k}/db.new", "w") as f:
            json.dump({"serial": 6, "roas": rows}, f)
        os.replace(f"{k}/db.new", f"{k}/db")
        lab.wait_until("五万条到齐", lambda: d("show route table r4 count").text.startswith("50000 of"), 60)
        t.routes("五万条", d("show route table r4").raw)
    base = conf()
    for x in BAD:
        write(base + f"protocol rpki x {{ roa4 {{ table r4; }}; remote 192.0.2.9; {x} }}\n")
        t.rec("配置:" + x, re.sub(r", expecting .*", "", d("configure check").text.replace(d.dir, "<目录>")))
