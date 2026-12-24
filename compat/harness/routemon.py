"""旁听一个节点里内核路由的增删,用来证明"没删过"或数"删了几条"。不要再用 `ip monitor`:它的接收缓冲受系统
上限限制,一次删几千条就会丢,而且不声不响(实测删 2000 条只记到五六百条)。

    import routemon
    m = routemon.Mon(node)            # 返回时已经在听了
    ...
    t = m.mark()                      # 要分段就用它:先收空再给时刻,此前发生的都在它前面
    ...
    r = m.stop()                      # 丢了通知,或者对不上内核前后的样子,抛 Invalid:这次不算数
    r.gone(table=3100, since=t)       # 删过的前缀:{前缀: 次数}
    r.short(want, table=3100)         # want 这些前缀最多同时缺几条、从什么时候缺到什么时候
    r.events                          # 逐条:Event(at, op, af, table, net, metric, proto, hops)

时刻是收到通知的时刻,比发生的时候晚一点。内核改得比这边收得快时会越落越远,`r.late()` 给出最多晚了多少;所以不要拿 `time.time()` 来分段。

怎么核对:先开始听,再拍一张内核全表;结束时收干净再拍一张。拿记到的通知从第一张推下去,必须与第二张逐条相同。

内核有些删除本来就不发通知:接口关掉或删掉时随它消失的路由。用例会动接口时写 `Mon(node, links=True)`,这种不算
错,放在 `r.silent` 里(只知道没了,不知道什么时候);不动接口的用例不要写,免得把真丢的放过去。接口断了又通又断时,内核自己的 fe80::/64 之类还会不声不响地冒出来:
再写上 `table=3100`,多出来的只核对这张表。
"""
import collections
import os
import socket
import struct
import subprocess
import tempfile

Event = collections.namedtuple("Event", "at op af table net metric proto hops")
"""op:add 新增,replace 原地换掉,append 加一个下一跳,del 删除。hops:{(类型, 网关, 接口号)}。at:time.time()。"""


class Invalid(Exception):
    """听漏了,这次的结果不能用。"""


# 在节点里跑的部分:只收原始报文,结束时一起交出来,免得边收边算跟不上。
# 每条记录:一个字母、时刻、长度、内容。B 开始时的全表,E 通知,A 结束时的全表,L 内核说丢了,
# S 从这时起一口气收了好一阵才收空(内容是收空的时刻),Z 正常收尾
_CHILD = r'''
import gc, os, select, socket, struct, sys, time
gc.disable()  # 几十万条记录攒着,回收一遍要停很久
def sock(size):
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
    s.setsockopt(socket.SOL_SOCKET, 33 if size > 1 << 16 else socket.SO_RCVBUF, size)  # 33:不受系统上限限制
    return s
def dump(tag):
    for af in (2, 10):
        for turn in range(20):
            s, got, again = sock(1 << 24), [], False
            s.bind((0, 0)); s.settimeout(60)
            s.send(struct.pack("=IHHII", 28, 26, 0x301, 1, 0) + struct.pack("=B11x", af))
            done = False
            while not done:
                b = s.recv(1 << 20); got.append(b)
                while len(b) >= 16:
                    n, ty, fl = struct.unpack_from("=IHH", b)
                    again |= bool(fl & 0x10)
                    if ty == 2: raise OSError("dump failed")
                    done |= ty == 3
                    b = b[(n + 3) & ~3:]
            s.close()
            if not again: break
        rec.extend((tag, time.time(), b) for b in got)
# 一次收一批:逐条收时每条都要进出一回内核,对方一秒删几十万条就跟不上
import ctypes as C
class Iov(C.Structure): _fields_ = [("base", C.c_void_p), ("len", C.c_size_t)]
class Msg(C.Structure): _fields_ = [("name", C.c_void_p), ("namelen", C.c_uint), ("iov", C.POINTER(Iov)), ("iovlen", C.c_size_t), ("ctl", C.c_void_p), ("ctllen", C.c_size_t), ("flags", C.c_int)]
class Hdr(C.Structure): _fields_ = [("m", Msg), ("got", C.c_uint)]
LOT, ROOM = 512, 8192
room = C.create_string_buffer(LOT * ROOM); view = memoryview(room)
iovs = (Iov * LOT)(*[Iov(C.addressof(room) + i * ROOM, ROOM) for i in range(LOT)])
hdrs = (Hdr * LOT)(*[Hdr(m=Msg(iov=C.pointer(iovs[i]), iovlen=1)) for i in range(LOT)])
assert C.sizeof(Hdr) == 64
grab = C.CDLL(None, use_errno=True).recvmmsg
def drain():
    global seen
    # 一律从上次收空算起:自己没轮上跑的那段,到的也都记晚了。平常每 10 毫秒至少转一圈,最多偏大这么多
    from_ = seen
    while True:
        n = grab(s.fileno(), hdrs, LOT, 0x40, None); now = time.time()
        if n < 0:
            e = C.get_errno()
            if e == 11: break
            if e == 4: continue
            if e != 105: raise OSError(e, "recvmmsg")
            rec.append((b"L", now, b"")); continue
        # 装不下的被截断:当成丢了
        if any(hdrs[i].m.flags & 0x20 for i in range(n)): rec.append((b"L", now, b""))
        rec.append((b"E", now, b"".join([view[i * ROOM : i * ROOM + hdrs[i].got] for i in range(n)])))
        # 没装满就是收空了
        if n < LOT: break
    if now - from_ > 0.03: rec.append((b"S", from_, struct.pack("=d", now)))
    seen = now
rec, seen = [], time.time()
s = sock(int(sys.argv[1])); s.bind((0, 0x40 | 0x400)); s.setblocking(False)
dump(b"B")
seen = time.time(); drain(); print("on", flush=True)
while True:
    r = select.select([s, 0], [], [], 0.01)[0]
    if s in r or not r: drain()
    elif 0 in r:
        if not os.read(0, 1): break
        drain(); print(repr(time.time()), flush=True)
drain(); dump(b"A"); seen = time.time(); drain()
with open(sys.argv[2], "wb") as f:
    for t, at, b in rec: f.write(t + struct.pack("=dI", at, len(b)) + b)
    f.write(b"Z" + struct.pack("=dI", 0, 0))
'''


def _attrs(b):
    while len(b) >= 4:
        n, t = struct.unpack_from("=HH", b)
        if n < 4:
            return
        yield t & 0x3FFF, b[4:n]
        b = b[(n + 3) & ~3:]


def _parse(b):
    """一个数据报里的路由:(删除, 标志, af, 表, 前缀, metric, 协议, 下一跳)。"""
    while len(b) >= 16:
        n, ty, fl = struct.unpack_from("=IHH", b)
        m, b = b[16:n], b[(n + 3) & ~3:]
        if ty not in (24, 25) or len(m) < 12:
            continue
        af, plen, _, tos, table, proto, _, kind, rf = struct.unpack_from("=8BI", m)
        if af not in (2, 10) or rf & 0x200:  # 缓存出来的不是路由
            continue
        size, dst, metric, gw, oif, multi = 4 if af == 2 else 16, None, 0, "", 0, None
        for t, v in _attrs(m[12:]):
            if t == 1:
                dst = v
            elif t == 4:
                oif = struct.unpack("=I", v)[0]
            elif t == 5:
                gw = socket.inet_ntop(af, v)
            elif t == 18:
                gw = "via " + socket.inet_ntop(struct.unpack_from("=H", v)[0], v[2:])
            elif t == 6:
                metric = struct.unpack("=I", v)[0]
            elif t == 9:
                multi = v
            elif t == 15:
                table = struct.unpack("=I", v)[0]
        hops = {(kind, gw, oif)}
        if multi is not None:
            hops = set()
            while len(multi) >= 8:
                ln, _, _, o = struct.unpack_from("=HBBI", multi)
                g = ""
                for t, v in _attrs(multi[8:ln]):
                    if t == 5:
                        g = socket.inet_ntop(af, v)
                    elif t == 18:
                        g = "via " + socket.inet_ntop(struct.unpack_from("=H", v)[0], v[2:])
                hops.add((kind, g, o))
                multi = multi[(ln + 3) & ~3:]
        net = f"{socket.inet_ntop(af, dst or bytes(size))}/{plen}"
        # tos 用得极少,并进 metric 里,键才不会撞
        yield ty == 25, fl, 4 if af == 2 else 6, table, net, metric | tos << 32, proto, frozenset(hops)


def _apply(st, op, k, hops):
    if op == "del":
        left = st.get(k, frozenset()) - hops
        if left:
            st[k] = left
        else:
            st.pop(k, None)
    elif op == "append":
        st[k] = st.get(k, frozenset()) | hops
    else:
        st[k] = hops


class Result:
    def __init__(self, before, after, events, silent, busy=()):
        self.before, self.after, self.events, self.silent, self.busy = before, after, events, silent, list(busy)
        """before、after:{(af, 表, 前缀, metric): 下一跳}。silent:没有通知就没了的键。"""

    def late(self, since=0, until=float("inf")):
        """这段时间里记的时刻最多可能晚多少秒:一直没收空过的那几段里最长的一段。判用时的要看它。"""
        return max((min(b, until) - max(a, since) for a, b in self.busy if a < until and b > since), default=0.0)

    def pick(self, op=None, table=None, since=None, until=None, proto=None, nets=None):
        ops = (op,) if isinstance(op, str) else op
        return [e for e in self.events if (ops is None or e.op in ops) and (table is None or e.table == table) and (since is None or e.at >= since)
                and (until is None or e.at < until) and (proto is None or e.proto == proto) and (nets is None or e.net in nets)]

    def gone(self, **kw):
        """删过的前缀和次数。去掉多下一跳里的一个也算,要分开看 `short`。"""
        return collections.Counter(e.net for e in self.pick("del", **kw))

    def short(self, want, table, since=0):
        """want 里的前缀在这张表里最多同时缺几条;第一次缺和最后一次补齐的时刻(没缺过是 None,没补齐是 None)。"""
        want, st, have = set(want), dict(self.before), collections.Counter()
        for k in st:
            if k[1] == table and k[2] in want:
                have[k[2]] += 1
        miss = {n for n in want if not have[n]}
        worst, first, last = 0, None, None
        seen = False

        def look(at):
            nonlocal worst, first, last, seen
            if at < since:
                return
            seen = True
            worst = max(worst, len(miss))
            if miss:
                first, last = first or max(at, since), None
            elif first and last is None:
                last = at

        for e in self.events:
            if e.table != table or e.net not in want:
                continue
            if e.at >= since and not seen:
                look(since)
            k = (e.af, e.table, e.net, e.metric)
            was = k in st
            _apply(st, e.op, k, e.hops)
            have[e.net] += (k in st) - was
            (miss.discard if have[e.net] else miss.add)(e.net)
            look(e.at)
        if not seen:
            look(since)
        return worst, first, last


class Mon:
    def __init__(self, node, links=False, buf=256 << 20, table=None, tight=None):
        """tight:要拿时刻判用时的写上容许落后几秒,超了 `stop` 就抛 Invalid。"""
        import lab

        self.links, self.table, self.tight = links, table, tight
        self.dir = tempfile.TemporaryDirectory()
        self.path = f"{self.dir.name}/raw"
        self.p = subprocess.Popen(["nsenter", "-t", str(node.p.pid), "-n", "python3", "-c", _CHILD, str(buf), self.path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        if self.p.stdout.readline() != "on\n":
            raise lab.Fail(f"旁听没起来,退出码 {self.p.wait(5)}")

    def mark(self):
        """此刻之前发生的全部收下,返回一个时刻:它们的 `at` 都不晚于它,之后的都不早于它。"""
        self.p.stdin.write("m")
        self.p.stdin.flush()
        x = self.p.stdout.readline()
        if not x:
            raise Invalid("旁听自己退出了")
        return float(x)

    def stop(self):
        self.p.stdin.close()
        rc = self.p.wait(120)
        if rc or not os.path.exists(self.path):
            raise Invalid(f"旁听自己退出了({rc})")
        with open(self.path, "rb") as f:
            raw = f.read()
        self.dir.cleanup()
        st, after, events, lost, i, end, busy = {}, {}, [], 0, 0, False, []
        while i < len(raw):
            tag, (at, n) = raw[i : i + 1], struct.unpack_from("=dI", raw, i + 1)
            b, i = raw[i + 13 : i + 13 + n], i + 13 + n
            lost, end = lost + (tag == b"L"), tag == b"Z"
            if tag in b"BA":
                for _, _, af, tb, net, me, _, hops in _parse(b):
                    # 同一个键可能分几条给出
                    _apply(st if tag == b"B" else after, "append", (af, tb, net, me), hops)
            elif tag == b"S":
                busy.append((at, struct.unpack("=d", b)[0]))
            elif tag == b"E":
                for gone, fl, af, tb, net, me, pr, hops in _parse(b):
                    op = "del" if gone else "replace" if fl & 0x100 else "append" if fl & 0x800 else "add"
                    events.append(Event(at, op, af, tb, net, me, pr, hops))
        if not end:
            raise Invalid("记录不完整")
        if lost:
            raise Invalid(f"内核丢了 {lost} 次通知,这次不算数")
        before = dict(st)
        for e in events:
            _apply(st, e.op, (e.af, e.table, e.net, e.metric), e.hops)
        silent = {k for k in st if k not in after}
        extra = {k for k in after if k not in st and self.table in (None, k[1])}
        # 只比有没有这条;下一跳的写法(比如自动选的接口)通知和全表偶尔不同,不当成漏听
        if extra or (silent and not self.links):
            show = lambda v: [f"表{k[1]} {k[2]} metric {k[3]}" for k in sorted(v, key=str)[:5]]
            raise Invalid(f"通知和内核对不上:没听到就没了 {len(silent)} 条 {show(silent)},没听到就有了 {len(extra)} 条 {show(extra)}")
        r = Result(before, after, events, silent, busy)
        if self.tight is not None and r.late() > self.tight:
            raise Invalid(f"旁听最多落后 {r.late():.2f} 秒,超过 {self.tight} 秒,时刻作不得准")
        if r.late() > 0.05:
            print(f"旁听最多落后 {r.late():.2f} 秒,{len(events)} 条通知", flush=True)
        return r
