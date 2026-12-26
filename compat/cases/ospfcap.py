"""抓 OSPF 报文并取出要逐字节比的部分。用 `-i any`(SLL2 头带接口号),所以一个 tcpdump 看得到全部接口。"""
import os
import socket
import struct

import lab

ip4 = socket.inet_ntoa


def must(t, name, got, want):
    """记录实际值。官方跑出来的必须等于按源码推出的期望值,不等就是用例写错;rbird 不等时照常往下走,由比较逐条报红。"""
    t.rec(name, got)
    if t.impl == "bird" and t.mutate is None and got != want:
        raise AssertionError(f"{name}:得到 {got!r},应为 {want!r}")


class Cap:
    def __init__(self, node):
        self.node, self.path = node, f"{node.dir}/ospf.pcap"
        self.pid = node.ask(op="spawn", argv=["tcpdump", "--immediate-mode", "-Z", "root", "-U", "-n", "-i", "any", "-y", "LINUX_SLL2", "-w", self.path, "ip proto 89 or ip6 proto 89"],
                            output=f"{node.dir}/tcpdump.log")["pid"]

        def up():
            if os.path.exists(self.path) and os.path.getsize(self.path) >= 24:
                return True
            if self.node.ask(op="poll", pid=self.pid)["rc"] is not None:
                raise lab.Fail("tcpdump 退出:" + open(f"{node.dir}/tcpdump.log").read())
        lab.wait_until("开始抓包", up)

    def packets(self):
        """[(接口号, 是否本机发出, 源地址, OSPF 报文)];只取完整的记录。v6 的源地址给空串。"""
        return [x[1:] for x in self.timed()]

    def timed(self):
        """同上,最前面多一个抓到的时刻(time.time())。"""
        with open(self.path, "rb") as f:
            b = f.read()
        e = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">"}[b[:4]]
        if (kind := struct.unpack(e + "I", b[20:24])[0]) != 276:
            raise lab.Fail(f"链路类型不是 SLL2:{kind}")
        out, p = [], 24
        while p + 16 <= len(b):
            n = struct.unpack(e + "I", b[p + 8:p + 12])[0]
            sec, usec = struct.unpack(e + "II", b[p:p + 8])
            r, p = b[p + 16:p + 16 + n], p + 16 + n
            if len(r) < n:
                break
            index, sent, x = struct.unpack("!I", r[4:8])[0], r[10] == 4, r[20:]
            if x[0] >> 4 == 4:
                out.append((sec + usec / 1e6, index, sent, ip4(x[12:16]), x[(x[0] & 15) * 4:struct.unpack("!H", x[2:4])[0]]))
            else:
                out.append((sec + usec / 1e6, index, sent, "", x[40:]))
        return out

    def hello(self, src):
        """该地址最近一次发出的 v2 hello(整个 OSPF 报文)。"""
        got = [o for _, sent, s, o in self.packets() if sent and s == src and o[:2] == b"\x02\x01"]
        return got[-1] if got else None

    def router_lsa(self, rid):
        """该路由器最新一份 v2 router-LSA 的链路:[(类型, 链路 ID, 链路数据, 度量)]。"""
        best = (-(1 << 32), [])
        for _, _, _, o in self.packets():
            if o[:2] != b"\x02\x04":
                continue
            p = 28
            for _ in range(struct.unpack("!I", o[24:28])[0]):
                h = o[p:p + 20]
                size, seq = struct.unpack("!H", h[18:20])[0], struct.unpack("!i", h[12:16])[0]
                body, p = o[p + 20:p + size], p + size
                if h[3] != 1 or ip4(h[8:12]) != rid or seq < best[0]:
                    continue
                n = struct.unpack("!H", body[2:4])[0]
                best = (seq, [(x[8], ip4(x[:4]), ip4(x[4:8]), struct.unpack("!H", x[10:12])[0]) for x in (body[4 + 12 * i:16 + 12 * i] for i in range(n))])
        return best[1]
