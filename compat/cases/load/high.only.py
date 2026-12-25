"""压力到"高":灌得猛的会话读速压到限速值以内,少量更新的会话照样及时,保活不掉(DESIGN 5.3)。

三个 eBGP 对端:big 有 BIG 条路由,不停地整份换属性;small 每 0.2 秒宣告一条新的;watch 只收 small 的,量一条变化从发出到收到多久。
保持时间都是 9 秒,big 自己的 keepalive 夹在积压的更新里。先在"正常"下跑一遍作对照,再把门槛调低,让它从头到尾都在"高"。
判据:"高"时 big 被读走的速率不超过 LIMIT(另给一成量法误差);small 的最久时延不超过 max(正常时最久的 1.5 倍, 1 秒),
一条不少;三个会话都不断、收到报文的间隔都不到保持时间的一半;最后逐条是新的。

官方没有这一级,只跑 rbird。反证:FREEZE=12 途中把进程停住 12 秒,保活那条必须不过;拿限速恒为不限的程序跑,读速那条必须不过。
"""
import json
import os
import re
import signal
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from common import head, link  # noqa: E402

COVERS = ["OVL-008"]
BIG, SECS = int(os.environ.get("BIG", 60000)), int(os.environ.get("SECS", 40))
LIMIT = int(os.environ.get("LIMIT", 1 << 20))  # "高"这一级每个外部会话每秒最多读多少字节
FREEZE = int(os.environ.get("FREEZE", 0))
HOLD = 9
CONF = head() + "".join(
    f"protocol bgp {n} {{ local 192.0.2.1 as 64500; neighbor 192.0.2.{k} as {64500 + k}; passive; hold time {HOLD}; ipv4 {{ import all; export {e}; }}; }}\n"
    for n, k, e in (("big", 2, "none"), ("small", 3, "none"), ("watch", 4, 'where proto = "small" || net = 203.0.113.0/24')))
FEED = r'''
import fcntl, json, select, socket, struct, sys, time
left = lambda s: struct.unpack("i", fcntl.ioctl(s.s, 0x5411, b"\0" * 4))[0]  # SIOCOUTQ
BIG, SECS, HOLD, OUT = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
msg = lambda t, b=b"": b"\xff" * 16 + struct.pack("!HB", 19 + len(b), t) + b
def ann(k, ver, nlri):
    a = b"\x40\x01\x01\0\x40\x02\x06\x02\x01" + struct.pack("!I", 64500 + k) + b"\x40\x03\x04\xc0\0\2" + bytes([k]) + b"\xc0\x08\x04" + struct.pack("!HH", 65010, ver)
    return msg(2, struct.pack("!HH", 0, len(a)) + a + nlri)
net = lambda i: b"\x18" + struct.pack("!I", (20 << 24) + (i << 8))[:3]
full = [[ann(2, v, b"".join(map(net, range(i, min(i + 5, BIG))))) for i in range(0, BIG, 5)] for v in (1, 2)]
class S:
    def __init__(s, k):
        s.k, s.out, s.buf, s.last, s.gap, s.sent, s.end, s.kept = k, b"", b"", None, 0, 0, None, 0
        s.s = socket.create_connection(("192.0.2.1", 179), 20, (f"192.0.2.{k}", 0))
        s.s.sendall(msg(1, struct.pack("!BHH", 4, 64500 + k, HOLD) + socket.inet_aton(f"192.0.2.{k}") + b"\x0e\x02\x0c\x01\x04\0\x01\0\x01\x41\x04" + struct.pack("!I", 64500 + k)) + msg(4))
        while b"\x00\x13\x04" not in s.buf: s.buf += s.s.recv(4096)
        s.buf, s.last = b"", time.monotonic()
        s.s.setblocking(False)
    def push(s):
        try:
            n = s.s.send(s.out[:1 << 18]); s.sent += n; s.out = s.out[n:]
        except BlockingIOError: pass
        except OSError as e: s.end = s.end or str(e)
    def pull(s):
        """收到的 (类型, 内容);顺手记两个报文之间最久隔多久。"""
        try: b = s.s.recv(1 << 18)
        except BlockingIOError: return []
        except OSError as e: s.end = s.end or str(e); return []
        if not b: s.end = s.end or "对方关了"; return []
        now = time.monotonic(); s.gap = max(s.gap, now - s.last); s.last = now
        s.buf += b; r = []
        while len(s.buf) >= 19 and len(s.buf) >= (n := struct.unpack("!H", s.buf[16:18])[0]):
            r.append((s.buf[18], s.buf[19:n])); s.buf = s.buf[n:]
        return r
big, small, watch = S(2), S(3), S(4)
t0 = time.monotonic(); at, late, k, turn, pos, state = {}, {}, 0, 0, 0, "load"
beat = probe = mark = t0; done = None; begun = None; primed = False; rate0 = 0
while True:
    now = time.monotonic()
    if now >= beat:
        beat += HOLD / 3
        for s in (big, small, watch): s.out += msg(4)
    if state == "flood" and now >= probe:
        probe = now + 0.2; k += 1; at[k] = now
        small.out += ann(3, 1, b"\x18\x0a" + struct.pack("!H", k))
    # big:先整份发一遍,再来回换属性;时候到了补齐第二版,最后一条是记号
    if len(big.out) < 1 << 18:
        if state != "last":
            big.out += b"".join(full[turn][pos:pos + 2000]); pos += 2000
            if pos >= len(full[0]):
                pos, turn = 0, 1 - turn
                if state == "load": state = "prime"; small.out += ann(3, 1, b"\x18\x0b\0\0")
        if state == "flood" and now - begun > SECS:
            state, took, moved = "last", now - begun, big.sent - left(big) - rate0
            big.out += b"".join(full[1]) + ann(2, 2, b"\x18\xcb\0\x71")
    # watch 的首次下发有压力时本来就放慢,没走到的前缀要等它:先送一条探路,到了才开始计;30 秒不到也开始,
    # 那时少量更新那条自然判不过
    if state == "prime" and (primed or now - t0 > 30): state, begun, probe, rate0 = "flood", now, now, big.sent - left(big)
    up = [s for s in (big, small, watch) if not s.end]
    if len(up) < 3 or done and now > done + 1 or now - t0 > SECS + 150: break
    r, w, _ = select.select([s.s for s in up], [s.s for s in up if s.out], [], 0.02)
    for s in up:
        if s.s in w: s.push()
        if s.s in r:
            for t, b in s.pull():
                if t == 3: s.end = "NOTIFICATION " + b[:2].hex()
                if t == 2 and s is watch:
                    a = 4 + struct.unpack("!H", b[2:4])[0]; b = b[a:]
                    while b:
                        n = 1 + (b[0] + 7) // 8; p, b = b[1:n], b[n:]
                        if p[0] == 10: late.setdefault(struct.unpack("!H", p[1:3])[0], time.monotonic())
                        if p[0] == 11: primed = True
                        if p[0] == 203: done = done or time.monotonic()
wait = sorted(late[i] - at[i] for i in at if i in late)
json.dump({"改动": k, "传到": len(wait), "中位毫秒": wait and round(wait[len(wait) // 2] * 1000, 1), "最久毫秒": round(wait[-1] * 1000, 1) if wait else 1e9, "半秒以上的": [[i, round(at[i] - begun, 1), round(late[i] - at[i], 2)] for i in at if i in late and late[i] - at[i] > 0.5][:20],
  "big 每秒 MB": round(moved / took / 1e6, 2) if state == "last" else None, "收齐": bool(done), "最后一份又用了几秒": done and begun and round(done - begun - took, 1),
  "最久没收到报文秒": {n: round(max(s.gap, (s.last and time.monotonic() - s.last)), 2) for n, s in (("big", big), ("small", small), ("watch", watch))},
  "断开": {n: s.end for n, s in (("big", big), ("small", small), ("watch", watch)) if s.end}}, open(OUT + ".new", "w"), ensure_ascii=False)
import os; os.rename(OUT + ".new", OUT)
time.sleep(HOLD * 0.6)  # 连着,让那头数完
'''


def one(t, name, more):
    import lab

    a, b = t.lab.node("a" + name), t.lab.node("b" + name)
    link(a, b, "eth0", "eth0", ["192.0.2.1/24"], [f"192.0.2.{k}/24" for k in (2, 3, 4)], 1)
    d = t.dut(a, CONF, files={"rbird.limits": f"state-dir = {a.dir}/state\nmemory-limit = 128M\n{more}"})
    lab.wait_until("级别到位", lambda: not more or "high" in d("show status load").text, 10)
    out = f"{b.dir}/res"
    b.ask(op="spawn", argv=[sys.executable, "-c", FEED, str(BIG), str(SECS), str(HOLD), out], cwd="/", output=f"{b.dir}/err")
    seen, t0 = set(), time.monotonic()
    while not os.path.exists(out) and time.monotonic() < t0 + SECS + 170:
        seen |= set(re.findall(r"Memory level:\s+(\S+)", d("show status load").text))
        if FREEZE and more and time.monotonic() > t0 + 15 and "停过" not in seen:
            seen.add("停过")
            os.kill(d.pid(), signal.SIGSTOP)
            time.sleep(FREEZE)
            os.kill(d.pid(), signal.SIGCONT)
        time.sleep(0.5)
    if not os.path.exists(out):
        raise lab.Fail("灌的那头没写出结果:" + open(f"{b.dir}/err").read()[-1500:])
    with open(out) as f:
        r = json.load(f)
    r["级别"] = sorted(seen)
    # 会话还在才数得到
    r["第二版条数"] = int(d("show route where bgp_community ~ [(65010, 2)] count").text.split()[0])
    r["断开过"] = len(re.findall(r"(?:big|small|watch): (?:Error|Received|Connection)", d.log()))
    print(name, json.dumps(r, ensure_ascii=False), flush=True)
    d.stop()
    t.rec(name, json.dumps(r, ensure_ascii=False))
    return r


def run(t):
    free = one(t, "n", "")
    high = one(t, "h", "memory-elevated = 1%\nmemory-high = 2%\nmemory-critical = 99%\n")
    ok = {}
    for n, r in (("正常", free), ("高", high)):
        ok |= {
            f"{n}:没有会话断开": not r["断开"] and not r["断开过"],
            f"{n}:保活没迟(最久间隔不到保持时间的一半)": max(r["最久没收到报文秒"].values()) < HOLD / 2,
            f"{n}:路由少的那条一条不少": r["传到"] == r["改动"] > SECS,
            f"{n}:最后逐条是新的": r["收齐"] and r["第二版条数"] == BIG + 1,
        }
    ok["对照一直是正常"] = free["级别"] == ["normal"]
    ok["一直在高"] = high["级别"] == ["high"]
    got, cap = high["big 每秒 MB"] * 1e6 if high["big 每秒 MB"] else None, LIMIT * 1.1
    ok[f"高:灌得猛的读速 {got and round(got / 1e6, 2)} MB/秒,限速 {LIMIT / 1e6:.2f}"] = got is not None and got <= cap < free["big 每秒 MB"] * 1e6
    late = max(1.5 * free["最久毫秒"], 1000)
    ok[f"高:少量更新的最久 {high['最久毫秒']} 毫秒,线是 {late:.0f}"] = high["最久毫秒"] <= late
    for k, v in ok.items():
        print("达标  " if v else "不达标", k, flush=True)
    bad = [k for k, v in ok.items() if not v]
    if bad:
        raise AssertionError(";".join(bad))
