#!/usr/bin/env python3
"""与官方 bird 对拍。要在独立的网络命名空间里、有 CAP_NET_ADMIN 和 CAP_SYS_ADMIN 时跑。

    S(bird) ──┬── R(bird)  ──┬── D(bird)
              └── U(relay) ──┘

S 发出带各种属性的路由;R 与 U 配置相同,各自转给 D。
比两处:R 和 U 从 S 收到的属性;D 从 R 和从 U 收到的属性。
用法:interop.py <relay 程序> [场景…]
"""
import collections, os, random, re, signal, subprocess, sys, tempfile, time

sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../../../compat/harness"))
import guard

guard.isolate()  # 下面直接在当前命名空间里建网卡:先换进新的,不是专用实验机就退出

RELAY = sys.argv[1]
TMP = tempfile.mkdtemp()
ADDR = {'s': 10, 'r': 20, 'u': 30, 'd': 40}
random.seed(5)


def sh(c, check=True):
    p = subprocess.run(c, shell=True, capture_output=True, text=True)
    if check and p.returncode:
        raise SystemExit(f'{c}\n{p.stdout}{p.stderr}')
    return p.stdout


def ip4(n): return f'192.0.2.{ADDR[n]}'
def ip6(n): return f'2001:db8::{ADDR[n]}'


NS = {}


def network():
    sh('ip link add br0 type bridge; ip link set lo up; ip link set br0 up')
    for a in (f'{ip4("u")}/24', f'{ip6("u")}/64 nodad', f'fe80::{ADDR["u"]}/64 nodad'):
        sh(f'ip addr add {a} dev br0', check=False)
    for n in 'srd':
        p = subprocess.Popen(['unshare', '-n', 'sleep', '100000'])
        time.sleep(0.2)
        NS[n] = p
        sh(f'ip link add v{n} type veth peer name br0 netns {p.pid} && ip link set v{n} master br0 up')
        x = f'nsenter -t {p.pid} -n '
        sh(x + 'ip link set lo up')
        sh(x + 'sysctl -qw net.ipv6.conf.br0.addr_gen_mode=1', check=False)
        sh(x + 'ip link set br0 up')
        for a in (f'{ip4(n)}/24', f'{ip6(n)}/64 nodad', f'fe80::{ADDR[n]}/64 nodad'):
            sh(x + f'ip addr add {a} dev br0', check=False)


def bird_session(me, peer, o):
    """一个会话的选项 → bird 配置。o 是从 me 的角度写的。"""
    a = ip6 if o.get('v6') else ip4
    l = [f'protocol bgp {peer} {{', f'  local {a(me)} as {o["local_as"]};',
         f'  neighbor {a(peer)} as {o["remote_as"]};', '  connect delay time 1;',
         '  error wait time 1, 2;']
    t = {'direct': 'direct;', 'multihop': 'multihop {};', 'hold': 'hold time {};'}
    b = {'rr_client': 'rr client', 'rs_client': 'rs client', 'as4': 'enable as4',
         'ext_messages': 'enable extended messages', 'allow_med': 'allow bgp_med',
         'confederation_member': 'confederation member', 'passive': 'passive',
         'enforce_first_as': 'enforce first as'}
    for k, v in o.items():
        if k in t: l.append('  ' + t[k].format(v))
        elif k in b: l.append(f'  {b[k]} {"on" if v else "off"};')
        elif k == 'rr_cluster_id': l.append(f'  rr cluster id {v};')
        elif k == 'confederation': l.append(f'  confederation {v};')
        elif k == 'role': l.append(f'  local role {v};')
        elif k == 'gr': l.append('  graceful restart on;')
        elif k == 'llgr': l.append('  long lived graceful restart on;')
        elif k == 'gr_time': l.append(f'  graceful restart time {v};')
        elif k == 'llgr_time': l.append(f'  long lived stale time {v};')
    for af in o.get('af', ['ipv4']):
        l.append(f'  {af} {{ import all; export {o.get("export", "all")};')
        for k, v in o.items():
            if k == 'nh_self': l.append(f'    next hop self {v};')
            if k == 'nh_keep': l.append(f'    next hop keep {v};')
            if k == 'add_path': l.append(f'    add paths {["off", "rx", "tx", "on"][v]};')
            if k == 'ext_nh': l.append('    extended next hop on;')
            if k == 'aigp': l.append('    aigp on;')
        l.append('  };')
    return '\n'.join(l + ['}'])


def relay_session(me, peer, o):
    a = ip6 if o.get('v6') else ip4
    l = [f'[{peer}]', f'local={a(me)}', f'remote={a(peer)}']
    chan = {k: v for k, v in o.items() if k in ('nh_self', 'nh_keep', 'add_path', 'ext_nh', 'aigp')}
    def yes(v):
        if isinstance(v, str) and re.fullmatch(r'[\d.]+\.\d+', v): return int.from_bytes(bytes(map(int, v.split('.'))), 'big')
        return {'on': 1, 'off': 0}.get(v, v)
    for k, v in o.items():
        if k in chan or k in ('af', 'v6', 'export'): continue
        l.append(f'{k}={yes(v)}')
    for af in o.get('af', ['ipv4']):
        l.append(f'channel={af}')
        l += [f'{k}={yes(v)}' for k, v in chan.items()]
    return '\n'.join(l)


def routes(n, v6=False, big=False, confed=False):
    """带随机属性的静态路由。只用文档保留的 ASN 和地址段当值。"""
    out = []
    asn = lambda: random.choice([64496, 64511, 65536, 65551, 65540])
    for i in range(n):
        p = f'2001:db8:{i + 256:x}::/48' if v6 else f'10.{i >> 8}.{i & 255}.0/{random.choice([24, 24, 24, 25, 28, 32])}'
        a = [f'bgp_path.prepend({asn()});' for _ in range(random.randrange(5))]
        r = random.random
        if r() < .5: a += [f'bgp_community.add(({random.randrange(65536)},{random.randrange(65536)}));' for _ in range(random.randrange(1, 300 if big and r() < .05 else 6))]
        if r() < .3: a += [f'bgp_large_community.add(({asn()},{random.randrange(9)},{random.randrange(1 << 32)}));' for _ in range(random.randrange(1, 4))]
        if r() < .3:
            a.append(f'bgp_ext_community.add((rt,{asn()},{random.randrange(65536)}));')
            a.append(f'bgp_ext_community.add((ro,198.51.100.{i % 250},{i % 100}));')
            a.append('bgp_ext_community.add((generic,0x43000000,0x1));')
        if r() < .3: a.append(f'bgp_med = {random.randrange(1000)};')
        if r() < .3: a.append(f'bgp_local_pref = {random.randrange(50, 300)};')
        if r() < .3: a.append(f'bgp_origin = {random.choice(["ORIGIN_IGP", "ORIGIN_EGP", "ORIGIN_INCOMPLETE"])};')
        if r() < .1: a.append('odd = hex:00:01:02:ff;')
        if r() < .05: a.append(f'bgp_community.add(({random.choice(["65535,65281", "65535,65282", "65535,65283", "65535,6"])}));')
        out.append(f'  route {p} blackhole {{ {" ".join(a)} }};')
    return out


def node(name, sessions, extra=''):
    c = [f'log "{TMP}/{name}.log" all;', f'router id 10.0.0.{ADDR[name]};', 'timeformat base iso long;',
         'debug protocols { events, states };',
         'attribute bgp 0xf0 bytestring odd;', 'protocol device {}', 'protocol direct { ipv4; ipv6; }', extra]
    for peer, o in sessions: c.append(bird_session(name, peer, o))
    open(f'{TMP}/{name}.conf', 'w').write('\n'.join(c) + '\n')
    x = ['nsenter', '-t', str(NS[name].pid), '-n']
    return subprocess.Popen(x + ['bird', '-f', '-c', f'{TMP}/{name}.conf', '-s', f'{TMP}/{name}.ctl', '-P', f'{TMP}/{name}.pid'])


def birdc(n, cmd):
    return sh(f'birdc -s {TMP}/{n}.ctl "{cmd}"', check=False)


class Relay:
    def __init__(self, sessions, opts=''):
        g = f'addr4={ip4("u")}\naddr6={ip6("u")}\nll=fe80::{ADDR["u"]}\nrouter_id=10.0.0.{ADDR["u"]}\n{opts}\n'
        open(f'{TMP}/u.conf', 'w').write(g + '\n'.join(relay_session('u', p, o) for p, o in sessions))
        self.log = open(f'{TMP}/u.log', 'w')
        self.p = subprocess.Popen([RELAY, f'{TMP}/u.conf', f'{TMP}/u.dump'], stdin=subprocess.PIPE, stdout=self.log, stderr=self.log, text=True)

    def cmd(self, c):
        self.p.stdin.write(c + '\n'); self.p.stdin.flush()

    def dump(self):
        f = f'{TMP}/u.dump'
        if os.path.exists(f): os.unlink(f)
        self.cmd('dump')
        for _ in range(100):
            if os.path.exists(f): return parse_dump(open(f).read())
            time.sleep(.05)
        raise SystemExit('relay 没有响应:' + open(f'{TMP}/u.log').read()[-2000:])


def parse_dump(t):
    out = collections.defaultdict(list)
    cur = None
    for l in t.splitlines():
        if l[0] != '\t':
            h, info = l.split('|')
            n, proto, _ = h.split()
            cur = [info.strip()]
            out[proto, n].append(cur)
        else: cur.append(l)
    return out


def parse_birdc(t):
    out = collections.defaultdict(list)
    net = cur = None
    for l in t.splitlines():
        m = re.match(r'(\S*)\s+(unicast|unreachable|blackhole)\s+\[(\S+) [^\]]*\]( \*)?( \(.*)$', l)
        if m:
            net = m[1] or net
            cur = [m[5].strip()]
            out[m[3], net].append(cur)
        elif l.startswith('\t') and cur is not None:
            if l.startswith('\tvia'): cur.append(re.sub(r' on .*', '', l))
            elif not l.startswith('\tType'): cur.append(l)
    return out


def pick(d, proto): return {n: sorted(v) for (p, n), v in d.items() if p == proto}


def compare(what, a, b):
    bad = [n for n in sorted(set(a) | set(b)) if a.get(n) != b.get(n)]
    print(f'  {what}: bird {len(a)} 条,本程序 {len(b)} 条,不同 {len(bad)} 条')
    for n in bad[:3]:
        print('   ', n, '\n      bird  ', a.get(n), '\n      本程序', b.get(n))
    return not bad and len(a) > 0


def as_r(d):
    """把 U 的地址换成 R 的,才能直接比。"""
    t = lambda s: re.sub(r'2001:db8::30\b', '2001:db8::20', s.replace('192.0.2.30', '192.0.2.20').replace('fe80::30', 'fe80::20').replace('10.0.0.30', '10.0.0.20'))
    return {n: sorted([[t(l) for l in r] for r in v]) for n, v in d.items()}


def wait(f, secs=25):
    end = time.time() + secs
    while time.time() < end:
        if f(): return True
        time.sleep(.3)
    return False


def flip(o, **kw):
    r = dict(o, local_as=o['remote_as'], remote_as=o['local_as'])
    r.update(kw)
    return {k: v for k, v in r.items() if v is not None}


E1 = dict(local_as=64500, remote_as=64496)       # 中转方看 S
E2 = dict(local_as=64500, remote_as=64510)       # 中转方看 D
I = dict(local_as=64500, remote_as=64500)
no = dict(rr_client=None, rs_client=None, nh_self=None, nh_keep=None, rr_cluster_id=None, allow_med=None, enforce_first_as=None)
# 场景:(中转方对 S 的选项, 对 D 的选项, S 与 D 一侧要改的, 路由参数)
SCEN = {
    'ebgp': (E1, E2, {}, {}, {}),
    'ebgp-med': (E1, dict(E2, allow_med=1, nh_keep='on'), {}, {}, {}),
    'rr': (dict(I, rr_client=1), I, {}, {}, {}),
    'rr-cluster': (dict(I, rr_client=1, rr_cluster_id='10.9.9.9'), dict(I, rr_client=1, rr_cluster_id='10.9.9.8', nh_self='ibgp'), {}, {}, {}),
    'ibgp-to-ebgp': (dict(I, direct=1), dict(E2, nh_self='on'), {}, {}, {}),
    'ebgp-to-ibgp': (E1, dict(I, nh_self='ebgp'), {}, {}, {}),
    'rs': (dict(E1, rs_client=1), dict(E2, rs_client=1), {}, {}, {}),
    'as2': (dict(E1), dict(E2), dict(as4=0), dict(as4=0), {}),
    'as2-ibgp': (dict(I, rr_client=1), I, dict(as4=0), {}, {}),
    'addpath': (dict(E1, add_path=3), dict(E2, add_path=3), {}, {}, dict(twice=1)),
    'ipv6': (dict(E1, af=['ipv4', 'ipv6'], v6=1, ext_nh=1), dict(E2, af=['ipv4', 'ipv6'], v6=1, ext_nh=1), {}, {}, dict(v6=1)),
    'extmsg': (dict(E1, ext_messages=1), dict(E2, ext_messages=1), {}, {}, dict(big=1)),
    'roles': (dict(E1, role='customer'), dict(E2, role='provider'), dict(role='provider'), dict(role='customer'), {}),
    'confed': (dict(local_as=64506, remote_as=64505, confederation=64500, confederation_member=1, direct=1),
               dict(local_as=64506, remote_as=64507, confederation=64500, confederation_member=1, direct=1), {}, {}, {}),
    'confed-out': (dict(local_as=64506, remote_as=64505, confederation=64500, confederation_member=1, direct=1),
                   dict(local_as=64506, remote_as=64510, confederation=64500), {}, dict(remote_as=64500, confederation=None), {}),
    'confed-rs': (dict(local_as=64506, remote_as=64505, confederation=64500, confederation_member=1, direct=1),
                  dict(local_as=64506, remote_as=64510, confederation=64500, rs_client=1), {}, dict(remote_as=64500, confederation=None), {}),
}


def static(rt, n=1500):
    x = []
    for v6 in ([False, True] if rt.get('v6') else [False]):
        for k in range(2 if rt.get('twice') else 1):
            t = 'ipv6' if v6 else 'ipv4'
            x += [f'protocol static st{t}{k} {{ {t} {{ preference {200 - k}; }};'] + routes(n, v6, rt.get('big')) + ['}']
    return '\n'.join(x)


def scenario(name):
    os_, od, xs, xd, rt = SCEN[name]
    print(f'== {name}')
    s_side = flip(os_, **{**no, **xs}); d_side = flip(od, **{**no, **xd})
    if s_side['local_as'] == s_side['remote_as']: s_side['nh_self'] = 'on'
    if 'role' in xs: s_side['role'] = xs['role']
    only, bgp = 'where source = RTS_STATIC', 'where source = RTS_BGP'
    procs = [node('s', [(p, dict(s_side, export=only)) for p in 'ru'], static(rt)),
             node('r', [('s', dict(os_, export=bgp)), ('d', dict(od, export=bgp))]),
             node('d', [(p, dict(d_side, export='none')) for p in 'ru'])]
    u = Relay([('s', os_), ('d', od)])
    ok = False
    try:
        def ready():
            t = birdc('d', 'show protocols all')
            return t.count('Established') >= 2
        up = wait(ready)
        n = [0]
        def settled():
            c = birdc('d', 'show route count') + birdc('r', 'show route count')
            r = c == n[0]; n[0] = c
            return r
        time.sleep(1.5); wait(settled)
        rb = parse_birdc(birdc('r', 'show route all')); ub = u.dump()
        db = parse_birdc(birdc('d', 'show route all'))
        a = compare('收(来自 S)', pick(rb, 's'), pick(ub, 's'))
        b = compare('发(D 看到的)', pick(db, 'r'), as_r(pick(db, 'u')))
        if name == 'confed-rs':
            # 官方 bird 发给 rs client 的路径里带着联盟段,D 会拒收;要求我们一模一样
            log = open(f'{TMP}/d.log').read()
            n = [log.count(f'<RMT> {p}: Invalid route') for p in 'ru']
            print(f'  D 因联盟段拒收:来自 bird {n[0]} 条,来自本程序 {n[1]} 条')
            b = n[0] == n[1] > 0
        ok = up and a and b
        if not ok: diag()
    finally:
        u.cmd('quit')
        for p in procs: p.kill()
        for p in procs + [u.p]: p.wait()
    return ok


def pair_up(os_, od, s_extra='', s_opts={}):
    """S、R、U、D 都起好,返回 (进程表, relay)。"""
    bgp = 'where source = RTS_BGP'
    s_side = flip(os_, **{**no, **s_opts})
    procs = {'s': node('s', [(p, dict(s_side, export='where source = RTS_STATIC')) for p in 'ru'], s_extra),
             'r': node('r', [('s', dict(os_, export=bgp)), ('d', dict(od, export=bgp))]),
             'd': node('d', [(p, dict(flip(od, **no), export='none')) for p in 'ru'])}
    return procs, Relay([('s', os_), ('d', od)])


def finish(procs, u):
    try: u.cmd('quit')
    except OSError: pass
    for p in procs.values(): p.kill()
    for p in list(procs.values()) + [u.p]: p.wait()


def have(u, n):
    """R、U、D 是否都正好有 n 条来自 S 的路由。"""
    return (len(pick(parse_birdc(birdc('r', 'show route all')), 's')) == n and len(pick(u.dump(), 's')) == n)


def refresh():
    """两个方向的路由刷新(增强刷新带 BoRR / EoRR)。"""
    procs, u = pair_up(E1, E2, static({}, 300))
    try:
        ok = wait(lambda: have(u, 300))
        u.cmd('refresh s'); birdc('d', 'reload in u'); time.sleep(2)
        t = open(f'{TMP}/u.log').read()
        ok &= 'refresh true' in t and 'refresh end: 0 stale routes' in t and have(u, 300)
        # 收过滤器变了:D 会要求 U 重发,收完后只剩符合的
        c = open(f'{TMP}/d.conf').read().replace('import all', 'import where net.len > 24')
        open(f'{TMP}/d.conf', 'w').write(c); birdc('d', 'configure'); time.sleep(2)
        d = parse_birdc(birdc('d', 'show route all'))
        a, b = pick(d, 'r'), as_r(pick(d, 'u'))
        return compare('刷新后 D 看到的', a, b) and len(a) < 200 and ok
    finally: finish(procs, u)


def graceful():
    """S 平滑重启:路由先留着,回来后收完 End-of-RIB 再去掉少了的。"""
    os_ = dict(E1, gr=1)
    procs, u = pair_up(os_, E2, static({}, 300))
    try:
        ok = wait(lambda: have(u, 300))
        procs['s'].kill(); procs['s'].wait(); time.sleep(1.5)
        kept = have(u, 300)
        print('  S 被杀后两边都还有 300 条:', kept)
        random.seed(5)
        side = dict(flip(os_, **no), export='where source = RTS_STATIC')
        procs['s'] = node('s', [(p, side) for p in 'ru'], static({}, 200))
        back = wait(lambda: have(u, 200))
        print('  S 回来后两边都只剩 200 条:', back)
        t = open(f'{TMP}/u.log').read()
        d = parse_birdc(birdc('d', 'show route all'))
        return compare('D 看到的', pick(d, 'r'), as_r(pick(d, 'u'))) and ok and kept and back and 'graceful restart done' in t
    finally: finish(procs, u)


def own_restart():
    """本程序平滑重启:官方 bird(D)要一直留着我们的路由,收到 End-of-RIB 后去掉少了的。"""
    os_, od = dict(E1, gr=1), dict(E2, gr=1)
    procs, u = pair_up(os_, od, static({}, 300))
    count = lambda: len(pick(parse_birdc(birdc('d', 'show route all')), 'u'))
    try:
        ok = wait(lambda: have(u, 300)); time.sleep(1)
        full = count()
        u.p.kill(); u.p.wait()
        time.sleep(1)
        # 趁我们不在,S 少了 100 条
        t = open(f'{TMP}/s.conf').read().split('\n')
        rt = [i for i, l in enumerate(t) if l.startswith('  route ')]
        open(f'{TMP}/s.conf', 'w').write('\n'.join(l for i, l in enumerate(t) if i not in rt[200:]))
        birdc('s', 'configure'); time.sleep(.5)
        u = Relay([('s', os_), ('d', od)], 'recovering=1')
        seen = []
        end = time.time() + 12
        while time.time() < end:
            seen.append(count())
            if have(u, 200) and seen[-1] < full: break
            time.sleep(.1)
        time.sleep(1)
        d = parse_birdc(birdc('d', 'show route all'))
        a, b = pick(d, 'r'), as_r(pick(d, 'u'))
        log = re.findall(r'u: (Neighbor graceful restart \w+)', open(f'{TMP}/d.log').read())
        print(f'  D 上来自我们的路由:重启前 {full},期间最少 {min(seen)},之后 {len(b)};D 的日志 {log}')
        return compare('重启后 D 看到的', a, b) and ok and min(seen) >= len(b) and log[-1].endswith('done') \
            and 'recovery done' in open(f'{TMP}/u.log').read()
    finally: finish(procs, u)


def llgr():
    """S 一直不回来:先进长期平滑重启(打 LLGR_STALE、优先级降到最低),再过期清掉。"""
    os_ = dict(E1, gr=1, llgr=1, gr_time=4, llgr_time=10)
    # 数据里不能有原本就带 LLGR_STALE 的路由:官方 bird 碰到会卡住,见 docs/modules/bgp.md
    procs, u = pair_up(os_, E2, static({}, 300).replace('65535,6)', '65535,60)'))
    try:
        ok = wait(lambda: have(u, 300))
        procs['s'].kill(); procs['s'].wait(); time.sleep(7)
        rb, ub = pick(parse_birdc(birdc('r', 'show route all')), 's'), pick(u.dump(), 's')
        ok &= compare('变陈旧后', rb, ub)
        stale = sum('(65535,6)' in str(v) for v in ub.values())
        print(f'  带 LLGR_STALE 的 {stale} 条')
        d = parse_birdc(birdc('d', 'show route all'))
        ok &= compare('变陈旧后 D 看到的', pick(d, 'r'), as_r(pick(d, 'u')))
        gone = wait(lambda: have(u, 0), 15)
        print('  过期后两边都清空:', gone)
        return ok and stale == len(ub) and gone
    finally: finish(procs, u)


def malformed():
    """同样的坏报文喂给官方 bird 和本程序:日志、留下的路由、回的 NOTIFICATION 都要一样。"""
    procs = {n: node(n, s) for n, s in (('r', [('s', dict(E1, af=['ipv4', 'ipv6'], export='none'))]), )}
    u = Relay([('s', dict(E1, af=['ipv4', 'ipv6']))])
    try:
        time.sleep(1)
        ok = True
        for seed in range(16):
            for f in 'ru':
                if os.path.exists(f'{TMP}/inj.{f}'): os.unlink(f'{TMP}/inj.{f}')
            marks = {n: len(rmt(n)) for n in 'ru'}
            x = ['nsenter', '-t', str(NS['s'].pid), '-n', sys.executable, os.path.join(os.path.dirname(__file__), 'inject.py')]
            js = {n: subprocess.Popen(x + [ip4('s'), ip4(n), str(seed), f'{TMP}/inj.{n}', f'{TMP}/go']) for n in 'ru'}
            wait(lambda: all(os.path.exists(f'{TMP}/inj.{n}') for n in 'ru'), 12)
            time.sleep(.3)
            rr = pick(parse_birdc(birdc('r', 'show route all')), 's'); ur = pick(u.dump(), 's')
            logs = {n: rmt(n)[marks[n]:] for n in 'ru'}
            note = {n: open(f'{TMP}/inj.{n}').read() for n in 'ru'}
            open(f'{TMP}/go', 'w').close()
            for j in js.values(): j.wait()
            os.unlink(f'{TMP}/go')
            same = rr == ur and logs['r'] == logs['u'] and note['r'] == note['u']
            print(f'  种子 {seed}:路由 {len(rr)}/{len(ur)},错误日志 {len(logs["r"])}/{len(logs["u"])},结果 {note["r"]}/{note["u"]} {"一致" if same else "不同"}')
            if not same:
                ok = False
                for a, b in zip(logs['r'] + ['-'], logs['u'] + ['-']):
                    if a != b: print('    bird  ', a, '\n    本程序', b); break
                for n in sorted(set(rr) | set(ur)):
                    if rr.get(n) != ur.get(n): print('   ', n, rr.get(n), '\n     ', ur.get(n)); break
            time.sleep(2.5)     # 出错后的等待
        return ok
    finally: finish(procs, u)


def rmt(n):
    t = open(f'{TMP}/{n}.log').read()
    return re.findall(r'<(?:RMT|Remote)> (.*)', t)


EXTRA = {'refresh': refresh, 'graceful': graceful, 'own-restart': own_restart, 'llgr': llgr, 'malformed': malformed}


def diag():
    print(open(f'{TMP}/u.log').read()[-1500:])
    for n in 'rd': print(n, os.popen(f'tail -5 {TMP}/{n}.log').read())


network()
want = sys.argv[2:] or list(SCEN) + list(EXTRA)
res = {}
for n in want:
    if n in EXTRA: print(f'== {n}')
    res[n] = EXTRA[n]() if n in EXTRA else scenario(n)
print('\n'.join(f'{"通过" if v else "失败"} {k}' for k, v in res.items()))
for p in NS.values(): p.kill()
sys.exit(not all(res.values()))
