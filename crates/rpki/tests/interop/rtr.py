#!/usr/bin/env python3
"""RTR 客户端与真实缓存服务器互通,官方 bird 连着同一个服务器作对照。
要在独立的网络命名空间里跑。用法:rtr.py <客户端程序> <stayrtr> <rtrtr>
"""
import json, os, random, re, subprocess, sys, tempfile, time

sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../../../compat/harness"))
import guard

guard.isolate()  # 下面直接在当前命名空间里建网卡:先换进新的,不是专用实验机就退出

CLIENT, STAY, RTRTR = sys.argv[1:4]
TMP = tempfile.mkdtemp()
random.seed(3)
sh = lambda c: subprocess.run(c, shell=True, capture_output=True, text=True).stdout
sh('ip link set lo up')


def roas(n):
    out = set()
    while len(out) < n:
        a = random.choice([64496, 64500, 64511, 65536, 65551])
        if random.random() < .6:
            l = random.randrange(16, 25)
            p = (10 << 24 | random.getrandbits(24)) >> (32 - l) << (32 - l)
            out.add(('.'.join(str(p >> s & 255) for s in (24, 16, 8, 0)) + f'/{l}', random.randrange(l, 33), a))
        else:
            out.add((f'2001:db8:{random.randrange(1, 65536):x}::/48', random.randrange(48, 129), a))
    return out


def write(s):
    now = int(time.time())
    j = {'metadata': {'generated': now, 'generatedTime': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(now))},
         'roas': [{'asn': f'AS{a}', 'prefix': p, 'maxLength': m, 'ta': 'test'} for p, m, a in sorted(s)]}
    with open(f'{TMP}/roas.tmp', 'w') as f: json.dump(j, f)
    os.rename(f'{TMP}/roas.tmp', f'{TMP}/roas.json')


text = lambda s: {f'{p}-{m} AS{a}' for p, m, a in s}


def server(kind, port, ver):
    if kind == 'stayrtr':
        c = [STAY, '-cache', f'{TMP}/roas.json', '-bind', f'127.0.0.1:{port}', '-refresh', '1', '-checktime=false',
             '-metrics.addr', '', '-protocol', str(ver), '-rtr.refresh', '3600']
    else:
        open(f'{TMP}/rtrtr.conf', 'w').write(f'''log_level = "info"
log_target = "stderr"
http-listen = []
[units.js]
type = "json"
uri = "file:{TMP}/roas.json"
refresh = 1
[targets.rtr]
type = "rtr"
listen = ["127.0.0.1:{port}"]
unit = "js"
''')
        c = [RTRTR, '-c', f'{TMP}/rtrtr.conf']
    return subprocess.Popen(c, stdout=open(f'{TMP}/server.log', 'a'), stderr=subprocess.STDOUT)


def run(kind, port, ver):
    name = f'{kind} 客户端最高版本 {ver}'
    print('==', name)
    a = roas(3000); write(a)
    srv = server(kind, port, min(ver, 1)); time.sleep(1.5)
    open(f'{TMP}/bird.conf', 'w').write(f'''log "{TMP}/bird.log" all;
router id 10.0.0.1; protocol device {{}}
roa4 table r4; roa6 table r6;
protocol rpki rpki1 {{ debug {{ events }}; roa4 {{ table r4; }}; roa6 {{ table r6; }}; remote 127.0.0.1 port {port};
  max version {ver}; refresh keep 2; retry keep 2; expire keep 600; }}
''')
    b = subprocess.Popen(['bird', '-f', '-c', f'{TMP}/bird.conf', '-s', f'{TMP}/b.ctl', '-P', f'{TMP}/b.pid'])
    log = open(f'{TMP}/client.log', 'w')
    c = subprocess.Popen([CLIENT, f'127.0.0.1:{port}', str(ver), f'{TMP}/dump'], stdin=subprocess.PIPE, stdout=log, stderr=log, text=True)

    def ours():
        if os.path.exists(f'{TMP}/dump'): os.unlink(f'{TMP}/dump')
        c.stdin.write('dump\n'); c.stdin.flush()
        for _ in range(60):
            if os.path.exists(f'{TMP}/dump'): return set(filter(None, open(f'{TMP}/dump').read().split('\n')))
            time.sleep(.05)
        return set()

    def birds():
        t = sh(f'birdc -s {TMP}/b.ctl show route table r4') + sh(f'birdc -s {TMP}/b.ctl show route table r6')
        return set(re.findall(r'^(\S+-\d+ AS\d+)', t, re.M))

    def same(what, want, secs=20):
        end = time.time() + secs
        while time.time() < end:
            o, r = ours(), birds()
            if o == r == want: break
            time.sleep(.4)
        print(f'  {what}:应有 {len(want)},本程序 {len(o)},bird {len(r)},{"一致" if o == r == want else "不同"}')
        return o == r == want

    ok = same('第一次全量', text(a))
    b2 = set(random.sample(sorted(a), 2700)) | roas(200); write(b2)
    ok &= same('增量', text(b2))
    srv.kill(); srv.wait(); time.sleep(3)
    ok &= same('服务器停掉,数据留着', text(b2), 3)
    c3 = set(random.sample(sorted(b2), 1500)); write(c3)
    srv = server(kind, port, min(ver, 1))
    ok &= same('服务器重启(换了会话号)', text(c3), 25)
    c.stdin.write('show\n'); c.stdin.flush(); time.sleep(.2)
    t = open(f'{TMP}/client.log').read()
    pick = lambda s: re.findall(r'  (Status|Protocol version|Transport): +(.*)', s)
    m, o = pick(t), pick(sh(f'birdc -s {TMP}/b.ctl show protocols all rpki1'))
    print('  状态:本程序', m, '\n        bird  ', o)
    ok &= m == o
    if not ok: print(t[-1500:], open(f'{TMP}/server.log').read()[-800:])
    c.stdin.write('quit\n'); c.stdin.flush()
    for p in (b, srv): p.kill()
    for p in (b, srv, c): p.wait()
    return ok


res = {}
port = 8300
for kind in ('stayrtr', 'rtrtr'):
    for ver in (0, 1, 2):
        port += 1
        res[kind, ver] = run(kind, port, ver)
print('\n'.join(f'{"通过" if v else "失败"} {k}' for k, v in res.items()))
sys.exit(not all(res.values()))
