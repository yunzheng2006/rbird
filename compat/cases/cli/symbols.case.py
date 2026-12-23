"""show symbols:每行格式、内容、条数与官方一致;不同名字之间的先后可以不同(协调方定),但同一份配置多次执行、一字不改重配置、重启之后,rbird 的次序要固定。"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head  # noqa: E402

COVERS = ["CMD-050"]
MUTATE = ("define SET3 ", "define SETX ")
# 名字够多:官方的哈希表会扩容,同一桶里的先后才会变
CONF = head() + "ipv4 table side;\nipv6 table side6;\nroa4 table r4;\nattribute int mark;\n" + "".join(
    f"define SET{i} = [ 198.18.{i}.0/24 ];\nfunction fn{i}(int x) -> bool {{ return x > {i}; }}\nfilter flt{i} {{ if fn{i}(3) then accept; reject; }}\nprotocol static st{i} {{ ipv4 {{ import filter flt{i}; }}; route 198.18.{i}.0/24 unreachable; }}\n" for i in range(120)
) + "template bgp tpl { local as 64500; }\n"
WHAT = ["", " table", " protocol", " filter", " function", " template", " define", " attribute", " SET3", " st5", " tpl", " side", " mark", " nope"]


def run(t):
    import lab

    d = t.dut(t.lab.node("a"), CONF)
    look = lambda: {w: d("show symbols" + w).raw for w in WHAT}
    first = look()
    for w, x in first.items():
        # 排序后整表比:编号、缩进、列宽都在里面
        t.rec("show symbols" + w, f"{len(x.splitlines())} 行\n" + "\n".join(sorted(x.splitlines())))
    if t.impl == "rbird":
        def same(w):
            now = look()
            bad = [k for k in WHAT if now[k] != first[k]]
            if bad:
                raise AssertionError(f"{w}:次序变了 {bad}")

        same("再执行一次")
        d("configure")
        same("一字不改重配置后")
        for stop in (d.stop, d.kill):
            stop()
            lab.wait_until("没了", lambda: d.pid() is None)
            d.start()
            same("重启后")
