"""保守模式两份用例(daemon/conserve.only、daemon/conserve_feed.only)共用。

`show status load` 里要有这四行。行名和数值的写法就是判据,程序换了写法用例会报不够数,不会当没事:
  Conservative:     yes, 3 unclean exits, 12 s left      平时是 no, 0 unclean exits
  Read size:        64 KB
  Feed pace:        1/2                                   平时是 1/1
  Feed batches:     2
"""
import os
import re

ROW = re.compile(r"^(?:\d{4}[- ])?[ \t]*(Conservative|Read size|Feed pace|Feed batches):[ \t]+(.*\S)", re.M)
SMALL = {"Read size": "64 KB", "Feed pace": "1/2", "Feed batches": "2"}


def look(d):
    """(是否保守, 数到几次, 还剩几秒或 None, 三样实际在用的数值)"""
    import lab

    s = d("show status load").text
    rows = dict(ROW.findall(s))
    if len(rows) != 4:
        raise lab.Short(f"show status load 里该有的四行只有 {sorted(rows)}:\n{s}")
    m = re.fullmatch(r"(yes|no), (\d+) unclean exits?(?:, (\d+) s left)?", rows.pop("Conservative"))
    if not m:
        raise lab.Short(f"Conservative 那行认不出:\n{s}")
    return m[1] == "yes", int(m[2]), m[3] and int(m[3]), rows


def shown(got):
    """记录用的一行字。直接记元组的话,里头的 0 次会被当成没量到。"""
    return f"保守:{'是' if got[0] else '否'};数到 {got[1]} 次;" + ";".join(f"{k} {v}" for k, v in got[3].items())


def usual(got, base):
    return not got[0] and got[3] == base


def tight(got, base):
    """三样都是保守时的数,而且平时都不是这个数:平时就这样的话,变没变看不出来。"""
    return got[0] and got[3] == SMALL and len([k for k in SMALL if base[k] != SMALL[k]]) == 3


def threads(d):
    """分片与会话线程各几条。别的有临时起的,总数会抖。"""
    task = f"/proc/{d.pid()}/task"
    names = [open(f"{task}/{x}/comm").read() for x in os.listdir(task)]
    # 分片是 rib-0、rib-1……;rib-aux 是替分片干杂活的,不算
    return tuple(len([x for x in names if re.fullmatch(k + r"\d+\n?", x)]) for k in ("rib-", "bgp-"))
