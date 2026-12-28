"""比较前的规整:只抹掉本来就不可能相同的东西(时刻、计时、内存数字、不同前缀之间的次序)。"""
import re

def zero(m):
    return re.sub(r"\d", "0", m[0])


# 时刻逐位换成 0:位数、列宽、格式(iso long / short)仍然参加比较
TIMES = re.compile(r"\b\d{4}-\d\d-\d\d\b|\b\d\d:\d\d:\d\d(\.\d+)?")
# 计时的位数本来就会变,换成固定文字;斜线后面的配置值保留
VOLATILE = [
    (r"((?:timer|wait|delay|is):?\s+)\d+\.\d+( ?/)", r"\1<剩余>\2"),
    (r"(undo in )\d+(\.\d+)? s", r"\1<剩余> s"),
    (r"(elapsed time: |before )\d+\.\d+ s", r"\1<时长> s"),
    (r"((?:Rcvd|Sent) messages:\s+)\d+ total / (\d+) updates / \d+ bytes",
     r"\1<数> total / \2 updates / <数> bytes"),
]
# `show ospf neighbors` 的 DTime 列:"%-10s\t" 之后的秒数,右边对齐
DTIME = re.compile(r"(\t\s*)\d+\.\d{3}(\s)")


# rbird 自己多报的一行版本:`show status` 的第二行,和起动日志里的一行(文件或 syslog)。整行一字不差才放过,别的多出来的照样算不一致
OWN = re.compile(r"^(?:1000 |.*<INFO> |<30>[\w-]+: )?rbird \d+\.\d+\.\d+ \((?:[0-9a-f]{7,40}|unknown)\)(?: starting)?\n", re.M)


def own(t):
    """去掉 rbird 自己的版本行。"""
    return OWN.sub("", t)


def times(t):
    t = TIMES.sub(zero, t)
    t = DTIME.sub(r"\1<剩余>\2", t)
    for a, b in VOLATILE:
        t = re.sub(a, b, t)
    return t


def routes(t):
    """按前缀分块后排序;同一前缀内多条路由的先后保留。`Table …:` 开头的分表各自排序。"""
    out, block, blocks = [], [], []

    def flush():
        if block:
            blocks.append(block[:])
            block.clear()

    def flush_table():
        flush()
        blocks.sort()
        for b in blocks:
            out.extend(b)
        blocks.clear()

    for ln in t.split("\n"):
        body = re.sub(r"^\d{4} ", "", ln)
        if body.startswith("Table ") or not body or re.match(r"\d+ of \d+ routes|Total:", body):
            flush_table()
            out.append(ln)
        elif body[0] not in " \t":
            flush()
            block.append(ln)
        else:
            block.append(ln)
    flush_table()
    return "\n".join(out)


def memory(t):
    return re.sub(r"[ \d]*\d\.\d [ kMGT]B", " <大小>", t)
