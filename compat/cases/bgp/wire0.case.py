"""未知属性转发、出错 UPDATE 的三档处理、断会话代码、乱码(第 1 份,共三份)。"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from wirelib import check  # noqa: E402

EMPTY_OK = {
    "好的:日志": "这种报文合法,不该记日志;别的几种错报文在这里有内容",
    "未知可选传递,已置 partial:日志": "这种报文合法,不该记日志;别的几种错报文在这里有内容",
    "AS_PATH 有我方 AS:日志": "这种报文合法,不该记日志;别的几种错报文在这里有内容",
    "KEEPALIVE 带内容:日志": "这种报文合法,不该记日志;别的几种错报文在这里有内容",
    "刷新:正常:日志": "这种报文合法,不该记日志;别的几种错报文在这里有内容",
    "半个报文:日志": "这种报文合法,不该记日志;别的几种错报文在这里有内容",
}
COVERS = ["BGP-022", "BGP-023"]
MUTATE = ("ipv4 { import all;", "ipv4 { import where net.len = 25;")


def run(t):
    check(t, 0)
