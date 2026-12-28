"""重配置:逐项改一处,看哪些协议重启、哪些原地生效、日志写什么、会话断没断、内核动没动。只跑 OSPF、BFD 有关的各项。"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from reconflib import check  # noqa: E402

EMPTY_OK = {
    "一字不改": "配置没变:没有协议重启、新出现或消失,那三栏就该空;应答和日志两栏有内容",
    "soft": "soft 不重启、不增减协议,那三栏就该空;应答和日志两栏有内容",
}
COVERS = ["RCF-007", "RCF-003"]
MUTATE = ("protocol bfd bf {", "protocol bfd bf { disabled;")


def run(t):
    check(t, True)
