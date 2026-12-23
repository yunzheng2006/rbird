"""重配置:逐项改一处,看哪些协议重启、哪些原地生效、日志写什么、会话断没断、内核动没动。只跑 OSPF、BFD 有关的各项。"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from reconflib import check  # noqa: E402

COVERS = ["RCF-007", "RCF-003"]
MUTATE = ("protocol bfd bf {", "protocol bfd bf { disabled;")


def run(t):
    check(t, True)
