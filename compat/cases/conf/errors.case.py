"""配置写错时的退出码、文件、行、列。说明文字里的内部记号名、以及 `, expecting …` 的候选词不比(后者是已接受的差异;控制口命令的候选词照比)。"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import exits, head  # noqa: E402, F401

import re  # noqa: E402

COVERS = ["CFG-001", "CFG-002", "CFG-012", "CFG-013", "CFG-031", "CFG-056", "LIFE-003", "LIFE-007"]

OK = 'router id 192.0.2.1;\nprotocol device {}\n'
CASES = {
    "对": OK,
    "关键字": OK + "protocol statik s { }\n",
    "少分号": OK + "define A = 1\ndefine B = 2;\n",
    "少括号": OK + "protocol static s { ipv4;\n",
    "未定义过滤器": OK + "protocol static s { ipv4 { import filter nope; }; }\n",
    "未定义表": OK + "protocol static s { ipv4 { table nope; }; }\n",
    "先用后定义": OK + "protocol static s { ipv4 { table t4; }; }\nipv4 table t4;\n",
    "重名协议": OK + "protocol static s { ipv4; }\nprotocol static s { ipv4; }\n",
    "重名定义": OK + "define A = 1;\ndefine A = 2;\n",
    "eBGP 没写过滤器": OK + "protocol bgp b { local as 64500; neighbor 192.0.2.2 as 64501; ipv4; }\n",
    "eBGP 没写导出": OK + "protocol bgp b { local as 64500; neighbor 192.0.2.2 as 64501; ipv4 { import all; }; }\n",
    "iBGP 没写过滤器": OK + "protocol bgp b { local as 64500; neighbor 192.0.2.2 as 64500; ipv4; }\n",
    "BGP 没写邻居": OK + "protocol bgp b { local as 64500; ipv4 { import all; export all; }; }\n",
    "前缀主机位": OK + "protocol static s { ipv4; route 192.0.2.1/24 unreachable; }\n",
    "前缀族不符": OK + "protocol static s { ipv4; route 2001:db8::/32 unreachable; }\n",
    "一表两内核": OK + "protocol kernel k1 { ipv4; kernel table 5; }\nprotocol kernel k2 { ipv4; kernel table 6; }\n",
    "类型不符": OK + 'filter f { if net.len = "x" then accept; reject; }\n',
    "字符串没关": OK + 'protocol static s { description "abc;\nipv4; }\n',
    "include 不存在": OK + 'include "nofile.conf";\n',
    "include 通配为空": OK + 'include "none/*.conf";\n',
    "include 目录为空": OK + 'include "empty/*.conf";\n',
    "include 里出错": OK + 'include "sub/*.conf";\n',
}


def run(t):
    d = t.dut(t.lab.node("a"), OK, files={"sub/b.conf": "# 只有注释,含中文\n", "sub/c.conf": "define Z = 1;\n\n  bogus here;\n", "sub/a.conf": "define Y = Z;\n"}, start=False)
    os.makedirs(f"{d.dir}/empty")
    for name, text in CASES.items():
        d.write(text)
        import subprocess
        r = subprocess.run([d.bin, "-p", "-c", "bird.conf"], cwd=d.dir, capture_output=True, text=True, timeout=20)
        err = re.sub(r"CF_[A-Z_]+", "<记号>", r.stderr).replace(os.path.basename(d.bin) + ": ", "bird: ", 1)
        err = re.sub(r", expecting .*", "", err)
        t.rec(name, f"[{r.returncode}] 标准输出 {r.stdout!r}\n{err}")
