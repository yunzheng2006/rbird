#!/bin/bash
# 用官方 bird 重新生成 cases.golden。每个用例一行:`名字<TAB>ok` 或 `名字<TAB>行:列 说明`。
# 用法:golden.sh cases.txt > cases.golden(工作目录里要有名叫 bird 的 2.17.5)
d=$(mktemp -d); cd "$d" || exit 1
awk -v d="$d" '/^### /{n++; name=substr($0,5); f=sprintf("%s/%05d", d, n); print name > (f ".name"); close(f ".name"); printf "" > (f ".conf"); next} {print >> (f ".conf")}' "$1"
for f in *.name; do
  b=${f%.name}; n=$(cat "$f")
  case "$n" in *!) ;; *) echo 'protocol device {}' >> "$b.conf";; esac
  cp "$b.conf" t.conf
  if o=$(timeout 10 bird -p -c t.conf 2>&1); then r=ok; else r=$(echo "$o" | grep '^bird: t.conf:[0-9]*:[0-9]* ' | tail -1 | sed 's/^bird: t.conf://'); [ -z "$r" ] && r="FAIL $(echo "$o" | tail -1)"; fi
  printf '%s\t%s\n' "$n" "$r"
done
