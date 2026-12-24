#!/bin/bash
# 按训练数据编发布版(PGO)。编译器版本由 rust-toolchain.toml 定死,同一份源码、同一份训练数据、同一个路径编出来逐字节相同。
#
#   build.sh gen <输出>                编带计数的程序,拿去跑 run.py
#   build.sh merge <计数文件前缀>      三种负载的计数合成 compat/bench/train/rbird.profdata,各占相近的分量
#   build.sh check <文本文件>          只做入库前那道检查(test.sh 用)
#   build.sh release <输出>            编发布版;有训练数据就用,没有就是普通的发布编译
#
# 训练数据与源码对不上时,只是对不上的函数按普通方式编,不影响能不能编过,也不改变行为。
# 编出来的程序与普通编译是两份不同的程序:正确性门、全表逐条比对都要重跑。
set -euo pipefail
cd "$(dirname "$0")/../../.."
data=$PWD/compat/bench/train/rbird.profdata
tool() { echo "$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-profdata"; }
export CARGO_PROFILE_RELEASE_LTO=fat CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1
target=${CARGO_TARGET_DIR:-$PWD/target}

# 仓库是公开的:训练数据里只该有函数名和计数。有路径、地址、域名、本机名、构建用户名就退出。
# grep 只有恰好返回 1 才是"查过了,没有";0 是有,别的是没查成,都不放行。不接管道:
# pipefail 下后一截先收工会让前一截死于 SIGPIPE,命中很多时反而看成没有。
clean() {
  local t rc=0 re h=''
  t=$(mktemp -d)
  h='[0-9A-Fa-f]{1,4}'
  re='/(home|root|Users|var|tmp|private|opt|srv|mnt|data|build)/'
  re+='|([0-9]{1,3}\.){3}[0-9]{1,3}'
  # IPv6:写全的;中间省略的(两头不许挨着字母数字,免得把 a::b 这种路径名算进来,所以第一组要带数字)
  re+="|(^|[^0-9A-Za-z_:])($h:){7}$h([^0-9A-Za-z_:]|\$)"
  re+="|(^|[^0-9A-Za-z_:])([0-9][0-9A-Fa-f]{0,3}|[A-Fa-f][0-9A-Fa-f]*[0-9][0-9A-Fa-f]*|[Ff][EeCcDd][0-9A-Fa-f]{2})(:$h){0,6}::(($h:){0,6}$h)?([^0-9A-Za-z_:]|\$)"
  re+='|[A-Za-z0-9-]+\.(com|net|org|io|cn|space|dev|app|local|lan|internal|arpa)([^A-Za-z0-9_]|$)'
  printf '%s\n' "$re" >"$t/re"
  # 本机名、用户名照原样找;root 太常见,它的目录上面已经管了。FORBID 是一份不入库的名单,每行一个
  {
    uname -n
    uname -n | cut -d. -f1
    id -un
    [ -z "${FORBID:-}" ] || cat "$FORBID"
  } >"$t/all"
  awk 'length($0) >= 3 && $0 != "root" && $0 != "localhost" && !seen[$0]++' "$t/all" >"$t/names"
  LC_ALL=C grep -anE -f "$t/re" -- "$1" >"$t/hit" || rc=$?
  if [ "$rc" = 1 ] && [ -s "$t/names" ]; then
    rc=0
    LC_ALL=C grep -anwF -f "$t/names" -- "$1" >"$t/hit" || rc=$?
  fi
  [ "$rc" = 1 ] && return 0
  if [ "$rc" = 0 ]; then
    echo "训练数据里有路径、地址或名字,不能入库;共 $(wc -l <"$t/hit") 行,前几行:" >&2
    sed -n '1,5p' "$t/hit" | cut -c1-200 >&2
  else
    echo "没查成(grep 返回 $rc),不放行" >&2
  fi
  exit 1
}

case ${1:-} in
gen)
  CARGO_TARGET_DIR=$target/pgo-gen RUSTFLAGS="-Cprofile-generate=/nonexistent" cargo build --release --bin rbird
  cp "$target/pgo-gen/release/rbird" "$2"
  ;;
merge)
  t=$(mktemp -d)
  args=() max=0
  for k in load steady query; do
    "$(tool)" merge -o "$t/$k" "$2-$k.profraw"
    # 总计数:全部函数的全部计数器之和
    n=$("$(tool)" merge -text -o - "$t/$k" | awk '/^# Num Counters:/{getline c; getline; for(i=0;i<c;i++){getline x; s+=x}} END{printf "%.0f", s}')
    echo "$k 总计数 $n"
    echo "$k $n" >>"$t/n"
  done
  max=$(awk '$2>m{m=$2} END{printf "%.0f", m}' "$t/n")
  while read -r k n; do
    w=$(awk -v m="$max" -v n="$n" 'BEGIN{w=int(m/n+.5); print w<1?1:w}')
    echo "$k 分量 $w"
    args+=("--weighted-input=$w,$t/$k")
  done <"$t/n"
  # 先放临时目录,查过了才挪进仓库
  "$(tool)" merge --sparse -o "$t/new" "${args[@]}"
  "$(tool)" merge -text -o "$t/text" "$t/new"
  strings "$t/new" >"$t/strings"
  # 名字在文件里可能是压缩过的,strings 看不见,所以解成文本再查一遍
  for f in "$t/text" "$t/strings"; do
    [ -s "$f" ] || { echo "$f 是空的,没法查" >&2; exit 1; }
    clean "$f"
  done
  cp "$t/new" "$data.new"
  mv "$data.new" "$data"
  ls -l "$data"
  ;;
check)
  clean "$2"
  ;;
release)
  flags=
  # 试过再加 -enable-split-machine-functions(把函数里的冷分支挪走):一级指令缓存不命中没有可靠的减少,不用
  if [ -f "$data" ]; then flags="-Cprofile-use=$data"; else echo "没有训练数据,按普通方式编" >&2; fi
  CARGO_TARGET_DIR=$target/pgo-use RUSTFLAGS="$flags" cargo build --release --bin rbird --bin birdc
  cp "$target/pgo-use/release/rbird" "$2"
  ;;
*)
  sed -n '2,12s/^# \{0,1\}//p' "$0"
  exit 2
  ;;
esac
