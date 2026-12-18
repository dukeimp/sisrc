#!/usr/bin/env bash
# SISRC Linux / macOS start-stop manager.
# Required: a platform-matched bin/sisrc and PostgreSQL configuration in bin/config.json.
# Optional: lsof/ss/fuser/pgrep, python3 for database endpoint display.

set -u
if [ -z "${BASH_VERSION-}" ]; then exec bash "$0" "$@"; fi

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
HOST="${SISRC_HOST:-127.0.0.1}"
PORT="${SISRC_PORT:-8787}"
PROXY="${SISRC_PROXY:-127.0.0.1:8788}"
DATA_DIR="${SISRC_DATA_DIR:-$ROOT/data}"
DO_STOP=0
NO_CHECK="${SISRC_NO_CHECK:-0}"
LOG_TO_FILE="${SISRC_LOG:-0}"

say() { printf '%s\n' "$*"; }
warn() { printf '%s\n' "$*" >&2; }
usage() {
  cat <<EOF

SISRC（$(uname -s)）

  bin/run-sisrc.sh                     启动，默认 127.0.0.1:8787
  bin/run-sisrc.sh -h 0.0.0.0 -p 8787  指定监听地址和端口
  bin/run-sisrc.sh --stop              停止服务
  bin/run-sisrc.sh --log               同时写入 data/sisrc.out.log 和 sisrc.err.log
  bin/run-sisrc.sh --no-check          跳过数据库连通性检查
  bin/run-sisrc.sh --help              显示帮助

  -h 表示 host，不是 help。
  环境变量：SISRC_HOST / SISRC_PORT / SISRC_PROXY / SISRC_DATA_DIR / SISRC_LOG
  数据库配置：bin/config.json 或 SISRC_PG_DSN；脚本不会回显账号密码。

EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    -p|--port)
      [ $# -ge 2 ] || { warn "[x] $1 需要端口号"; exit 2; }
      PORT="$2"; shift 2 ;;
    -h|--host)
      [ $# -ge 2 ] || { warn "[x] $1 需要监听地址"; exit 2; }
      HOST="$2"; shift 2 ;;
    --stop) DO_STOP=1; shift ;;
    --log) LOG_TO_FILE=1; shift ;;
    --no-log) LOG_TO_FILE=0; shift ;;
    --no-check) NO_CHECK=1; shift ;;
    --help|-?) usage; exit 0 ;;
    *) warn "[x] 未知参数：$1"; usage >&2; exit 2 ;;
  esac
done

case "$PORT" in ''|*[!0-9]*) warn "[x] 端口必须是数字：$PORT"; exit 2 ;; esac
if [ "$PORT" -lt 1 ] || [ "$PORT" -gt 65535 ]; then
  warn "[x] 端口超出范围：$PORT"; exit 2
fi

PROBE_HOST="$HOST"
[ "$PROBE_HOST" = "0.0.0.0" ] && PROBE_HOST="127.0.0.1"
BASE_URL="http://$PROBE_HOST:$PORT/"
PID_FILE="$DATA_DIR/sisrc.pid"
ADDR_FILE="$DATA_DIR/sisrc.addr"
OUT_LOG="$DATA_DIR/sisrc.out.log"
ERR_LOG="$DATA_DIR/sisrc.err.log"
BIN="$ROOT/bin/sisrc"
mkdir -p "$DATA_DIR" 2>/dev/null || true

port_open() { (exec 3<>"/dev/tcp/$PROBE_HOST/$PORT") >/dev/null 2>&1; }
probe_http() {
  if command -v curl >/dev/null 2>&1; then
    curl -s -f -o /dev/null --max-time 3 "${BASE_URL}api/health"
  else
    port_open
  fi
}

is_target() {
  local pid="${1-}" exe="" args=""
  [ -n "$pid" ] || return 1
  kill -0 "$pid" 2>/dev/null || return 1
  if [ -e "/proc/$pid/exe" ]; then
    exe="$(readlink -f "/proc/$pid/exe" 2>/dev/null || true)"
    case "$exe" in "$ROOT"/*) return 0 ;; esac
  fi
  args="$(ps -p "$pid" -o args= 2>/dev/null || true)"
  case "$args" in *"$ROOT"*) return 0 ;; esac
  return 1
}

stop_pid() {
  local pid="$1" i=0
  is_target "$pid" || return 1
  kill -TERM "$pid" 2>/dev/null || true
  while [ "$i" -lt 20 ]; do
    kill -0 "$pid" 2>/dev/null || { say "[ok] SISRC (pid $pid) 已停止"; return 0; }
    sleep 0.25
    i=$((i + 1))
  done
  kill -KILL "$pid" 2>/dev/null || true
  sleep 0.3
  if kill -0 "$pid" 2>/dev/null; then
    warn "[x] SISRC (pid $pid) 无法结束"; return 1
  fi
  say "[ok] SISRC (pid $pid) 已强制结束"
}

port_pids() {
  if command -v lsof >/dev/null 2>&1; then
    lsof -ti "tcp:$PORT" -sTCP:LISTEN 2>/dev/null
  elif command -v fuser >/dev/null 2>&1; then
    fuser -n tcp "$PORT" 2>/dev/null | tr -s ' ' '\n'
  fi
}

do_stop() {
  local stopped=0 pid="" saved=""
  say "正在停止 SISRC ..."
  if [ -f "$ADDR_FILE" ]; then
    saved="$(cat "$ADDR_FILE" 2>/dev/null | tr -d '\r\n')"
    case "$saved" in
      *:*) PORT="${saved##*:}"; HOST="${saved%:*}"; PROBE_HOST="$HOST";
           [ "$PROBE_HOST" = "0.0.0.0" ] && PROBE_HOST="127.0.0.1" ;;
    esac
  fi
  if [ -f "$PID_FILE" ]; then
    pid="$(cat "$PID_FILE" 2>/dev/null | tr -cd '0-9')"
    [ -n "$pid" ] && stop_pid "$pid" && stopped=1
    rm -f "$PID_FILE" 2>/dev/null || true
  fi
  if command -v pgrep >/dev/null 2>&1; then
    for pid in $(pgrep -x sisrc 2>/dev/null); do
      if is_target "$pid"; then stop_pid "$pid" && stopped=1; fi
    done
  fi
  for pid in $(port_pids 2>/dev/null | sort -u); do
    if is_target "$pid"; then stop_pid "$pid" && stopped=1; fi
  done
  [ "$stopped" -eq 0 ] && say "[--] 没有发现运行中的 SISRC"
  rm -f "$PID_FILE" "$ADDR_FILE" 2>/dev/null || true
  sleep 0.5
  if port_open; then warn "[!] 端口 $PORT 仍在监听"; return 1; fi
  say "[ok] 端口 $PORT 已释放"
}

[ "$DO_STOP" -eq 1 ] && { do_stop; exit $?; }

bin_matches_os() {
  local file="$1" magic
  [ -f "$file" ] || return 1
  magic="$(head -c 4 "$file" 2>/dev/null | od -An -tx1 | tr -d ' \n')"
  case "$(uname -s)" in
    Linux) [ "$magic" = "7f454c46" ] ;;
    Darwin) case "$magic" in cffaedfe|cefaedfe|cafebabe|feedfacf) return 0 ;; *) return 1 ;; esac ;;
    *) return 0 ;;
  esac
}

elf_machine_ok() {
  local file="$1" expected
  case "$(uname -m)" in
    x86_64|amd64) expected="3e00" ;;
    aarch64|arm64) expected="b700" ;;
    *) return 0 ;;
  esac
  [ "$(uname -s)" != "Linux" ] || [ "$(od -An -tx1 -j 18 -N 2 "$file" 2>/dev/null | tr -d ' \n')" = "$expected" ]
}

if ! bin_matches_os "$BIN" || ! elf_machine_ok "$BIN"; then
  PREBUILT=""
  case "$(uname -s):$(uname -m)" in
    Linux:x86_64|Linux:amd64) PREBUILT="$ROOT/bin/sisrc-linux-amd64" ;;
    Linux:aarch64|Linux:arm64) PREBUILT="$ROOT/bin/sisrc-linux-arm64" ;;
  esac
  if [ -n "$PREBUILT" ] && bin_matches_os "$PREBUILT" && elf_machine_ok "$PREBUILT"; then
    cp "$PREBUILT" "$BIN" && chmod +x "$BIN"
  elif command -v go >/dev/null 2>&1 && [ -d "$ROOT/internal/server/webui/dist" ]; then
    say "正在编译 $(uname -s)/$(uname -m) 内嵌前端版本 ..."
    (cd "$ROOT" && go build -tags embedui -trimpath -buildvcs=false -o bin/sisrc ./cmd/sisrc) || exit 1
  else
    warn "[x] 没有适用于 $(uname -s)/$(uname -m) 的 bin/sisrc，且无法现场编译。"
    warn "    请使用 package.sh 生成对应发布包，或安装 Go 并准备 internal/server/webui/dist。"
    exit 1
  fi
fi
chmod +x "$BIN" 2>/dev/null || true

if [ -f "$PID_FILE" ]; then
  oldpid="$(cat "$PID_FILE" 2>/dev/null | tr -cd '0-9')"
  if [ -n "$oldpid" ] && is_target "$oldpid"; then
    saved="$(cat "$ADDR_FILE" 2>/dev/null || true)"
    warn "[!] SISRC 已运行，PID=$oldpid${saved:+，监听 $saved}"
    warn "    重启请先执行：bin/run-sisrc.sh --stop"
    exit 1
  fi
  rm -f "$PID_FILE" "$ADDR_FILE" 2>/dev/null || true
fi

if port_open; then
  warn "[x] 端口 $PORT 已被占用，请检查：ss -ltnp | grep :$PORT"
  exit 1
fi

if [ "$NO_CHECK" != "1" ]; then
  DB_HOST="127.0.0.1"; DB_PORT="5432"; DB_NAME="sisrc"
  if command -v python3 >/dev/null 2>&1 && [ -f "$ROOT/bin/config.json" ]; then
    read -r DB_HOST DB_PORT DB_NAME <<EOF
$(python3 - "$ROOT/bin/config.json" <<'PY'
import json, sys
try:
    with open(sys.argv[1], encoding="utf-8") as f:
        db = json.load(f).get("database", {})
    print(db.get("host") or "127.0.0.1", db.get("port") or 5432, db.get("dbname") or "sisrc")
except Exception:
    print("127.0.0.1 5432 sisrc")
PY
)
EOF
  fi
  say "SISRC 启动检查"
  say "  项目目录：$ROOT"
  say "  数据库：  $DB_HOST:$DB_PORT/$DB_NAME"
  if (exec 3<>"/dev/tcp/$DB_HOST/$DB_PORT") >/dev/null 2>&1; then
    say "  [1/2] 数据库  [ok] 可连接"
  else
    say "  [1/2] 数据库  [注意] 连不上；若库在远程可忽略"
  fi
  say "  [2/2] 端口    $PORT [ok] 空闲"
else
  say "[--] 已跳过数据库连通性检查"
fi

say "SISRC 启动中：$BASE_URL"
say "停止方式：Ctrl+C 或 bin/run-sisrc.sh --stop"
if [ "$LOG_TO_FILE" = "1" ]; then
  say "日志：$ERR_LOG"
  exec > >(tee -a "$OUT_LOG") 2> >(tee -a "$ERR_LOG" >&2)
fi

child=""
cleanup() {
  if [ -n "$child" ] && [ -f "$PID_FILE" ]; then
    cur="$(cat "$PID_FILE" 2>/dev/null | tr -cd '0-9')"
    [ "$cur" = "$child" ] || return 0
  fi
  rm -f "$PID_FILE" "$ADDR_FILE" 2>/dev/null || true
}
forward() { [ -z "$child" ] || kill -TERM "$child" 2>/dev/null || true; }
trap cleanup EXIT
trap forward INT TERM

"$BIN" -addr "$HOST:$PORT" -proxy "$PROXY" -data "$DATA_DIR" &
child=$!
echo "$child" > "$PID_FILE"
printf '%s:%s\n' "$HOST" "$PORT" > "$ADDR_FILE"

ready=0
i=0
while [ "$i" -lt 25 ]; do
  if probe_http >/dev/null 2>&1; then ready=1; break; fi
  kill -0 "$child" 2>/dev/null || break
  sleep 1
  i=$((i + 1))
done
if [ "$ready" -eq 1 ]; then
  say "[ok] SISRC 已启动：$BASE_URL"
else
  warn "[!] 服务尚未通过健康检查；查看控制台或使用 --log 保留日志"
fi

wait "$child"
rc=$?
cleanup
trap - EXIT INT TERM
case "$rc" in
  0|130|137|143) exit 0 ;;
  75) warn "[!] 程序请求应用更新；请重新运行本脚本"; exit 75 ;;
  *) warn "[x] SISRC 退出码 $rc"; exit "$rc" ;;
esac
