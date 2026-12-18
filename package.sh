#!/usr/bin/env bash
# SISRC native release builder for Linux and macOS.
#
# Examples:
#   ./package.sh
#   ./package.sh /path/to/SISRC 0.0.1
#   ./package.sh --windows-only --skip-frontend
#   ./package.sh --skip-npm-ci /path/to/SISRC 0.0.1

set -euo pipefail

if [ -t 1 ]; then
    C_CYAN=$'\033[36m'; C_GREEN=$'\033[32m'; C_YELLOW=$'\033[33m'; C_OFF=$'\033[0m'
else
    C_CYAN=''; C_GREEN=''; C_YELLOW=''; C_OFF=''
fi
step() { printf '\n%s==> %s%s\n' "$C_CYAN" "$*" "$C_OFF"; }
ok()   { printf '    %s%s%s\n' "$C_GREEN" "$*" "$C_OFF"; }
warn() { printf '    %s%s%s\n' "$C_YELLOW" "$*" "$C_OFF"; }
die()  { printf '\n[x] %s\n' "$*" >&2; exit 1; }

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)

usage() {
    cat <<'EOF'
SISRC Linux/macOS 原生打包脚本

用法：
  ./package.sh [选项] [ProjectDir] [Version]

位置参数：
  ProjectDir       项目根目录；默认是本脚本所在目录
  Version          发布版本；默认读取 web/package.json 的 version

选项：
  --help, -h       显示本帮助并退出
  --windows-only   只构建 Windows amd64 包
  --skip-frontend  跳过 npm 和 web/out 同步；要求 internal/server/webui/dist 已存在
  --skip-npm-ci    跳过 npm ci，但仍执行 npm run build:static 并同步 web/out
  --harden         显式启用参考版 pclntab 加固（Go 1.26 Linux 实测可能崩溃，默认关闭）
  --               结束选项解析，后续参数按位置参数处理

构建目标：
  windows/amd64  -> dist/sisrc-<version>-windows-amd64.zip
  linux/amd64    -> dist/sisrc-<version>-linux-amd64.tar.gz
  darwin/arm64   -> dist/sisrc-<version>-darwin-arm64.tar.gz

前端默认执行 npm ci + npm run build:static，并将 web/out 同步到
internal/server/webui/dist。所有 Go 构建均使用 -tags embedui。
Python 只用于可靠解析版本、可选 pclntab 加固和 zip 兜底；缺少 Python 时
会警告并跳过 pclntab 加固，不影响普通编译与打包。
EOF
}

WINDOWS_ONLY=0
SKIP_FRONTEND=0
SKIP_NPM_CI=0
HARDEN=0
POSITIONAL=()
while [ "$#" -gt 0 ]; do
    case "$1" in
        --help|-h)
            usage
            exit 0
            ;;
        --windows-only)
            WINDOWS_ONLY=1
            ;;
        --skip-frontend)
            SKIP_FRONTEND=1
            ;;
        --skip-npm-ci)
            SKIP_NPM_CI=1
            ;;
        --harden)
            HARDEN=1
            ;;
        --)
            shift
            while [ "$#" -gt 0 ]; do
                POSITIONAL+=("$1")
                shift
            done
            break
            ;;
        -*)
            die "未知选项：$1（用 --help 查看用法）"
            ;;
        *)
            POSITIONAL+=("$1")
            ;;
    esac
    shift
done
[ "${#POSITIONAL[@]}" -le 2 ] || die '位置参数过多；只支持 [ProjectDir] [Version]。'

is_project() {
    [ -f "$1/go.mod" ] && [ -f "$1/cmd/sisrc/main.go" ]
}

PROJECT_DIR="${POSITIONAL[0]:-$SCRIPT_DIR}"
[ -d "$PROJECT_DIR" ] || die "项目目录不存在：$PROJECT_DIR"
PROJECT_DIR=$(cd "$PROJECT_DIR" && pwd -P)
is_project "$PROJECT_DIR" || die "不是 SISRC 项目根目录（需要 go.mod 和 cmd/sisrc/main.go）：$PROJECT_DIR"

PY_BIN=$(command -v python3 2>/dev/null || true)
[ -n "$PY_BIN" ] || PY_BIN=$(command -v python 2>/dev/null || true)
if [ -z "$PY_BIN" ]; then
    warn '未找到 python3/python：版本将用文本解析，pclntab 加固会跳过。'
fi

VERSION="${POSITIONAL[1]:-}"
if [ -z "$VERSION" ]; then
    PACKAGE_JSON="$PROJECT_DIR/web/package.json"
    [ -f "$PACKAGE_JSON" ] || die "未提供 Version，且无法读取默认版本文件：$PACKAGE_JSON"
    if [ -n "$PY_BIN" ]; then
        VERSION=$("$PY_BIN" - "$PACKAGE_JSON" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as fh:
    version = json.load(fh).get("version")
if not isinstance(version, str) or not version.strip():
    raise SystemExit("web/package.json 缺少有效的 version 字符串")
print(version.strip())
PY
        ) || die "无法从 $PACKAGE_JSON 解析版本号。"
    else
        # 无 Python 时只接受标准的 "version": "..." JSON 字段，不猜测目录名。
        VERSION=$(sed -n 's/^[[:space:]]*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*$/\1/p' "$PACKAGE_JSON" | sed -n '1p')
        [ -n "$VERSION" ] || die "无法从 $PACKAGE_JSON 解析 version；请显式传入 Version。"
    fi
fi
[[ "$VERSION" =~ ^[0-9A-Za-z][0-9A-Za-z._-]*$ ]] || \
    die '版本号只能包含字母、数字、点、下划线和连字符，且必须以字母或数字开头。'

printf '\n  项目目录  %s\n' "$PROJECT_DIR"
printf '  版本号    %s\n' "$VERSION"
printf '  目标      %s\n' "$([ "$WINDOWS_ONLY" -eq 1 ] && printf 'windows/amd64' || printf 'windows/amd64, linux/amd64, darwin/arm64')"

require_file() { [ -f "$1" ] || die "缺少必需文件：$1"; }
require_dir()  { [ -d "$1" ] || die "缺少必需目录：$1"; }

# 在耗时构建前检查所有明确复制的发布文件；绝不读取真实 bin/config.json。
require_file "$PROJECT_DIR/bin/config.example.json"
require_file "$PROJECT_DIR/README.md"
require_dir "$PROJECT_DIR/skills"
require_file "$PROJECT_DIR/bin/run-sisrc.cmd"
if [ "$WINDOWS_ONLY" -eq 0 ]; then
    require_file "$PROJECT_DIR/bin/run-sisrc.sh"
fi

GO_BIN=$(command -v go 2>/dev/null || true)
if [ -z "$GO_BIN" ]; then
    for candidate in /usr/local/go/bin/go /opt/homebrew/bin/go "$HOME/go/bin/go" /usr/local/bin/go; do
        if [ -x "$candidate" ]; then GO_BIN="$candidate"; break; fi
    done
fi
[ -n "$GO_BIN" ] || die '找不到 go；请先安装 Go 并加入 PATH（本脚本不会自动安装软件）。'
printf '  Go        %s\n' "$("$GO_BIN" version)"

WEB_DIR="$PROJECT_DIR/web"
WEB_OUT="$PROJECT_DIR/web/out"
WEBUI_DIST="$PROJECT_DIR/internal/server/webui/dist"

sync_frontend() {
    step '同步前端静态产物'
    # 删除前同时校验源、目标的精确项目生成路径，避免误清用户目录。
    [ "$WEB_OUT" = "$PROJECT_DIR/web/out" ] || die "前端源路径校验失败：$WEB_OUT"
    [ "$WEBUI_DIST" = "$PROJECT_DIR/internal/server/webui/dist" ] || die "前端目标路径校验失败：$WEBUI_DIST"
    [ "$WEB_OUT" != "$WEBUI_DIST" ] || die '前端源目录与目标目录不能相同。'
    require_dir "$WEB_OUT"
    [ ! -L "$WEBUI_DIST" ] || die "拒绝清理符号链接形式的前端目标：$WEBUI_DIST"
    rm -rf -- "$WEBUI_DIST"
    mkdir -p "$WEBUI_DIST"
    if command -v rsync >/dev/null 2>&1; then
        rsync -a "$WEB_OUT/" "$WEBUI_DIST/"
    else
        # 包含点文件；目标已按上面的精确路径检查并重建。
        cp -R "$WEB_OUT/." "$WEBUI_DIST/"
    fi
    ok "web/out -> internal/server/webui/dist"
}

if [ "$SKIP_FRONTEND" -eq 1 ]; then
    step '跳过前端构建'
    require_dir "$WEBUI_DIST"
    ok '使用已存在的 internal/server/webui/dist'
else
    NPM_BIN=$(command -v npm 2>/dev/null || true)
    [ -n "$NPM_BIN" ] || die '找不到 npm；可安装 Node.js，或使用 --skip-frontend 并准备现有 dist。'
    require_file "$WEB_DIR/package.json"
    if [ "$SKIP_NPM_CI" -eq 0 ]; then
        step '安装前端依赖（npm ci）'
        (cd "$WEB_DIR" && "$NPM_BIN" ci)
    else
        warn '按 --skip-npm-ci 跳过依赖安装。'
    fi
    step '构建前端（npm run build:static）'
    (cd "$WEB_DIR" && "$NPM_BIN" run build:static)
    sync_frontend
fi

# dist 本身必须是项目内的真实目录；暂存根目录也不允许是指向别处的符号链接。
DIST="$PROJECT_DIR/dist"
mkdir -p "$DIST"
[ ! -L "$DIST" ] || die "拒绝使用符号链接形式的 dist：$DIST"
DIST=$(cd "$DIST" && pwd -P)
[ "$DIST" = "$PROJECT_DIR/dist" ] || die "dist 实际路径越出项目：$DIST"
STAGE_ROOT="$DIST/native-staging"
[ ! -L "$STAGE_ROOT" ] || die "拒绝使用符号链接形式的暂存目录：$STAGE_ROOT"
mkdir -p "$STAGE_ROOT"

assert_dist_path() {
    local target="$1"
    case "$target" in
        "$DIST"/*) ;;
        *) die "拒绝操作项目 dist 之外的路径：$target" ;;
    esac
    [ "$target" != "$DIST" ] || die '拒绝操作 dist 根目录本身。'
}

reset_stage_dir() {
    local target="$1"
    assert_dist_path "$target"
    case "$target" in
        "$STAGE_ROOT"/sisrc-"$VERSION"-*) ;;
        *) die "暂存目录精确路径校验失败：$target" ;;
    esac
    if [ -e "$target" ] || [ -L "$target" ]; then
        rm -rf -- "$target"
    fi
    mkdir -p "$target"
}

remove_archive() {
    local target="$1"
    assert_dist_path "$target"
    case "$target" in
        "$DIST"/sisrc-"$VERSION"-*.zip|"$DIST"/sisrc-"$VERSION"-*.tar.gz) ;;
        *) die "归档精确路径校验失败：$target" ;;
    esac
    rm -f -- "$target"
}

HARDENER="$PROJECT_DIR/tools/pcln_harden.py"
HARDEN_STATUS='未执行'

harden_file() {
    local file="$1"
    if [ -z "$PY_BIN" ]; then
        HARDEN_STATUS='跳过：未找到 Python；普通构建不受影响'
        warn "缺少 Python，跳过 pclntab 加固：$(basename "$file")"
        return 0
    fi
    if [ ! -f "$HARDENER" ]; then
        HARDEN_STATUS='跳过：缺少 tools/pcln_harden.py'
        warn "缺少 $HARDENER，跳过 pclntab 加固：$(basename "$file")"
        return 0
    fi
    printf '    加固 %s\n' "$file"
    "$PY_BIN" "$HARDENER" "$file"
    HARDEN_STATUS='已运行 tools/pcln_harden.py（是否找到 pclntab 见构建输出）'
}

sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    elif [ -n "$PY_BIN" ]; then
        "$PY_BIN" -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1"
    else
        die '找不到 sha256sum、shasum 或 Python，无法生成 SHA256SUMS.txt。'
    fi
}

copy_common() {
    local pkgdir="$1"
    cp "$PROJECT_DIR/bin/config.example.json" "$pkgdir/bin/config.example.json"
    cp -R "$PROJECT_DIR/skills" "$pkgdir/skills"
    cp "$PROJECT_DIR/README.md" "$pkgdir/README.md"
}

assert_package_clean() {
    local pkgdir="$1" rel forbidden
    for rel in bin/config.json bin/jwt.key data node_modules web; do
        if [ -e "$pkgdir/$rel" ] || [ -L "$pkgdir/$rel" ]; then
            die "发布暂存包含有禁止内容：$rel"
        fi
    done
    forbidden=$(find "$pkgdir" \( -name node_modules -o -name .next -o -name config.json -o -name jwt.key \) -print -quit)
    [ -z "$forbidden" ] || die "发布暂存包含有禁止内容：$forbidden"
}

write_metadata() {
    local pkgdir="$1" platform="$2"
    local release="$pkgdir/RELEASE.txt" sums="$pkgdir/SHA256SUMS.txt"
    {
        printf 'SISRC %s 发布包（%s）\n' "$VERSION" "$platform"
        printf '========================================\n\n'
        printf '构建日期：%s\n' "$(date +%Y-%m-%d)"
        printf '启动：运行包内 bin 目录的 start 脚本（也可使用 run-sisrc 脚本）。\n'
        printf '配置：复制 bin/config.example.json 为 bin/config.json 后填写数据库；也可使用 SISRC_PG_DSN。\n'
        printf '前端：已通过 -tags embedui 内嵌，无需 web 目录、Node.js 或 node_modules。\n\n'
        printf '构建与加固\n----------\n'
        printf 'CGO_ENABLED=0；-tags embedui -trimpath -buildvcs=false。\n'
        printf '链接参数：-s -w -buildid= -X main.version=%s。\n' "$VERSION"
        printf 'pclntab：%s。\n' "$HARDEN_STATUS"
        printf '加固可能降低 panic 或故障堆栈中函数名、源文件信息的可读性；诊断时请保留未加固构建。未加壳。\n\n'
        printf '安全边界\n--------\n'
        printf '发布包不包含真实 bin/config.json、bin/jwt.key、data、node_modules、web/.next 或整个 web。\n\n'
        printf 'SHA256\n------\n'
        printf 'SHA256SUMS.txt 覆盖除该清单自身外的全部发布文件（包括本 RELEASE.txt）。\n'
        printf '在包根目录执行 sha256sum -c SHA256SUMS.txt（macOS 可使用 shasum -a 256 -c）。\n'
    } > "$release"

    : > "$sums"
    local file hash rel
    # -print0 + read -d '' 保留空格和通配符字符；只排除包根清单自身。
    while IFS= read -r -d '' file; do
        [ "$file" != "$sums" ] || continue
        rel="${file#"$pkgdir"/}"
        hash=$(sha256_file "$file")
        printf '%s  %s\n' "$hash" "$rel" >> "$sums"
    done < <(find "$pkgdir" -type f -print0)
    ok 'RELEASE.txt 与完整 SHA256SUMS.txt 已生成'
}

build_one() {
    local goos="$1" goarch="$2" outfile="$3"
    GOOS="$goos" GOARCH="$goarch" CGO_ENABLED=0 \
        "$GO_BIN" build -tags embedui -trimpath -buildvcs=false \
        -ldflags="-s -w -buildid= -X main.version=$VERSION" \
        -o "$outfile" ./cmd/sisrc
}

zip_pkg() {
    local dir="$1" out="$2" name="$3"
    remove_archive "$out"
    if command -v zip >/dev/null 2>&1; then
        (cd "$(dirname "$dir")" && zip -qr "$out" "$name")
    elif [ -n "$PY_BIN" ]; then
        "$PY_BIN" - "$dir" "$out" "$name" <<'PY'
import os
import sys
import zipfile

base, out, name = sys.argv[1], sys.argv[2], sys.argv[3]
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
    for directory, dirnames, filenames in os.walk(base):
        dirnames.sort()
        for filename in sorted(filenames):
            path = os.path.join(directory, filename)
            arcname = os.path.join(name, os.path.relpath(path, base)).replace("\\", "/")
            archive.write(path, arcname)
PY
    else
        die '找不到 zip，且没有 Python 可作为 zip 兜底；无法生成 Windows 归档。'
    fi
}

tar_pkg() {
    local dir="$1" out="$2" name="$3"
    remove_archive "$out"
    command -v tar >/dev/null 2>&1 || die '找不到 tar，无法生成 Linux/macOS 归档。'
    # 暂存时已设置执行位，系统 tar 会保留权限并创建同名顶层目录。
    (cd "$(dirname "$dir")" && tar -czf "$out" "$name")
}

size_of() {
    if [ -f "$1" ]; then du -h "$1" | awk '{print $1}'; else printf '?'; fi
}

build_platform() {
    local label="$1" goos="$2" goarch="$3" name="$4" archive="$5"
    local pkgdir="$STAGE_ROOT/$name" binname runscript
    if [ "$goos" = windows ]; then
        binname='sisrc.exe'; runscript='run-sisrc.cmd'
    else
        binname='sisrc'; runscript='run-sisrc.sh'
    fi

    reset_stage_dir "$pkgdir"
    mkdir -p "$pkgdir/bin"
    step "编译 $label（${goos}/${goarch}）"
    (cd "$PROJECT_DIR" && build_one "$goos" "$goarch" "$pkgdir/bin/$binname")
    if [ "$HARDEN" -eq 1 ]; then
        harden_file "$pkgdir/bin/$binname"
    else
        HARDEN_STATUS='默认未执行（Go 1.26 Linux 实测加固后可能崩溃）；可用 --harden 显式启用'
    fi

    step "组装 $label 包"
    copy_common "$pkgdir"
    cp "$PROJECT_DIR/bin/$runscript" "$pkgdir/bin/$runscript"
    if [ "$goos" != windows ]; then
        chmod 755 "$pkgdir/bin/$binname" "$pkgdir/bin/$runscript"
    fi
    assert_package_clean "$pkgdir"
    write_metadata "$pkgdir" "$label $goarch"

    step "归档 $label 包"
    if [ "$goos" = windows ]; then
        zip_pkg "$pkgdir" "$DIST/$archive" "$name"
    else
        tar_pkg "$pkgdir" "$DIST/$archive" "$name"
    fi
    [ -f "$DIST/$archive" ] || die "归档未生成：$DIST/$archive"
    ok "$archive  $(size_of "$DIST/$archive")"
}

WIN_NAME="sisrc-$VERSION-windows-amd64"
build_platform 'Windows' windows amd64 "$WIN_NAME" "$WIN_NAME.zip"

LIN_NAME="sisrc-$VERSION-linux-amd64"
MAC_NAME="sisrc-$VERSION-darwin-arm64"
if [ "$WINDOWS_ONLY" -eq 0 ]; then
    build_platform 'Linux' linux amd64 "$LIN_NAME" "$LIN_NAME.tar.gz"
    build_platform 'macOS (Apple Silicon)' darwin arm64 "$MAC_NAME" "$MAC_NAME.tar.gz"
fi

printf '\n%s[ok] 全部完成，产物位于 %s%s\n' "$C_GREEN" "$DIST" "$C_OFF"
printf '      %s.zip\n' "$WIN_NAME"
if [ "$WINDOWS_ONLY" -eq 0 ]; then
    printf '      %s.tar.gz\n' "$LIN_NAME"
    printf '      %s.tar.gz\n' "$MAC_NAME"
fi
