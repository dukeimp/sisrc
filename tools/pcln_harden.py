#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""抹除 Go 二进制 pclntab 中的函数名表 / 文件名表。

这是 tools/package.ps1 里内联 C# PclnPatcher 的 Python 移植版，
供 macOS / Linux 上的打包脚本使用（Mac 默认没有 PowerShell）。

用法：
    python3 tools/pcln_harden.py <binary> [binary ...]

返回值：全部处理成功为 0；任一文件出错为 1；参数不足为 2。
"""
import os
import random
import sys

# Go 1.18/1.19 = 0xFFFFFFF0；Go 1.20+ = 0xFFFFFFF1（当前工具链）
MAGICS = (0xFFFFFFF1, 0xFFFFFFF0)
ALPHA = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
# 文件名表里要保留的字符：路径分隔符、扩展名点、下划线、连字符、冒号
KEEP = set(b"/\\._-:")


def _read_ptr(data, at, size):
    """小端读取 size(4/8) 字节的无符号整数；Windows/Intel Mac/Apple Silicon 均为小端。"""
    return int.from_bytes(data[at:at + size], byteorder="little", signed=False)


def harden(path):
    """就地加固一个二进制。返回改写字节数；-1 表示没找到 pclntab。"""
    with open(path, "rb") as fh:
        data = bytearray(fh.read())

    n = len(data)
    best = -1
    best_ptr_size = 0
    best_nfunc = 0

    # 在整个文件里找 pclntab 头：magic + 两个 0 + quantum + ptrSize
    # 头长至少 8 + 8*ptrSize，取 nfunc 最大的那个候选，避免误命中数据段。
    for i in range(0, n - 80):
        if int.from_bytes(data[i:i + 4], "little") not in MAGICS:
            continue
        if data[i + 4] != 0 or data[i + 5] != 0:
            continue
        ptr_size = data[i + 7]
        if ptr_size not in (4, 8):
            continue
        if i + 8 + 8 * ptr_size > n:
            continue
        nfunc = _read_ptr(data, i + 8, ptr_size)
        nfiles = _read_ptr(data, i + 8 + ptr_size, ptr_size)
        if not (0 < nfunc <= 2_000_000) or not (0 < nfiles <= 2_000_000):
            continue
        if nfunc > best_nfunc:
            best_nfunc = nfunc
            best = i
            best_ptr_size = ptr_size

    if best < 0:
        return -1

    ps = best_ptr_size

    def offset(word):
        return _read_ptr(data, best + 8 + word * ps, ps)

    # Go 1.18+ 头部布局：0=nfunc 1=nfile 2=textStart 3=funcname
    #                    4=cu 5=filetab 6=pctab 7=funcdata
    funcname_off = offset(3)
    cu_off = offset(4)
    filetab_off = offset(5)
    pctab_off = offset(6)

    fn_start = best + funcname_off
    fn_end = best + min(cu_off, filetab_off, pctab_off)
    ft_start = best + filetab_off
    ft_end = best + pctab_off

    if not (0 <= fn_start < fn_end <= n):
        return -1
    if not (0 <= ft_start < ft_end <= n):
        return -1

    # 固定种子（FNV-1a 风格）：同一份二进制每次打出来的结果一致
    seed = 2166136261
    for b in data[:4096]:
        seed = ((seed ^ b) * 16777619) & 0xFFFFFFFF
    rnd = random.Random(seed)

    # 函数名表：可打印字符全部换掉，保留 0 分隔符和不可打印字节
    for i in range(fn_start, fn_end):
        b = data[i]
        if b == 0 or b < 0x20 or b > 0x7E:
            continue
        data[i] = rnd.choice(ALPHA)

    # 文件名表：保留路径分隔符 / \ . _ - : 和数字，其余换掉
    for i in range(ft_start, ft_end):
        b = data[i]
        if b == 0 or b < 0x20 or b > 0x7E:
            continue
        if b in KEEP or 0x30 <= b <= 0x39:
            continue
        data[i] = rnd.choice(ALPHA)

    with open(path, "wb") as fh:
        fh.write(data)
    return (fn_end - fn_start) + (ft_end - ft_start)


def main():
    if len(sys.argv) < 2:
        print("用法: python3 pcln_harden.py <binary> [binary ...]", file=sys.stderr)
        return 2

    failed = False
    for path in sys.argv[1:]:
        name = os.path.basename(path)
        try:
            changed = harden(path)
        except Exception as exc:  # noqa: BLE001 - 打包脚本里要给出明确提示
            print(f"[x] {name}: {exc}", file=sys.stderr)
            failed = True
            continue
        if changed < 0:
            print(f"[!] {name}: 未找到 pclntab，跳过加固")
        else:
            print(f"[ok] {name}: 已抹除函数名/文件名表（{changed / 1024:.0f} KB）")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
