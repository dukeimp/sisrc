package proxyvpn

// 本文件只实现 Hysteria2 认证所需的最小 HTTP/3 子集：
//   - QUIC varint 与 HTTP/3 帧
//   - QPACK 静态表 + 字面字段行编码/解码（Huffman 复用 x/net/http2/hpack）
//
// 不依赖任何新的第三方模块：QUIC 用已有依赖 golang.org/x/net/quic，
// Huffman 表用已有依赖 golang.org/x/net/http2/hpack（QPACK 与 HPACK 共用一张表）。

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/net/http2/hpack"
)

const (
	h3FrameData     = 0x00
	h3FrameHeaders  = 0x01
	h3FrameSettings = 0x04

	h3StreamTypeControl      = 0x00
	h3StreamTypeQPACKEncoder = 0x02
	h3StreamTypeQPACKDecoder = 0x03
)

// appendQUICVarint 按 RFC 9000 §16 编码可变长整数。
func appendQUICVarint(dst []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(dst, byte(v))
	case v < 1<<14:
		v |= 1 << 14
		return append(dst, byte(v>>8), byte(v))
	case v < 1<<30:
		v |= 2 << 30
		return append(dst, byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	case v < 1<<62:
		v |= 3 << 62
		return append(dst, byte(v>>56), byte(v>>48), byte(v>>40), byte(v>>32),
			byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	default:
		return append(dst, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)
	}
}

func readQUICVarint(br *bufio.Reader) (uint64, error) {
	b, err := br.ReadByte()
	if err != nil {
		return 0, err
	}
	n := 1 << (b >> 6)
	var v uint64 = uint64(b) & (0x3f >> (b >> 6))
	if n > 1 {
		buf := make([]byte, n-1)
		if _, err := io.ReadFull(br, buf); err != nil {
			return 0, err
		}
		for _, x := range buf {
			v = v<<8 | uint64(x)
		}
	}
	return v, nil
}

func writeH3Frame(w io.Writer, typ uint64, payload []byte) error {
	var buf []byte
	buf = appendQUICVarint(buf, typ)
	buf = appendQUICVarint(buf, uint64(len(payload)))
	buf = append(buf, payload...)
	return writeAll(w, buf)
}

// readH3Frame 读一帧 HTTP/3 数据；HEADERS 之外的帧目前只做丢弃。
func readH3Frame(br *bufio.Reader) (uint64, []byte, error) {
	typ, err := readQUICVarint(br)
	if err != nil {
		return 0, nil, err
	}
	n, err := readQUICVarint(br)
	if err != nil {
		return 0, nil, err
	}
	if n > 1<<20 {
		return 0, nil, fmt.Errorf("HTTP/3 帧过大：%d 字节", n)
	}
	payload := make([]byte, int(n))
	if _, err := io.ReadFull(br, payload); err != nil {
		return 0, nil, err
	}
	return typ, payload, nil
}

// qpackBitWriter 处理 QPACK 的「非整字节」字段行前缀。
type qpackBitWriter struct {
	buf bytes.Buffer
	cur byte
	n   uint // 已写入的 bit 数（0..7）
}

func (w *qpackBitWriter) WriteBit(v bool) {
	if v {
		w.cur |= 1 << (7 - w.n)
	}
	w.n++
	if w.n == 8 {
		w.buf.WriteByte(w.cur)
		w.cur, w.n = 0, 0
	}
}

func (w *qpackBitWriter) WriteBits(v uint64, n uint) {
	for i := int(n) - 1; i >= 0; i-- {
		w.WriteBit(v&(1<<uint(i)) != 0)
	}
}

// WritePrefixedInt 写 QPACK / HPACK 的整数编码（RFC 9204 §4.1.1）。
// 前缀 n 位填最大值后，剩余值按 7 bit 一组续写：每组最高位是 continuation
// 标志，最后一组最高位为 0 即结束，不额外写终止位。
func (w *qpackBitWriter) WritePrefixedInt(v uint64, n uint) {
	max := uint64(1<<n) - 1
	if v < max {
		w.WriteBits(v, n)
		return
	}
	w.WriteBits(max, n)
	v -= max
	for {
		if v >= 128 {
			w.WriteBit(true)
			w.WriteBits(v&0x7f, 7)
			v >>= 7
			continue
		}
		w.WriteBit(false)
		w.WriteBits(v, 7)
		return
	}
}

func (w *qpackBitWriter) WriteBytes(p []byte) {
	if w.n != 0 {
		panic("QPACK: 字符串必须从字节边界开始")
	}
	w.buf.Write(p)
}

func (w *qpackBitWriter) Bytes() []byte {
	out := append([]byte(nil), w.buf.Bytes()...)
	if w.n != 0 {
		out = append(out, w.cur<<(8-w.n))
	}
	return out
}

func (w *qpackBitWriter) WriteStringLiteral(s string) {
	w.WriteBit(false) // 不使用 Huffman
	w.WritePrefixedInt(uint64(len(s)), 7)
	w.WriteBytes([]byte(s))
}

// encodeQPACKFields 用「Literal Field Line With Literal Name」编码全部字段，
// 不引用动态表，也不需要维护 QPACK 编码器流状态。
//
// HEADERS 帧的 payload 是 QPACK field section：开头必须有 Required Insert
// Count 与 Base（各一个 QUIC varint），不用动态表时两者都为 0。漏掉这两个
// varint 会让标准 QPACK 解码器报 “expected Required Insert Count to be zero”。
func encodeQPACKFields(fields [][2]string) []byte {
	out := appendQUICVarint(nil, 0) // Required Insert Count
	out = appendQUICVarint(out, 0)  // Base
	w := &qpackBitWriter{}
	for _, f := range fields {
		w.WriteBits(0b001, 3)
		w.WriteBit(false) // N：不走 never-indexed
		// name：4-bit prefix string literal（H + 3-bit 长度）
		w.WriteBit(false)
		w.WritePrefixedInt(uint64(len(f[0])), 3)
		w.WriteBytes([]byte(f[0]))
		// value：8-bit prefix string literal（H + 7-bit 长度）
		w.WriteStringLiteral(f[1])
	}
	return append(out, w.Bytes()...)
}

type qpackBitReader struct {
	data []byte
	bit  int // 当前读到的 bit 偏移
}

func (r *qpackBitReader) ReadBit() (bool, error) {
	if r.bit >= len(r.data)*8 {
		return false, io.EOF
	}
	b := r.data[r.bit/8]&(1<<uint(7-r.bit%8)) != 0
	r.bit++
	return b, nil
}

func (r *qpackBitReader) ReadBits(n uint) (uint64, error) {
	var v uint64
	for i := uint(0); i < n; i++ {
		b, err := r.ReadBit()
		if err != nil {
			return 0, err
		}
		v <<= 1
		if b {
			v |= 1
		}
	}
	return v, nil
}

func (r *qpackBitReader) ReadPrefixedInt(n uint) (uint64, error) {
	max := uint64(1<<n) - 1
	v, err := r.ReadBits(n)
	if err != nil {
		return 0, err
	}
	if v < max {
		return v, nil
	}
	for shift := uint(0); ; shift += 7 {
		if shift > 63 {
			return 0, errors.New("QPACK 整数溢出")
		}
		b, err := r.ReadBits(8)
		if err != nil {
			return 0, err
		}
		v += (b & 0x7f) << shift
		if b&0x80 == 0 {
			return v, nil
		}
	}
}

func (r *qpackBitReader) ReadStringLiteral(prefixBits uint) (string, error) {
	h, err := r.ReadBit()
	if err != nil {
		return "", err
	}
	n, err := r.ReadPrefixedInt(prefixBits - 1)
	if err != nil {
		return "", err
	}
	if n > 1<<20 || r.bit%8 != 0 {
		return "", errors.New("QPACK 字符串长度非法")
	}
	start := r.bit / 8
	end := start + int(n)
	if end > len(r.data) {
		return "", io.ErrUnexpectedEOF
	}
	r.bit = end * 8
	raw := r.data[start:end]
	if !h {
		return string(raw), nil
	}
	return hpack.HuffmanDecodeToString(raw)
}

// qpackStatic 是 RFC 9204 Appendix A 的静态表前 30 项。
var qpackStatic = [][2]string{
	{":authority", ""},
	{":path", "/"},
	{"age", "0"},
	{"content-disposition", ""},
	{"content-length", "0"},
	{"cookie", ""},
	{"date", ""},
	{"etag", ""},
	{"if-modified-since", ""},
	{"if-none-match", ""},
	{"last-modified", ""},
	{"link", ""},
	{"location", ""},
	{"referer", ""},
	{"set-cookie", ""},
	{":method", "CONNECT"},
	{":method", "DELETE"},
	{":method", "GET"},
	{":method", "HEAD"},
	{":method", "OPTIONS"},
	{":method", "POST"},
	{":method", "PUT"},
	{":scheme", "http"},
	{":scheme", "https"},
	{":status", "103"},
	{":status", "200"},
	{":status", "304"},
	{":status", "404"},
	{":status", "503"},
	{"accept", "*/*"},
}

func qpackStaticLine(idx uint64) ([2]string, error) {
	if idx >= uint64(len(qpackStatic)) {
		return [2]string{}, fmt.Errorf("QPACK 静态表索引 %d 超出实现范围", idx)
	}
	return qpackStatic[idx], nil
}

// decodeQPACKFields 只支持静态表引用与字面字段行；服务端用动态表时直接报错，
// 避免错误地把认证结果当成成功。
func decodeQPACKFields(data []byte) (map[string]string, error) {
	// 跳过 field section 前缀：Required Insert Count 与 Base（QUIC varint）。
	// QUIC varint 长度由首字节高 2 位决定（1/2/4/8 字节）。
	varintLen := func(b byte) int { return 1 << (b >> 6) }
	if len(data) < 2 {
		return nil, io.ErrUnexpectedEOF
	}
	n1, n2 := varintLen(data[0]), varintLen(data[1])
	if n1 != 1 || n2 != 1 || data[0] != 0 || data[1] != 0 {
		return nil, fmt.Errorf("暂不支持 QPACK 动态表（前缀 %x %x）", data[0], data[1])
	}
	data = data[2:]

	r := &qpackBitReader{data: data}
	out := map[string]string{}
	for r.bit < len(data)*8 {
		indexed, err := r.ReadBit()
		if err != nil {
			return nil, err
		}
		if indexed {
			inStatic, err := r.ReadBit()
			if err != nil {
				return nil, err
			}
			idx, err := r.ReadPrefixedInt(6)
			if err != nil {
				return nil, err
			}
			if !inStatic {
				return nil, errors.New("QPACK 动态表暂不支持")
			}
			line, err := qpackStaticLine(idx)
			if err != nil {
				return nil, err
			}
			out[line[0]] = line[1]
			continue
		}
		withNameRef, err := r.ReadBit()
		if err != nil {
			return nil, err
		}
		if withNameRef {
			_, _ = r.ReadBit() // N
			inStatic, err := r.ReadBit()
			if err != nil {
				return nil, err
			}
			idx, err := r.ReadPrefixedInt(4)
			if err != nil {
				return nil, err
			}
			if !inStatic {
				return nil, errors.New("QPACK 动态表暂不支持")
			}
			line, err := qpackStaticLine(idx)
			if err != nil {
				return nil, err
			}
			value, err := r.ReadStringLiteral(8)
			if err != nil {
				return nil, err
			}
			out[line[0]] = value
			continue
		}
		withLiteralName, err := r.ReadBit()
		if err != nil {
			return nil, err
		}
		if !withLiteralName {
			return nil, errors.New("QPACK post-base 字段行暂不支持")
		}
		_, _ = r.ReadBit() // N
		name, err := r.ReadStringLiteral(4)
		if err != nil {
			return nil, err
		}
		value, err := r.ReadStringLiteral(8)
		if err != nil {
			return nil, err
		}
		out[name] = value
	}
	return out, nil
}

// h3StreamType 给新开的单向流打上 HTTP/3 流类型前缀。
func writeH3StreamType(w io.Writer, typ uint64) error {
	return writeAll(w, appendQUICVarint(nil, typ))
}

// statusFromH3Fields 从响应字段中取状态码，header 名大小写不敏感。
func statusFromH3Fields(fields map[string]string) string {
	for k, v := range fields {
		if strings.EqualFold(k, ":status") {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
