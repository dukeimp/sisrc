package proxyvpn

import (
	"context"
	"fmt"
	"net"
	"strings"
)

// Trojan 客户端。协议头是明文（外层已有 TLS）：
//
//	sha224(password) 的十六进制（56 字节） + CRLF
//	[1] 命令 = 1 (TCP)
//	[1] 地址类型 + 地址
//	[2] 端口（大端）
//	CRLF
//
// 服务端校验通过后不回包，直接开始转发；密码不对就直接断连。
type trojanDialer struct {
	wireStream
}

func (d *trojanDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if network != "" && !strings.HasPrefix(network, "tcp") {
		return nil, fmt.Errorf("只支持 TCP 目标，收到 %s", network)
	}
	host, port, err := buildTargetAddr(addr)
	if err != nil {
		return nil, err
	}
	conn, err := d.wireStream.dial(ctx)
	if err != nil {
		return nil, err
	}
	hdr := buildTrojanHeader(d.ep.Password, host, port)
	if err := writeAll(conn, hdr); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("写 Trojan 头失败：%w", err)
	}
	return conn, nil
}

func buildTrojanHeader(password, host string, port int) []byte {
	hdr := make([]byte, 0, 64+len(host))
	hdr = append(hdr, []byte(trojanPasswordHash(password))...)
	hdr = append(hdr, '\r', '\n')
	hdr = append(hdr, 1) // CONNECT
	hdr = append(hdr, encodeTargetAddress(host)...)
	hdr = append(hdr, byte(port>>8), byte(port))
	hdr = append(hdr, '\r', '\n')
	return hdr
}
