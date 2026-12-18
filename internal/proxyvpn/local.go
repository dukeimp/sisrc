package proxyvpn

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

type localHooks struct {
	current      func() *Node
	note         func(host string, header http.Header)
	response     func(host string, header http.Header)
	failure      func(host string, err error)
	observeLocal func() bool
}

type localProxy struct {
	ctx    context.Context
	ln     net.Listener
	hooks  localHooks
	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool
	wg     sync.WaitGroup
}

func startLocalProxy(ctx context.Context, listenURL string, hooks localHooks) (*localProxy, error) {
	u, err := url.Parse(strings.TrimSpace(listenURL))
	if err != nil {
		return nil, err
	}
	if u.Scheme != "http" || u.Hostname() == "" {
		return nil, errors.New("本地轮换入口只使用回环 HTTP URL")
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || !ip.IsLoopback() {
		return nil, errors.New("本地轮换入口只能绑定回环地址")
	}
	port := 0
	if value := u.Port(); value != "" {
		port, err = strconv.Atoi(value)
		if err != nil || port < 0 || port > 65535 {
			return nil, errors.New("本地轮换入口端口无效")
		}
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(u.Hostname(), strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	p := &localProxy{ctx: ctx, ln: ln, hooks: hooks, conns: map[net.Conn]struct{}{}}
	p.wg.Add(1)
	go p.serve()
	return p, nil
}

func (p *localProxy) serve() {
	defer p.wg.Done()
	for {
		conn, err := p.ln.Accept()
		if err != nil {
			p.mu.Lock()
			closed := p.closed
			p.mu.Unlock()
			if closed || p.ctx.Err() != nil {
				return
			}
			time.Sleep(30 * time.Millisecond)
			continue
		}
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			_ = conn.Close()
			return
		}
		p.conns[conn] = struct{}{}
		p.wg.Add(1)
		p.mu.Unlock()
		go func() {
			defer p.wg.Done()
			defer func() { p.mu.Lock(); delete(p.conns, conn); p.mu.Unlock(); _ = conn.Close() }()
			p.handle(conn)
		}()
	}
}

func (p *localProxy) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	conns := make([]net.Conn, 0, len(p.conns))
	for conn := range p.conns {
		conns = append(conns, conn)
	}
	p.mu.Unlock()
	err := p.ln.Close()
	for _, conn := range conns {
		_ = conn.Close()
	}
	p.wg.Wait()
	return err
}

func (p *localProxy) handle(conn net.Conn) {
	br := bufio.NewReaderSize(conn, 16<<10)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Minute))
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Time{})
		if req.Method == http.MethodConnect {
			p.connect(conn, br, req)
			return
		}
		if !p.forward(conn, req) {
			return
		}
		if req.Close || strings.EqualFold(req.Header.Get("Proxy-Connection"), "close") {
			return
		}
	}
}

func canonicalTarget(hostport string, defaultPort int) (string, error) {
	hostport = strings.TrimSpace(hostport)
	if hostport == "" {
		return "", errors.New("目标 host 为空")
	}
	if host, port, err := net.SplitHostPort(hostport); err == nil {
		if host == "" || port == "" {
			return "", errors.New("目标 host:port 无效")
		}
		return net.JoinHostPort(host, port), nil
	}
	if strings.Contains(hostport, ":") && !strings.HasPrefix(hostport, "[") {
		return "", errors.New("IPv6 目标必须使用方括号")
	}
	return net.JoinHostPort(strings.Trim(hostport, "[]"), strconv.Itoa(defaultPort)), nil
}

func (p *localProxy) dial(target string) (net.Conn, error) {
	node := p.hooks.current()
	if node == nil {
		return nil, errors.New("没有 30 分钟内真实探测成功的可用节点，本次不切换且不会直连")
	}
	ctx, cancel := context.WithTimeout(p.ctx, 20*time.Second)
	defer cancel()
	return node.Endpoint.DialContext(ctx, "tcp", target)
}

func (p *localProxy) connect(conn net.Conn, br *bufio.Reader, req *http.Request) {
	target, err := canonicalTarget(req.Host, 443)
	if err != nil {
		writeLocalProxyError(conn, http.StatusBadRequest, err.Error())
		return
	}
	host := hostFromTarget(target)
	p.hooks.note(host, req.Header)
	up, err := p.dial(target)
	if err != nil {
		p.hooks.failure(host, err)
		writeLocalProxyError(conn, http.StatusBadGateway, err.Error())
		return
	}
	defer up.Close()
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	relayLocal(conn, up, br)
}

func (p *localProxy) forward(conn net.Conn, req *http.Request) bool {
	if req.URL == nil || req.URL.Host == "" || !strings.EqualFold(req.URL.Scheme, "http") {
		writeLocalProxyError(conn, http.StatusBadRequest, "需要 HTTP 绝对 URI；HTTPS 请使用 CONNECT")
		return false
	}
	target, err := canonicalTarget(req.URL.Host, 80)
	if err != nil {
		writeLocalProxyError(conn, http.StatusBadRequest, err.Error())
		return false
	}
	host := hostFromTarget(target)
	p.hooks.note(host, req.Header)
	up, err := p.dial(target)
	if err != nil {
		p.hooks.failure(host, err)
		writeLocalProxyError(conn, http.StatusBadGateway, err.Error())
		return false
	}
	defer up.Close()
	req.RequestURI = ""
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	if err := req.Write(up); err != nil {
		p.hooks.failure(host, err)
		return false
	}
	resp, err := http.ReadResponse(bufio.NewReader(up), req)
	if err != nil {
		p.hooks.failure(host, err)
		writeLocalProxyError(conn, http.StatusBadGateway, err.Error())
		return false
	}
	defer resp.Body.Close()
	if p.hooks.observeLocal() {
		p.hooks.response(host, resp.Header.Clone())
	}
	resp.Close = req.Close
	if err := resp.Write(conn); err != nil {
		return false
	}
	return !resp.Close
}

func hostFromTarget(target string) string {
	if host, _, err := net.SplitHostPort(target); err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(target, "[]")
}

func writeLocalProxyError(conn net.Conn, status int, message string) {
	message = strings.TrimSpace(message)
	if message == "" {
		message = http.StatusText(status)
	}
	_, _ = fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", status, http.StatusText(status), len(message), message)
}

func relayLocal(client, upstream net.Conn, buffered *bufio.Reader) {
	done := make(chan struct{}, 2)
	go func() {
		if buffered != nil && buffered.Buffered() > 0 {
			_, _ = io.CopyN(upstream, buffered, int64(buffered.Buffered()))
		}
		_, _ = io.Copy(upstream, client)
		if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, upstream)
		if cw, ok := client.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
}
