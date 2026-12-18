package traffic

import (
	"net/http"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// OutboundObservation contains completion metadata only. Header is cloned and
// no body or mutable flow is exposed to the observer.
type OutboundObservation struct {
	Host   string
	Header http.Header
	Err    error
}

type OutboundObserver func(OutboundObservation)

// SetOutboundObserver installs one process-wide read-only observer. A nil
// observer disables the hook. Recording and passthrough behavior are unchanged.
func (t *Traffic) SetOutboundObserver(observer OutboundObserver) {
	if observer == nil {
		t.observer.Store(nil)
		return
	}
	t.observer.Store(&observer)
}

func flowHost(f *mproxy.Flow) string {
	if f == nil || f.Request == nil {
		return ""
	}
	if f.Request.URL != nil && f.Request.URL.Hostname() != "" {
		return f.Request.URL.Hostname()
	}
	if raw := f.Request.Raw(); raw != nil {
		return hostOnly(raw.Host)
	}
	return hostOnly(f.Request.Header.Get("Host"))
}

func (t *Traffic) observeResponse(f *mproxy.Flow) {
	observer := t.observer.Load()
	if observer == nil || f == nil || f.Request == nil || f.Response == nil {
		return
	}
	(*observer)(OutboundObservation{Host: flowHost(f), Header: f.Response.Header.Clone()})
}

func (t *Traffic) observeError(f *mproxy.Flow, err error) {
	observer := t.observer.Load()
	if observer == nil || err == nil {
		return
	}
	(*observer)(OutboundObservation{Host: flowHost(f), Err: err})
}
