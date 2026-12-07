package main

import (
	"container/list"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Limiter is a sliding-window counter per key. Keys are kept in least-recently-used order: expired
// ones are dropped from the front on each call (amortized O(1)), and at the cap the oldest key is
// evicted, so a flood of new keys cannot lock out established ones.
type Limiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	now    func() time.Time
	cap    int
	byKey  map[string]*list.Element
	order  *list.List // front = least recently used
}

type limEntry struct {
	key  string
	hits []time.Time
}

const limiterMaxKeys = 50000

func NewLimiter(max int, window time.Duration) *Limiter {
	return &Limiter{max: max, window: window, now: time.Now, cap: limiterMaxKeys, byKey: map[string]*list.Element{}, order: list.New()}
}

// Allow records a hit and reports whether the key is still within its budget.
func (l *Limiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := l.now()
	cut := n.Add(-l.window)
	for f := l.order.Front(); f != nil; f = l.order.Front() {
		e := f.Value.(*limEntry)
		if len(e.hits) > 0 && e.hits[len(e.hits)-1].After(cut) {
			break
		}
		l.order.Remove(f)
		delete(l.byKey, e.key)
	}
	el, ok := l.byKey[key]
	if !ok {
		if len(l.byKey) >= l.cap {
			old := l.order.Front()
			delete(l.byKey, old.Value.(*limEntry).key)
			l.order.Remove(old)
		}
		el = l.order.PushBack(&limEntry{key: key})
		l.byKey[key] = el
	}
	e := el.Value.(*limEntry)
	i := 0
	for i < len(e.hits) && !e.hits[i].After(cut) {
		i++
	}
	e.hits = e.hits[i:]
	if len(e.hits) >= l.max {
		return false
	}
	e.hits = append(e.hits, n)
	l.order.MoveToBack(el)
	return true
}

// limitKey maps a client address to its rate-limit key: IPv6 clients share their /64.
func limitKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	a = a.Unmap()
	if a.Is6() {
		return netip.PrefixFrom(a, 64).Masked().String()
	}
	return a.String()
}

// clientIP returns the peer address, or the first untrusted address from the right of
// X-Forwarded-For when the peer is a configured trusted proxy.
func clientIP(r *http.Request, trusted []netip.Prefix) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	peer = peer.Unmap()
	isTrusted := func(a netip.Addr) bool {
		for _, p := range trusted {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	if !isTrusted(peer) {
		return peer.String()
	}
	parts := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(parts) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(parts[i]))
		if err != nil {
			return peer.String()
		}
		a = a.Unmap()
		if !isTrusted(a) {
			return a.String()
		}
	}
	return peer.String()
}
