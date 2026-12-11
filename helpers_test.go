package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeUnifi mimics the parts of the UniFi OS API the app uses.
type fakeUnifi struct {
	mu        sync.Mutex
	srv       *httptest.Server
	session   string // valid cookie value
	logins    int
	puts      []map[string]any
	putIDs    []string
	putStatus int
	searches  int
	users     []map[string]any
}

func newFakeUnifi(t *testing.T) *fakeUnifi {
	f := &fakeUnifi{putStatus: 200}
	role := func(k string) []any { return []any{map[string]any{"system_key": k}} }
	f.users = []map[string]any{
		{"unique_id": "id-alice", "username": "alice", "email": "alice@example.org", "roles": role("custom_site"), "only_local_account": true},
		{"unique_id": "id-bob", "username": "bob", "roles": role("custom_site"), "only_local_account": true},
		{"unique_id": "id-owner", "username": "root", "email": "root@example.org", "roles": role("owner")},
		{"unique_id": "id-norole", "username": "norole", "email": "n@example.org"},
		{"unique_id": "id-svc", "username": "svc", "email": "svc@example.org", "roles": role("custom_svc"), "only_local_account": true},
		{"unique_id": "id-cloud", "username": "cloud", "email": "c@example.org", "roles": role("custom_site"), "only_local_account": false},
		{"unique_id": "id-flag", "username": "flag", "email": "f@example.org", "roles": role("custom_site"), "only_local_account": true, "is_super_admin": true},
		{"unique_id": "id-mixed", "username": "mixed", "email": "m@example.org", "roles": append(role("custom_a"), role("viewer")...), "only_local_account": true},
		{"unique_id": "id-nolocal", "username": "nolocal", "email": "nl@example.org", "roles": role("custom_site")},
		{"unique_id": "id-dup1", "username": "dup", "email": "d1@example.org", "roles": role("custom_site"), "only_local_account": true},
		{"unique_id": "id-dup2", "username": "DUP", "email": "d2@example.org", "roles": role("custom_site"), "only_local_account": true},
		{"unique_id": "id-named", "username": "named", "email": "na@example.org", "roles": []any{map[string]any{"system_key": "custom_9", "name": "Site Admin"}}, "only_local_account": true},
	}
	mux := http.NewServeMux()
	auth := func(w http.ResponseWriter, r *http.Request) bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		c, err := r.Cookie("TOKEN")
		if err != nil || c.Value != f.session || f.session == "" || r.Header.Get("x-csrf-token") != "csrf-"+f.session {
			w.WriteHeader(401)
			return false
		}
		return true
	}
	mux.HandleFunc("POST /api/auth/login", func(w http.ResponseWriter, r *http.Request) {
		var b map[string]any
		_ = json.NewDecoder(r.Body).Decode(&b)
		if b["username"] != "svc" || b["password"] != "svcpass" {
			w.WriteHeader(403)
			return
		}
		f.mu.Lock()
		f.logins++
		f.session = fmt.Sprintf("s%d", f.logins)
		s := f.session
		f.mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "TOKEN", Value: s, Path: "/"})
		w.Header().Set("x-csrf-token", "csrf-"+s)
		_, _ = w.Write([]byte(`{}`))
	})
	mux.HandleFunc("GET /proxy/users/api/v2/user/self", func(w http.ResponseWriter, r *http.Request) {
		if auth(w, r) {
			_, _ = w.Write([]byte(`{"code":1,"data":{"unique_id":"id-svc"}}`))
		}
	})
	mux.HandleFunc("GET /proxy/users/api/v2/users/search", func(w http.ResponseWriter, r *http.Request) {
		if auth(w, r) {
			f.mu.Lock()
			f.searches++
			f.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 1, "data": f.users})
		}
	})
	mux.HandleFunc("PUT /proxy/users/api/v2/user/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		var b map[string]any
		_ = json.NewDecoder(r.Body).Decode(&b)
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.putStatus != 200 {
			w.WriteHeader(f.putStatus)
			return
		}
		f.puts = append(f.puts, b)
		f.putIDs = append(f.putIDs, r.PathValue("id"))
		_, _ = w.Write([]byte(`{"code":1}`))
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

// fakeSMTP is a minimal SMTP server that stores the messages it receives.
type fakeSMTP struct {
	ln   net.Listener
	mu   sync.Mutex
	msgs []smtpMsg
}
type smtpMsg struct{ From, To, Data string }

func newFakeSMTP(t *testing.T) *fakeSMTP {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &fakeSMTP{ln: ln}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

func (s *fakeSMTP) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	r := bufio.NewReader(c)
	_, _ = fmt.Fprint(c, "220 fake ESMTP\r\n")
	var m smtpMsg
	for {
		l, err := r.ReadString('\n')
		if err != nil {
			return
		}
		u := strings.ToUpper(strings.TrimSpace(l))
		switch {
		case strings.HasPrefix(u, "EHLO"), strings.HasPrefix(u, "HELO"):
			_, _ = fmt.Fprint(c, "250 fake\r\n")
		case strings.HasPrefix(u, "MAIL FROM:"):
			m.From = strings.TrimSpace(l[10:])
			_, _ = fmt.Fprint(c, "250 ok\r\n")
		case strings.HasPrefix(u, "RCPT TO:"):
			m.To = strings.TrimSpace(l[8:])
			_, _ = fmt.Fprint(c, "250 ok\r\n")
		case u == "DATA":
			_, _ = fmt.Fprint(c, "354 go\r\n")
			var b bytes.Buffer
			for {
				d, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if d == ".\r\n" {
					break
				}
				b.WriteString(d)
			}
			m.Data = b.String()
			s.mu.Lock()
			s.msgs = append(s.msgs, m)
			s.mu.Unlock()
			_, _ = fmt.Fprint(c, "250 queued\r\n")
		case u == "QUIT":
			_, _ = fmt.Fprint(c, "221 bye\r\n")
			return
		default:
			_, _ = fmt.Fprint(c, "250 ok\r\n")
		}
	}
}

func (s *fakeSMTP) all() []smtpMsg {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]smtpMsg(nil), s.msgs...)
}

type env struct {
	t    *testing.T
	cfg  *Config
	uni  *fakeUnifi
	smtp *fakeSMTP
	srv  *Server
	web  *httptest.Server
	logs *bytes.Buffer
}

func newEnv(t *testing.T, mod func(*Config)) *env {
	e := &env{t: t, uni: newFakeUnifi(t), smtp: newFakeSMTP(t), logs: &bytes.Buffer{}}
	host, port, _ := net.SplitHostPort(e.smtp.ln.Addr().String())
	var p int
	_, _ = fmt.Sscan(port, &p)
	e.cfg = &Config{UnifiURL: e.uni.srv.URL, UnifiUser: "svc", UnifiPass: "svcpass",
		SMTPHost: host, SMTPPort: p, SMTPMode: "plain", SMTPFrom: "no-reply@example.org", SMTPFromName: "Reset",
		PublicURL: "http://127.0.0.1:8080", Lang: "de", TokenTTL: 15 * time.Minute,
		RateIPMax: 100, RateUserMax: 100, RateWindow: time.Minute}
	if mod != nil {
		mod(e.cfg)
	}
	uc, err := NewUnifi(e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.srv, err = NewServer(e.cfg, uc, NewSMTPSender(e.cfg), slog.New(slog.NewJSONHandler(&syncBuf{b: e.logs}, nil)))
	if err != nil {
		t.Fatal(err)
	}
	e.web = httptest.NewServer(e.srv.Handler())
	t.Cleanup(e.web.Close)
	return e
}

type syncBuf struct {
	mu sync.Mutex
	b  *bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }

// client is a browser-like HTTP client with its own cookie jar.
type client struct {
	e *env
	c *http.Client
}

func (e *env) client() *client {
	jar, _ := cookiejar.New(nil)
	return &client{e: e, c: &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

var csrfRe = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func (c *client) get(path string) (int, string, http.Header) {
	resp, err := c.c.Get(c.e.web.URL + path)
	if err != nil {
		c.e.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header
}

func (c *client) post(path string, v url.Values) (int, string) {
	resp, err := c.c.PostForm(c.e.web.URL+path, v)
	if err != nil {
		c.e.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// csrf loads the index page and returns the form token (the cookie lands in the jar).
func (c *client) csrf() string {
	_, body, _ := c.get("/")
	m := csrfRe.FindStringSubmatch(body)
	if m == nil {
		c.e.t.Fatal("no csrf field")
	}
	return m[1]
}

func (c *client) request(user string) (int, string) {
	return c.post("/", url.Values{"csrf": {c.csrf()}, "username": {user}})
}

var tokRe = regexp.MustCompile(`/reset\?t=([A-Za-z0-9_-]+)`)

// token waits for background jobs and returns the token in the n-th mail (1-based).
func (e *env) token(n int) string {
	e.srv.Wait()
	ms := e.smtp.all()
	if len(ms) < n {
		e.t.Fatalf("want %d mails, have %d", n, len(ms))
	}
	_, body, _ := strings.Cut(ms[n-1].Data, "\r\n\r\n")
	dec, _ := io.ReadAll(quotedprintable.NewReader(strings.NewReader(body)))
	m := tokRe.FindStringSubmatch(string(dec))
	if m == nil {
		e.t.Fatalf("no link in mail %d", n)
	}
	return m[1]
}
