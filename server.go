package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

//go:embed templates/*.html templates/style.css templates/bootstrap.min.css
var assets embed.FS

// Directory is what the server needs from the UniFi client.
type Directory interface {
	FindUser(ctx context.Context, username string, fresh bool) (*User, error)
	SetPassword(ctx context.Context, id, username, password string) error
}

type Server struct {
	cfg       *Config
	dir       Directory
	mail      Sender
	tokens    *TokenStore
	ipLim     *Limiter
	usrLim    *Limiter
	log       *slog.Logger
	tpl       *template.Template
	css       []byte
	bootstrap []byte
	key       []byte // HMAC key for CSRF tokens and log hashes; random per process

	base    context.Context // ends when the server drains; jobs derive their context from it
	cancel  context.CancelFunc
	queue   chan func(context.Context)
	qmu     sync.Mutex // guards closed and the send on queue
	closed  bool
	pending sync.WaitGroup // queued or running jobs
	workers sync.WaitGroup

	cookieName   string
	cookieSecure bool
}

const (
	jobWorkers = 4
	jobQueue   = 64
	jobTimeout = 15 * time.Second
)

func NewServer(cfg *Config, dir Directory, mail Sender, log *slog.Logger) (*Server, error) {
	tpl, err := template.ParseFS(assets, "templates/*.html")
	if err != nil {
		return nil, err
	}
	css, err := assets.ReadFile("templates/style.css")
	if err != nil {
		return nil, err
	}
	bs, err := assets.ReadFile("templates/bootstrap.min.css")
	if err != nil {
		return nil, err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	s := &Server{cfg: cfg, dir: dir, mail: mail, tokens: NewTokenStore(cfg.TokenTTL),
		ipLim: NewLimiter(cfg.RateIPMax, cfg.RateWindow), usrLim: NewLimiter(cfg.RateUserMax, cfg.RateWindow),
		log: log, tpl: tpl, css: css, bootstrap: bs, key: key, queue: make(chan func(context.Context), jobQueue)}
	s.base, s.cancel = context.WithCancel(context.Background())
	// __Host- needs Secure and no Domain; plain http is only accepted for loopback (development).
	s.cookieSecure = strings.HasPrefix(cfg.PublicURL, "https://")
	s.cookieName = csrfCookie
	if s.cookieSecure {
		s.cookieName = "__Host-" + csrfCookie
	}
	for i := 0; i < jobWorkers; i++ {
		s.workers.Add(1)
		go func() {
			defer s.workers.Done()
			for f := range s.queue {
				ctx, cancel := context.WithTimeout(s.base, jobTimeout)
				f(ctx)
				cancel()
				s.pending.Done()
			}
		}()
	}
	return s, nil
}

// enqueue hands a job to the workers; a full queue (or a draining server) drops it.
func (s *Server) enqueue(f func(context.Context)) {
	s.qmu.Lock()
	defer s.qmu.Unlock()
	if s.closed {
		return
	}
	s.pending.Add(1)
	select {
	case s.queue <- f:
	default:
		s.pending.Done()
		s.log.Warn("job", "event", "job_dropped_busy")
	}
}

// Wait blocks until all queued and running jobs are done.
func (s *Server) Wait() { s.pending.Wait() }

// Drain stops accepting jobs (call after the HTTP server has shut down), gives running ones up to
// grace to finish, then cancels their context.
func (s *Server) Drain(grace time.Duration) {
	s.qmu.Lock()
	if !s.closed {
		s.closed = true
		close(s.queue)
	}
	s.qmu.Unlock()
	done := make(chan struct{})
	go func() { s.workers.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(grace):
		s.cancel()
		<-done
	}
	s.cancel()
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.getIndex)
	mux.HandleFunc("POST /{$}", s.postIndex)
	mux.HandleFunc("GET /reset", s.getReset)
	mux.HandleFunc("POST /reset", s.postReset)
	mux.HandleFunc("GET /about", s.getAbout)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	mux.HandleFunc("GET /style.css", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		_, _ = w.Write(s.css)
	})
	mux.HandleFunc("GET /bootstrap.min.css", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		_, _ = w.Write(s.bootstrap)
	})
	mux.HandleFunc("GET /logo", func(w http.ResponseWriter, r *http.Request) {
		if len(s.cfg.Logo) == 0 {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", s.cfg.LogoType)
		w.Header().Set("Cache-Control", "public, max-age=86400")
		_, _ = w.Write(s.cfg.Logo)
	})
	return s.headers(mux)
}

func (s *Server) headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
		h.Set("Cache-Control", "no-store")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		if s.cfg.HSTS {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

// uhash is the only form in which a username appears in logs.
func (s *Server) uhash(name string) string {
	m := hmac.New(sha256.New, s.key)
	m.Write([]byte("log:" + strings.ToLower(name)))
	return hex.EncodeToString(m.Sum(nil))[:12]
}

// --- CSRF: double submit. The cookie holds a random value, the form field its HMAC.

const csrfCookie = "csrf"

func (s *Server) csrfMAC(v string) string {
	m := hmac.New(sha256.New, s.key)
	m.Write([]byte("csrf:" + v))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// csrfField returns the form token, setting the cookie when the browser has none (or a malformed one).
func (s *Server) csrfField(w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie(s.cookieName); err == nil && len(c.Value) == 22 {
		return s.csrfMAC(c.Value)
	}
	b := make([]byte, 16)
	rand.Read(b)
	v := base64.RawURLEncoding.EncodeToString(b)
	http.SetCookie(w, &http.Cookie{Name: s.cookieName, Value: v, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode,
		Secure: s.cookieSecure})
	return s.csrfMAC(v)
}

func (s *Server) csrfOK(r *http.Request) bool {
	c, err := r.Cookie(s.cookieName)
	if err != nil || len(c.Value) != 22 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(s.csrfMAC(c.Value)), []byte(r.PostFormValue("csrf"))) == 1
}

// --- rendering

type page struct {
	T       map[string]string
	Lang    string
	CSRF    string
	Msg     string
	Err     string
	Token   string
	User    string
	Mailing bool
	Logo    bool
	Site    string
}

func (s *Server) render(w http.ResponseWriter, status int, name string, p page) {
	p.T, p.Lang, p.Logo, p.Site = messages[s.cfg.Lang], s.cfg.Lang, len(s.cfg.Logo) > 0, s.cfg.SiteName
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := s.tpl.ExecuteTemplate(w, name, p); err != nil {
		s.log.Error("render", "event", "render_error", "template", name)
	}
}

func (s *Server) ttl() string { return humanDuration(s.cfg.Lang, s.cfg.TokenTTL) }

// pad delays the answer so that the paths (account found or not) take about the same time.
func (s *Server) pad(start time.Time) {
	if d := s.cfg.MinResponse - time.Since(start); d > 0 {
		time.Sleep(d)
	}
}

func (s *Server) parse(w http.ResponseWriter, r *http.Request) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	return r.ParseForm() == nil
}

// --- handlers

func (s *Server) getIndex(w http.ResponseWriter, r *http.Request) {
	s.render(w, 200, "index.html", page{CSRF: s.csrfField(w, r)})
}

func (s *Server) postIndex(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	ip := clientIP(r, s.cfg.TrustedProxies)
	if !s.parse(w, r) || !s.csrfOK(r) {
		s.log.Info("request", "event", "bad_request")
		s.pad(start)
		s.render(w, 400, "index.html", page{CSRF: s.csrfField(w, r), Err: messages[s.cfg.Lang]["badrequest"]})
		return
	}
	if !s.ipLim.Allow(limitKey(ip)) {
		s.log.Info("request", "event", "rate_limited_ip")
		s.pad(start)
		s.render(w, 429, "index.html", page{CSRF: s.csrfField(w, r), Err: messages[s.cfg.Lang]["toomany"]})
		return
	}
	name := strings.TrimSpace(r.PostFormValue("username"))
	switch {
	case !validUsername(name):
		s.log.Info("request", "event", "invalid_username")
	default:
		s.startJob(name)
	}
	s.pad(start)
	s.render(w, 200, "index.html", page{CSRF: s.csrfField(w, r), Msg: strings.Replace(messages[s.cfg.Lang]["sent"], "%s", s.ttl(), 1)})
}

// checkPassword returns the message key of the first violated rule, or "".
func checkPassword(pw, username, email string) string {
	n := utf8.RuneCountInString(pw)
	distinct := map[rune]struct{}{}
	for _, r := range pw {
		distinct[r] = struct{}{}
	}
	lower := strings.ToLower(pw)
	local, _, _ := strings.Cut(email, "@")
	switch {
	case strings.TrimSpace(pw) == "", n < 12:
		return "err_short"
	case n > 128:
		return "err_long"
	case len(distinct) < 6:
		return "err_weak"
	case utf8.RuneCountInString(username) >= 3 && strings.Contains(lower, strings.ToLower(username)),
		utf8.RuneCountInString(local) >= 3 && strings.Contains(lower, strings.ToLower(local)):
		return "err_username"
	}
	return ""
}

func validUsername(n string) bool {
	if n == "" || len(n) > 128 || !utf8.ValidString(n) {
		return false
	}
	for _, r := range n {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// startJob queues lookup, token and mail so the answer never depends on the outcome. Only requests
// for eligible accounts count against the per-username limit (unknown names cannot be locked out
// by guessing, but a known account can be throttled by someone who knows its username).
func (s *Server) startJob(name string) {
	s.enqueue(func(ctx context.Context) {
		u, err := s.dir.FindUser(ctx, name, false)
		if err != nil {
			s.log.Error("job", "event", "lookup_error", "user", s.uhash(name), "err", err.Error())
			return
		}
		if u == nil || !u.Eligible {
			s.log.Info("job", "event", "lookup_skipped", "user", s.uhash(name), "found", u != nil)
			return
		}
		if !s.usrLim.Allow(userKey(u.Username)) {
			s.log.Info("job", "event", "rate_limited_user", "user", s.uhash(name))
			return
		}
		tok, err := s.tokens.Issue(u.ID, u.Username, u.Email)
		if err != nil {
			s.log.Error("job", "event", "token_error")
			return
		}
		link := s.cfg.PublicURL + "/reset?t=" + url.QueryEscape(tok)
		m := messages[s.cfg.Lang]
		body := sprintf(m["mail_reset"], u.Username, s.ttl(), link)
		if err := s.mail.Send(u.Email, m["mail_reset_subj"], body); err != nil {
			s.log.Error("job", "event", "mail_error", "user", s.uhash(name))
			return
		}
		s.log.Info("job", "event", "reset_mail_sent", "user", s.uhash(name))
	})
}

func (s *Server) getReset(w http.ResponseWriter, r *http.Request) {
	if !s.ipLim.Allow(limitKey(clientIP(r, s.cfg.TrustedProxies))) {
		s.render(w, 429, "invalid.html", page{Err: messages[s.cfg.Lang]["toomany"]})
		return
	}
	t := r.URL.Query().Get("t")
	e, ok := s.tokens.Peek(t)
	if !ok {
		s.log.Info("reset", "event", "token_invalid")
		s.render(w, 200, "invalid.html", page{})
		return
	}
	s.render(w, 200, "reset.html", page{CSRF: s.csrfField(w, r), Token: t, User: e.Username})
}

func (s *Server) postReset(w http.ResponseWriter, r *http.Request) {
	m := messages[s.cfg.Lang]
	if !s.parse(w, r) || !s.csrfOK(r) {
		s.log.Info("reset", "event", "bad_request")
		s.render(w, 400, "invalid.html", page{Err: m["badrequest"]})
		return
	}
	if !s.ipLim.Allow(limitKey(clientIP(r, s.cfg.TrustedProxies))) {
		s.render(w, 429, "invalid.html", page{Err: m["toomany"]})
		return
	}
	t, p1, p2 := r.PostFormValue("t"), r.PostFormValue("password"), r.PostFormValue("password2")
	e, ok := s.tokens.Peek(t)
	if !ok {
		s.log.Info("reset", "event", "token_invalid")
		s.render(w, 200, "invalid.html", page{})
		return
	}
	form := func(status int, msg string) {
		s.render(w, status, "reset.html", page{CSRF: s.csrfField(w, r), Token: t, User: e.Username, Err: msg})
	}
	switch {
	case p1 != p2:
		form(422, m["err_mismatch"])
		return
	}
	if key := checkPassword(p1, e.Username, e.Email); key != "" {
		form(422, m[key])
		return
	}
	e, ok = s.tokens.Take(t)
	if !ok {
		s.render(w, 200, "invalid.html", page{})
		return
	}
	// Detached from the client: a disconnect must not abort a write UniFi may already have applied.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 40*time.Second)
	defer cancel()
	u, err := s.dir.FindUser(ctx, e.Username, true)
	if err != nil || u == nil || !u.Eligible || u.ID != e.UserID {
		s.log.Warn("reset", "event", "reset_recheck_failed", "user", s.uhash(e.Username), "lookup_error", err != nil)
		s.render(w, 200, "invalid.html", page{})
		return
	}
	if err := s.dir.SetPassword(ctx, u.ID, u.Username, p1); err != nil {
		s.log.Error("reset", "event", "set_password_failed", "user", s.uhash(e.Username), "err", err.Error())
		s.render(w, 502, "invalid.html", page{Err: m["err_failed"]})
		return
	}
	s.log.Info("reset", "event", "password_changed", "user", s.uhash(e.Username))
	s.startNotice(u)
	s.render(w, 200, "done.html", page{})
}

func (s *Server) startNotice(u *User) {
	s.enqueue(func(context.Context) {
		m := messages[s.cfg.Lang]
		if err := s.mail.Send(u.Email, m["mail_done_subj"], sprintf(m["mail_done"], u.Username)); err != nil {
			s.log.Error("reset", "event", "notice_mail_error", "user", s.uhash(u.Username))
			return
		}
		s.log.Info("reset", "event", "notice_mail_sent", "user", s.uhash(u.Username))
	})
}

func (s *Server) getAbout(w http.ResponseWriter, r *http.Request) {
	s.render(w, 200, "about.html", page{})
}
