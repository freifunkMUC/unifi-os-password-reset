package main

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHappyPath(t *testing.T) {
	e := newEnv(t, nil)
	c := e.client()
	if st, body := c.request("Alice"); st != 200 || !strings.Contains(body, "unterwegs") {
		t.Fatalf("request: %d", st)
	}
	tok := e.token(1)
	ms := e.smtp.all()
	if ms[0].To != "<alice@example.org>" || !strings.Contains(ms[0].Data, "Subject: =?utf-8?q?Passwort_zur=C3=BCcksetzen?=") {
		t.Fatalf("mail: %q %q", ms[0].To, ms[0].Data)
	}
	if st, body, _ := c.get("/reset?t=" + tok); st != 200 || !strings.Contains(body, `name="password2"`) {
		t.Fatalf("form: %d", st)
	}
	form := url.Values{"csrf": {c.csrf()}, "t": {tok}, "password": {"correct horse battery"}, "password2": {"correct horse battery"}}
	if st, body := c.post("/reset", form); st != 200 || !strings.Contains(body, "ge\u00e4ndert") {
		t.Fatalf("reset: %d %s", st, body)
	}
	e.srv.Wait()
	if len(e.uni.puts) != 1 || e.uni.putIDs[0] != "id-alice" {
		t.Fatalf("puts: %v %v", e.uni.putIDs, e.uni.puts)
	}
	p := e.uni.puts[0]
	if p["username"] != "alice" || p["password"] != "correct horse battery" || p["only_local_account"] != true || len(p) != 3 {
		t.Fatalf("PUT body: %v", p)
	}
	if n := len(e.smtp.all()); n != 2 || !strings.Contains(e.smtp.all()[1].Data, "Subject: =?utf-8?q?Dein_Passwort_wurde_ge") {
		t.Fatalf("notice mail missing: %d", n)
	}
	// single use
	if st, body := c.post("/reset", form); !strings.Contains(body, "ung\u00fcltig") || st != 200 {
		t.Fatalf("reuse: %d", st)
	}
	if len(e.uni.puts) != 1 {
		t.Fatal("second PUT")
	}
	// logs: no token, password, address, plain username
	logs := e.logs.String()
	for _, bad := range []string{tok, "correct horse", "example.org", "alice", "Alice"} {
		if strings.Contains(logs, bad) {
			t.Fatalf("log leaks %q:\n%s", bad, logs)
		}
	}
	if !strings.Contains(logs, "password_changed") {
		t.Fatal("no event in log")
	}
}

func TestEnumerationSameAnswer(t *testing.T) {
	e := newEnv(t, nil)
	c := e.client()
	_, ref := c.request("alice")
	for _, u := range []string{"nobody", "bob", "root", "norole", "svc", "cloud", "flag", "mixed", "nolocal", "dup", "", "a\x00b", strings.Repeat("x", 500)} {
		st, body := c.request(u)
		if st != 200 || body != ref {
			t.Errorf("%q: answer differs (status %d)", u, st)
		}
	}
	e.srv.Wait()
	if n := len(e.smtp.all()); n != 1 {
		t.Fatalf("mails: %d, want only alice's", n)
	}
	if e.srv.tokens.Len() != 1 {
		t.Fatal("tokens for ineligible users")
	}
}

func TestResponseTimePadded(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.MinResponse = 300 * time.Millisecond })
	c := e.client()
	for _, u := range []string{"alice", "nobody"} {
		s := time.Now()
		c.request(u)
		if d := time.Since(s); d < 300*time.Millisecond {
			t.Errorf("%s answered after %v", u, d)
		}
	}
}

func TestNewTokenVoidsOld(t *testing.T) {
	e := newEnv(t, nil)
	c := e.client()
	c.request("alice")
	t1 := e.token(1)
	c.request("alice")
	t2 := e.token(2)
	if t1 == t2 {
		t.Fatal("same token")
	}
	if st, body, _ := c.get("/reset?t=" + t1); !strings.Contains(body, "ung\u00fcltig") || st != 200 {
		t.Fatal("old token still valid")
	}
	if _, body, _ := c.get("/reset?t=" + t2); !strings.Contains(body, `name="password"`) {
		t.Fatal("new token invalid")
	}
}

func TestTokenExpiry(t *testing.T) {
	e := newEnv(t, nil)
	now := time.Now()
	e.srv.tokens.now = func() time.Time { return now }
	c := e.client()
	c.request("alice")
	tok := e.token(1)
	now = now.Add(14 * time.Minute)
	if _, body, _ := c.get("/reset?t=" + tok); !strings.Contains(body, `name="password"`) {
		t.Fatal("token should still be valid after 14m")
	}
	now = now.Add(2 * time.Minute)
	if _, body, _ := c.get("/reset?t=" + tok); !strings.Contains(body, "ung\u00fcltig") {
		t.Fatal("token valid after TTL")
	}
	form := url.Values{"csrf": {c.csrf()}, "t": {tok}, "password": {"correct horse battery"}, "password2": {"correct horse battery"}}
	c.post("/reset", form)
	if len(e.uni.puts) != 0 {
		t.Fatal("expired token set a password")
	}
	if e.srv.tokens.Len() != 0 {
		t.Fatal("expired token kept")
	}
}

func TestPasswordPolicyKeepsToken(t *testing.T) {
	e := newEnv(t, nil)
	c := e.client()
	c.request("alice")
	tok := e.token(1)
	for pw, pw2 := range map[string]string{"short": "short", "correct horse battery": "other horse battery!", "ALICE": "ALICE"} {
		st, _ := c.post("/reset", url.Values{"csrf": {c.csrf()}, "t": {tok}, "password": {pw}, "password2": {pw2}})
		if st != 422 {
			t.Errorf("%q: status %d", pw, st)
		}
	}
	// 11 chars, then name-equal long enough
	if st, _ := c.post("/reset", url.Values{"csrf": {c.csrf()}, "t": {tok}, "password": {"12345678901"}, "password2": {"12345678901"}}); st != 422 {
		t.Error("11 chars accepted")
	}
	if len(e.uni.puts) != 0 {
		t.Fatal("PUT despite policy")
	}
	if _, ok := e.srv.tokens.Peek(tok); !ok {
		t.Fatal("token consumed by policy errors")
	}
}

func TestFailedPutKeepsTokenGone(t *testing.T) {
	e := newEnv(t, nil)
	c := e.client()
	c.request("alice")
	tok := e.token(1)
	e.uni.putStatus = 400
	form := url.Values{"csrf": {c.csrf()}, "t": {tok}, "password": {"correct horse battery"}, "password2": {"correct horse battery"}}
	if st, _ := c.post("/reset", form); st != 502 {
		t.Fatalf("status %d", st)
	}
	e.uni.putStatus = 200
	if _, ok := e.srv.tokens.Peek(tok); ok {
		t.Fatal("taken token still valid")
	}
	if st, _ := c.post("/reset", form); st != 200 || len(e.uni.puts) != 0 {
		t.Fatalf("retry: %d", st)
	}
}

func TestTakenTokenNeverRevives(t *testing.T) {
	s := NewTokenStore(time.Minute)
	a, _ := s.Issue("id", "alice", "a@example.org")
	if _, ok := s.Take(a); !ok {
		t.Fatal("take A")
	}
	b, _ := s.Issue("id", "alice", "a@example.org")
	if _, ok := s.Take(b); !ok {
		t.Fatal("take B")
	}
	if _, ok := s.Peek(a); ok {
		t.Fatal("A revived")
	}
	if _, ok := s.Peek(b); ok {
		t.Fatal("B revived")
	}
}

func TestCheckPassword(t *testing.T) {
	for _, c := range []struct{ pw, want string }{
		{"correct horse battery", ""},
		{"            ", "err_short"},
		{"aaaaaaaaaaaa", "err_weak"},
		{"abababababab", "err_weak"},
		{"xxALICExxyzq1", "err_username"},
		{"my-jdoe-secret!", "err_username"},
		{"short", "err_short"},
		{strings.Repeat("é", 100) + "abcdef", ""},
		{strings.Repeat("abcdef", 22), "err_long"},
	} {
		if got := checkPassword(c.pw, "alice", "jdoe@example.org"); got != c.want {
			t.Errorf("%q: got %q want %q", c.pw, got, c.want)
		}
	}
	// short local parts are not matched
	if got := checkPassword("my-jd-secret-pw1", "alice", "jd@example.org"); got != "" {
		t.Errorf("short local part: %q", got)
	}
}

func TestUserFromUnknownAdminFlags(t *testing.T) {
	base := func() map[string]any {
		return map[string]any{"unique_id": "x", "username": "u", "email": "u@example.org", "only_local_account": true,
			"roles": []any{map[string]any{"system_key": "custom_a"}}}
	}
	if !userFrom(base(), "", "svc", nil).Eligible {
		t.Fatal("baseline must be eligible")
	}
	for _, k := range []string{"isAdmin", "is_system_ADMIN", "superuser", "account_owner"} {
		o := base()
		o[k] = true
		if userFrom(o, "", "svc", nil).Eligible {
			t.Errorf("%s=true must be ineligible", k)
		}
		o[k] = false
		if !userFrom(o, "", "svc", nil).Eligible {
			t.Errorf("%s=false must stay eligible", k)
		}
	}
}

func TestCSRF(t *testing.T) {
	e := newEnv(t, nil)
	good := e.client()
	tok := good.csrf()
	// no cookie at all
	if st, _ := e.client().post("/", url.Values{"csrf": {tok}, "username": {"alice"}}); st != 400 {
		t.Errorf("foreign cookie-less post: %d", st)
	}
	// cookie but wrong/missing field
	for _, f := range []string{"", "AAAA", tok + "x"} {
		if st, _ := good.post("/", url.Values{"csrf": {f}, "username": {"alice"}}); st != 400 {
			t.Errorf("csrf %q: %d", f, st)
		}
	}
	// a token bound to another cookie
	other := e.client()
	other.csrf()
	if st, _ := other.post("/", url.Values{"csrf": {tok}, "username": {"alice"}}); st != 400 {
		t.Errorf("token from other session: %d", st)
	}
	// reset form too
	if st, _ := good.post("/reset", url.Values{"t": {"x"}, "password": {"a"}, "password2": {"a"}}); st != 400 {
		t.Errorf("reset without csrf: %d", st)
	}
	e.srv.Wait()
	if len(e.smtp.all()) != 0 {
		t.Fatal("mail despite CSRF failure")
	}
	if st, _ := good.post("/", url.Values{"csrf": {tok}, "username": {"alice"}}); st != 200 {
		t.Errorf("valid csrf: %d", st)
	}
}

func TestRateLimits(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.RateUserMax = 2; c.RateIPMax = 6 })
	c := e.client()
	_, ref := c.request("alice")
	for i := 0; i < 3; i++ {
		if st, body := c.request("alice"); st != 200 || body != ref {
			t.Fatalf("user limit must look the same (status %d)", st)
		}
	}
	e.srv.Wait()
	if n := len(e.smtp.all()); n != 2 {
		t.Fatalf("mails %d, want 2 (limit per username)", n)
	}
	// IP budget: 4 requests so far (+ none from csrf GETs); two more fit, then 429
	c.request("x1")
	c.request("x2")
	if st, body := c.request("x3"); st != 429 || !strings.Contains(body, "Zu viele") {
		t.Fatalf("ip limit: %d", st)
	}
}

func TestClientIP(t *testing.T) {
	trusted, _ := parseProxies("10.0.0.0/8, 192.0.2.1")
	mk := func(remote, xff string) *http.Request {
		r, _ := http.NewRequest("GET", "/", nil)
		r.RemoteAddr = remote
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		return r
	}
	cases := []struct{ remote, xff, want string }{
		{"203.0.113.9:1234", "1.2.3.4", "203.0.113.9"},            // untrusted peer: header ignored
		{"10.1.1.1:80", "198.51.100.7", "198.51.100.7"},           // trusted proxy
		{"10.1.1.1:80", "6.6.6.6, 198.51.100.7", "198.51.100.7"},  // spoofed left part ignored
		{"10.1.1.1:80", "198.51.100.7, 10.2.2.2", "198.51.100.7"}, // chain of proxies
		{"10.1.1.1:80", "", "10.1.1.1"},                           // no header
		{"10.1.1.1:80", "garbage", "10.1.1.1"},                    // unparsable
		{"[::ffff:192.0.2.1]:80", "2001:db8::1", "2001:db8::1"},   // v4-mapped peer, v6 client
	}
	for _, c := range cases {
		if got := clientIP(mk(c.remote, c.xff), trusted); got != c.want {
			t.Errorf("%s / %q: got %s want %s", c.remote, c.xff, got, c.want)
		}
	}
}

func TestLimitKeyAndCap(t *testing.T) {
	if limitKey("2001:db8:1:2:aaaa::1") != limitKey("2001:db8:1:2:bbbb::9") || limitKey("2001:db8:1:3::1") == limitKey("2001:db8:1:2::1") {
		t.Fatal("ipv6 /64 aggregation")
	}
	if limitKey("192.0.2.1") != "192.0.2.1" || limitKey("::ffff:192.0.2.1") != "192.0.2.1" {
		t.Fatal("ipv4 key")
	}
	l := NewLimiter(1, time.Hour)
	l.cap = 3
	for _, k := range []string{"a", "b", "c"} {
		l.Allow(k)
	}
	if !l.Allow("d") { // evicts the oldest ("a") instead of refusing the newcomer
		t.Fatal("new key refused at cap")
	}
	if l.Allow("c") || l.Allow("d") {
		t.Fatal("recent keys must stay limited")
	}
	if !l.Allow("a") {
		t.Fatal("oldest key should have been evicted")
	}
}

func TestLimiterWindow(t *testing.T) {
	l := NewLimiter(2, time.Minute)
	now := time.Now()
	l.now = func() time.Time { return now }
	for i := 0; i < 2; i++ {
		if !l.Allow("a") {
			t.Fatalf("request %d within limit denied", i+1)
		}
	}
	if l.Allow("a") {
		t.Fatal("third request must be limited")
	}
	if !l.Allow("b") {
		t.Fatal("other key must be independent")
	}
	now = now.Add(61 * time.Second)
	if !l.Allow("a") {
		t.Fatal("window did not slide")
	}
}

func TestUnifiRelogin(t *testing.T) {
	e := newEnv(t, nil)
	c := e.client()
	c.request("alice")
	e.srv.Wait()
	if e.uni.logins != 1 {
		t.Fatalf("logins %d", e.uni.logins)
	}
	e.uni.mu.Lock()
	e.uni.session = "expired" // server forgot the session: next call gets 401
	e.uni.mu.Unlock()
	e.srv.dir.(*Unifi).cached = time.Time{} // cache expired
	c.request("alice")
	e.srv.Wait()
	if e.uni.logins != 2 || len(e.smtp.all()) != 2 {
		t.Fatalf("logins %d mails %d", e.uni.logins, len(e.smtp.all()))
	}
}

func TestUnifiBadLogin(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.UnifiPass = "wrong" })
	c := e.client()
	if st, body := c.request("alice"); st != 200 || !strings.Contains(body, "unterwegs") {
		t.Fatal("answer must not reveal backend errors")
	}
	e.srv.Wait()
	if len(e.smtp.all()) != 0 || !strings.Contains(e.logs.String(), "lookup_error") {
		t.Fatal("expected lookup_error and no mail")
	}
}

func TestHeadersAndPages(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.HSTS = true })
	c := e.client()
	for _, p := range []string{"/", "/about", "/healthz", "/reset?t=nope", "/style.css", "/bootstrap.min.css"} {
		_, _, h := c.get(p)
		want := map[string]string{"Cache-Control": "no-store", "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY",
			"X-Content-Type-Options": "nosniff"}
		for k, v := range want {
			if h.Get(k) != v {
				t.Errorf("%s: %s=%q", p, k, h.Get(k))
			}
		}
		if csp := h.Get("Content-Security-Policy"); !strings.HasPrefix(csp, "default-src 'none'") || !strings.Contains(csp, "style-src 'self'") {
			t.Errorf("%s: CSP %q", p, csp)
		}
		if h.Get("Strict-Transport-Security") == "" {
			t.Errorf("%s: no HSTS", p)
		}
	}
	_, about, _ := c.get("/about")
	for _, s := range []string{"MIT", "BSD-3-Clause", "distroless", "Apache-2.0", "Nicht mit Ubiquiti Inc. verbunden", "github.com/freifunkMUC/unifi-os-password-reset"} {
		if !strings.Contains(about, s) {
			t.Errorf("/about lacks %q", s)
		}
	}
	for _, p := range []string{"/", "/about", "/reset?t=x"} {
		_, body, _ := c.get(p)
		if strings.Contains(body, "http://") && !strings.Contains(body, "https://") || strings.Contains(body, "<script") {
			t.Errorf("%s: external/script content", p)
		}
	}
	if st, body, _ := c.get("/healthz"); st != 200 || body != "ok\n" {
		t.Error("healthz")
	}
	if st, _, _ := c.get("/nope"); st != 404 {
		t.Error("404")
	}
}

func TestEnglish(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.Lang = "en" })
	c := e.client()
	if _, body := c.request("alice"); !strings.Contains(body, "on its way") {
		t.Fatal("en")
	}
	if _, body, _ := c.get("/about"); !strings.Contains(body, "Not affiliated with Ubiquiti Inc.") {
		t.Fatal("en about")
	}
}

func TestCSRFCookieFlags(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.PublicURL = "https://reset.example.org" })
	_, _, h := e.client().get("/")
	ck := h.Get("Set-Cookie")
	for _, w := range []string{"__Host-csrf=", "Secure", "HttpOnly", "SameSite=Strict"} {
		if !strings.Contains(ck, w) {
			t.Errorf("cookie lacks %s: %s", w, ck)
		}
	}
}

func TestUnknownNamesDoNotCountPerUser(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.RateUserMax = 1 })
	c := e.client()
	for i := 0; i < 3; i++ {
		c.request("nobody")
		c.request("bob") // no address: not eligible
	}
	c.request("alice")
	if e.token(1) == "" || len(e.smtp.all()) != 1 {
		t.Fatal("alice should still get her mail")
	}
}

func TestUserListCached(t *testing.T) {
	e := newEnv(t, nil)
	c := e.client()
	c.request("alice")
	e.srv.Wait()
	c.request("nobody")
	e.srv.Wait()
	if e.uni.searches != 1 {
		t.Fatalf("searches %d, want 1 (cache)", e.uni.searches)
	}
	// the reset POST re-checks fresh
	tok := e.token(1)
	c.post("/reset", url.Values{"csrf": {c.csrf()}, "t": {tok}, "password": {"correct horse battery"}, "password2": {"correct horse battery"}})
	if e.uni.searches != 2 {
		t.Fatalf("searches %d, want 2 (fresh recheck)", e.uni.searches)
	}
}

func TestAllowedRoles(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.AllowedRoles = []string{"site admin"} })
	c := e.client()
	c.request("alice") // custom role, but not on the list
	c.request("named")
	e.srv.Wait()
	ms := e.smtp.all()
	if len(ms) != 1 || ms[0].To != "<na@example.org>" {
		t.Fatalf("mails: %v", ms)
	}
}

func TestOnlyExplicitLocalAccountsAndNoAmbiguity(t *testing.T) {
	e := newEnv(t, nil)
	c := e.client()
	c.request("nolocal")
	c.request("dup")
	e.srv.Wait()
	if len(e.smtp.all()) != 0 {
		t.Fatal("mail for non-local or ambiguous user")
	}
}

func TestDrain(t *testing.T) {
	e := newEnv(t, nil)
	e.client().request("alice")
	e.srv.Drain(5 * time.Second)
	if len(e.smtp.all()) != 1 {
		t.Fatal("job lost on drain")
	}
	e.srv.startJob("alice") // after drain: dropped, no panic
}

func TestValidAddr(t *testing.T) {
	for a, ok := range map[string]bool{"a@example.org": true, "a b@example.org": false, "a\tb@example.org": false, "a@example.org\x7f": false, "a\u0085@example.org": true, "<a@example.org>": false, "x@y": false} {
		if validAddr(a) != ok {
			t.Errorf("%q: want %v", a, ok)
		}
	}
}

func TestLogo(t *testing.T) {
	svg := []byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><circle cx="5" cy="5" r="5"/></svg>`)
	e := newEnv(t, func(c *Config) { c.Logo, c.LogoType = svg, "image/svg+xml" })
	code, _, h := e.client().get("/logo")
	if code != 200 || h.Get("Content-Type") != "image/svg+xml" || h.Get("X-Content-Type-Options") != "nosniff" ||
		!strings.Contains(h.Get("Cache-Control"), "max-age") || !strings.Contains(h.Get("Content-Security-Policy"), "default-src 'none'") {
		t.Errorf("logo: %d %v", code, h)
	}
	if _, body, _ := e.client().get("/"); !strings.Contains(body, `<img src="/logo"`) {
		t.Error("navbar logo missing")
	}
	e = newEnv(t, nil)
	if code, _, _ := e.client().get("/logo"); code != 404 {
		t.Errorf("no logo: %d", code)
	}
	if _, body, _ := e.client().get("/"); strings.Contains(body, "/logo") {
		t.Error("navbar logo present without LOGO_FILE")
	}
}

func TestLoadLogo(t *testing.T) {
	dir := t.TempDir()
	w := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	png := append([]byte("\x89PNG\r\n\x1a\n"), make([]byte, 16)...)
	webp := append([]byte("RIFF\x00\x00\x00\x00WEBPVP8 "), make([]byte, 16)...)
	for name, tc := range map[string]struct {
		data []byte
		typ  string
	}{"a.svg": {[]byte("\n <svg/>"), "image/svg+xml"}, "b.svg": {[]byte("<?xml version=\"1.0\"?><svg/>"), "image/svg+xml"},
		"c.png": {png, "image/png"}, "d.webp": {webp, "image/webp"}, "e.txt": {[]byte("hello"), ""},
		"f.html": {[]byte("<html><script>x</script>"), ""}, "g.big": {append([]byte("<svg>"), make([]byte, maxLogo)...), ""}} {
		_, typ, err := loadLogo(w(name, tc.data))
		if (err == nil) != (tc.typ != "") || typ != tc.typ {
			t.Errorf("%s: type %q err %v", name, typ, err)
		}
	}
	if _, _, err := loadLogo(filepath.Join(dir, "missing")); err == nil {
		t.Error("missing file accepted")
	}
}
