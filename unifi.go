package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// User is a UniFi OS user as far as this app needs it.
type User struct {
	ID       string
	Username string
	Email    string
	// Eligible is false for owner, super admins, system roles and unclear cases.
	Eligible bool
}

// Unifi is a small client for the undocumented UniFi OS users API. Endpoints, CSRF header and
// bodies follow what the UniFi OS web UI itself sends (OS 5.1).
type Unifi struct {
	base, user, pass string
	allowed          []string
	log              *slog.Logger
	hc               *http.Client

	loginMu sync.Mutex // serializes logins
	mu      sync.Mutex // guards csrf and selfID
	csrf    string
	selfID  string

	cmu    sync.Mutex // guards the user list cache
	cache  []any
	cached time.Time
}

const (
	userCacheTTL = 60 * time.Second
	pageSize     = 999
	maxPages     = 10
)

var errUnauthorized = errors.New("unifi: unauthorized")

func NewUnifi(c *Config) (*Unifi, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if c.UnifiCAFile != "" {
		pem, err := os.ReadFile(c.UnifiCAFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("UNIFI_CA_FILE: no certificate found")
		}
		tc.RootCAs = pool
	}
	if c.UnifiInsecure {
		tc.InsecureSkipVerify = true
	}
	jar, _ := cookiejar.New(nil)
	tr := &http.Transport{TLSClientConfig: tc, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 20 * time.Second,
		MaxIdleConns: 2, IdleConnTimeout: 60 * time.Second}
	return &Unifi{base: c.UnifiURL, user: c.UnifiUser, pass: c.UnifiPass, allowed: c.AllowedRoles, log: slog.Default(),
		hc: &http.Client{Jar: jar, Transport: tr, Timeout: 30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (u *Unifi) rawDo(ctx context.Context, method, path string, body any) (int, []byte, http.Header, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.base+path, rd)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	u.mu.Lock()
	if u.csrf != "" {
		req.Header.Set("x-csrf-token", u.csrf)
	}
	u.mu.Unlock()
	resp, err := u.hc.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return 0, nil, nil, err
	}
	u.mu.Lock()
	for _, h := range []string{"x-updated-csrf-token", "x-csrf-token"} {
		if v := resp.Header.Get(h); v != "" {
			u.csrf = v
		}
	}
	u.mu.Unlock()
	return resp.StatusCode, b, resp.Header, nil
}

// apiCheck mirrors the scripts: an object with "error" or a "code" other than 1 is a failure.
func apiCheck(b []byte) (map[string]any, error) {
	if len(bytes.TrimSpace(b)) == 0 {
		return map[string]any{}, nil
	}
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, errors.New("unifi: bad JSON")
	}
	m, ok := v.(map[string]any)
	if !ok {
		return map[string]any{"data": v}, nil
	}
	if _, bad := m["error"]; bad {
		return nil, errors.New("unifi: API error")
	}
	if c, ok := m["code"]; ok {
		if f, isNum := c.(float64); !isNum || f != 1 {
			return nil, fmt.Errorf("unifi: API code %v", c)
		}
	}
	return m, nil
}

func (u *Unifi) login(ctx context.Context) error {
	u.mu.Lock()
	u.csrf = ""
	u.mu.Unlock()
	st, _, _, err := u.rawDo(ctx, "POST", "/api/auth/login", map[string]any{"username": u.user, "password": u.pass, "rememberMe": false})
	if err != nil {
		return err
	}
	if st != 200 {
		return fmt.Errorf("unifi: login failed (HTTP %d)", st)
	}
	u.mu.Lock()
	have := u.csrf != ""
	u.mu.Unlock()
	if !have {
		return errors.New("unifi: login returned no x-csrf-token")
	}
	st, b, _, err := u.rawDo(ctx, "GET", "/proxy/users/api/v2/user/self", nil)
	if err != nil {
		return err
	}
	if st != 200 {
		return fmt.Errorf("unifi: user/self HTTP %d", st)
	}
	m, err := apiCheck(b)
	if err != nil {
		return err
	}
	d := dataOf(m)
	id, _ := d["unique_id"].(string)
	if id == "" {
		return errors.New("unifi: user/self without unique_id")
	}
	u.mu.Lock()
	u.selfID = id
	u.mu.Unlock()
	return nil
}

// ensureSession logs in unless another caller already replaced the stale CSRF token meanwhile.
func (u *Unifi) ensureSession(ctx context.Context, stale string) (string, error) {
	u.loginMu.Lock()
	defer u.loginMu.Unlock()
	u.mu.Lock()
	cur := u.csrf
	u.mu.Unlock()
	if cur != "" && cur != stale {
		return cur, nil
	}
	if err := u.login(ctx); err != nil {
		return "", err
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.csrf, nil
}

// do sends an authenticated request and logs in again on 401 (or when never logged in).
func (u *Unifi) do(ctx context.Context, method, path string, body any) (map[string]any, error) {
	u.mu.Lock()
	cur := u.csrf
	u.mu.Unlock()
	for attempt := 0; attempt < 3; attempt++ {
		if cur == "" || attempt > 0 {
			var err error
			if cur, err = u.ensureSession(ctx, cur); err != nil {
				return nil, err
			}
		}
		st, b, _, err := u.rawDo(ctx, method, path, body)
		if err != nil {
			return nil, err
		}
		if st == 401 {
			continue
		}
		if st < 200 || st > 299 {
			return nil, fmt.Errorf("unifi: %s HTTP %d", method, st)
		}
		return apiCheck(b)
	}
	return nil, errUnauthorized
}

func dataOf(m map[string]any) map[string]any {
	if d, ok := m["data"].(map[string]any); ok {
		return d
	}
	return m
}

// users returns the user list (all pages), cached for a minute unless fresh is set.
func (u *Unifi) users(ctx context.Context, fresh bool) ([]any, error) {
	u.cmu.Lock()
	defer u.cmu.Unlock()
	if !fresh && u.cache != nil && time.Since(u.cached) < userCacheTTL {
		return u.cache, nil
	}
	var all []any
	seen := map[string]bool{}
	for page := 1; page <= maxPages; page++ {
		m, err := u.do(ctx, "GET", fmt.Sprintf("/proxy/users/api/v2/users/search?page_num=%d&page_size=%d", page, pageSize), nil)
		if err != nil {
			return nil, err
		}
		var list []any
		switch d := m["data"].(type) {
		case []any:
			list = d
		case map[string]any:
			if l, ok := d["users"].([]any); ok {
				list = l
			} else if l, ok := d["data"].([]any); ok {
				list = l
			}
		}
		added := 0
		for _, e := range list {
			if o, ok := e.(map[string]any); ok {
				if id := str(o, "unique_id"); id == "" || !seen[id] {
					seen[id] = true
					added++
					all = append(all, e)
				}
			}
		}
		if len(list) < pageSize || added == 0 {
			break
		}
		if page == maxPages {
			u.log.Warn("unifi", "event", "user_list_truncated", "pages", maxPages)
		}
	}
	u.cache, u.cached = all, time.Now()
	return all, nil
}

// FindUser looks a user up by username (case-insensitive) and decides eligibility. Several
// case-insensitive matches are ambiguous: the result is found but not eligible.
func (u *Unifi) FindUser(ctx context.Context, username string, fresh bool) (*User, error) {
	list, err := u.users(ctx, fresh)
	if err != nil {
		return nil, err
	}
	u.mu.Lock()
	self := u.selfID
	u.mu.Unlock()
	var found *User
	for _, e := range list {
		o, ok := e.(map[string]any)
		if !ok {
			continue
		}
		name, _ := o["username"].(string)
		if name == "" || !strings.EqualFold(name, username) {
			continue
		}
		if found != nil {
			found.Eligible = false
			return found, nil
		}
		found = userFrom(o, self, u.user, u.allowed)
	}
	return found, nil
}

func str(o map[string]any, k string) string { s, _ := o[k].(string); return strings.TrimSpace(s) }

// userFrom maps an API object to a User. The fields marking owner/super admin are not documented, so
// the rule is conservative: only users with a role list made of custom roles are eligible.
func userFrom(o map[string]any, selfID, svcName string, allowed []string) *User {
	u := &User{ID: str(o, "unique_id"), Username: str(o, "username")}
	u.Email = str(o, "email")
	if u.Email == "" {
		u.Email = str(o, "user_email")
	}
	u.Eligible = u.ID != "" && u.ID != selfID && !strings.EqualFold(u.Username, svcName) && validAddr(u.Email)
	for _, f := range []string{"is_owner", "is_super_admin", "super_admin", "owner"} {
		if b, _ := o[f].(bool); b {
			u.Eligible = false
		}
	}
	// Fail closed on undocumented flags: any true boolean whose key hints at owner/admin rights.
	for k, v := range o {
		if b, _ := v.(bool); b {
			lk := strings.ToLower(k)
			if strings.Contains(lk, "owner") || strings.Contains(lk, "admin") || strings.Contains(lk, "super") {
				u.Eligible = false
			}
		}
	}
	// Only an explicit only_local_account=true counts as a local account (fail closed otherwise).
	if b, _ := o["only_local_account"].(bool); !b {
		u.Eligible = false
	}
	if !rolesOK(o, allowed) {
		u.Eligible = false
	}
	return u
}

// rolesOK accepts only users whose role list is present and consists of custom roles
// (system_key/key "custom_*"), or, if ALLOWED_ROLES is set, only of those roles. System roles
// (owner, super admin, viewer ...) and a missing or unreadable role list are refused.
func rolesOK(o map[string]any, allowed []string) bool {
	var items []any
	switch r := o["roles"].(type) {
	case []any:
		items = r
	}
	if r, ok := o["role"].(map[string]any); ok {
		items = append(items, r)
	}
	if len(items) == 0 {
		return false
	}
	for _, it := range items {
		r, ok := it.(map[string]any)
		if !ok {
			return false
		}
		k := str(r, "system_key")
		if k == "" {
			k = str(r, "key")
		}
		if len(allowed) > 0 {
			if !roleAllowed(r, allowed) {
				return false
			}
		} else if !strings.HasPrefix(k, "custom_") {
			return false
		}
	}
	return true
}

// roleAllowed matches a role's key, system key or name against ALLOWED_ROLES (lower case).
func roleAllowed(r map[string]any, allowed []string) bool {
	for _, f := range []string{"system_key", "key", "name"} {
		v := strings.ToLower(str(r, f))
		for _, a := range allowed {
			if v != "" && v == a {
				return true
			}
		}
	}
	return false
}

func validAddr(a string) bool {
	if a == "" || len(a) > 254 || strings.ContainsAny(a, "<>,;\"") {
		return false
	}
	for _, r := range a {
		if r < 0x21 || r == 0x7f {
			return false
		}
	}
	at := strings.LastIndex(a, "@")
	return at > 0 && at < len(a)-3 && strings.Contains(a[at:], ".")
}

// SetPassword sets a new local password. The body is the one the admin script sends.
func (u *Unifi) SetPassword(ctx context.Context, id, username, password string) error {
	if id == "" || strings.ContainsAny(id, "/?#") || url.PathEscape(id) != id {
		return errors.New("bad user id")
	}
	_, err := u.do(ctx, "PUT", "/proxy/users/api/v2/user/"+id, map[string]any{"username": username, "password": password, "only_local_account": true})
	return err
}
