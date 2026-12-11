package main

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds all settings; they come from environment variables only.
type Config struct {
	UnifiURL      string
	UnifiUser     string
	UnifiPass     string
	UnifiCAFile   string
	UnifiInsecure bool
	AllowedRoles  []string // role keys or names; empty: any custom role

	SMTPHost     string
	SMTPPort     int
	SMTPMode     string // tls, starttls, plain (loopback only, for tests)
	SMTPUser     string
	SMTPPass     string
	SMTPFrom     string
	SMTPFromName string

	PublicURL      string
	Listen         string
	Lang           string
	SiteName       string
	TokenTTL       time.Duration
	TrustedProxies []netip.Prefix
	HSTS           bool
	LogoFile       string
	Logo           []byte // content of LogoFile, read once
	LogoType       string
	MinResponse    time.Duration

	RateIPMax   int
	RateUserMax int
	RateWindow  time.Duration
}

func getenv(k, def string) string {
	if v, ok := os.LookupEnv(k); ok && v != "" {
		return v
	}
	return def
}

// secret reads NAME or, preferably, the file named by NAME_FILE.
func secret(name string) (string, error) {
	if f := os.Getenv(name + "_FILE"); f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			return "", fmt.Errorf("%s_FILE: %w", name, err)
		}
		return strings.TrimRight(string(b), "\r\n"), nil
	}
	return os.Getenv(name), nil
}

func envInt(k string, def int) (int, error) {
	v := getenv(k, "")
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%s: invalid number", k)
	}
	return n, nil
}

func envDur(k string, def time.Duration) (time.Duration, error) {
	v := getenv(k, "")
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("%s: invalid duration", k)
	}
	return d, nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

func parseProxies(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		if pf, err := netip.ParsePrefix(p); err == nil {
			out = append(out, pf)
		} else if a, err := netip.ParseAddr(p); err == nil {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		} else {
			return nil, fmt.Errorf("TRUSTED_PROXIES: bad entry %q", p)
		}
	}
	return out, nil
}

const maxLogo = 512 << 10

// loadLogo reads an SVG, PNG or WebP file (at most 512 KiB) and returns it with its content type.
func loadLogo(path string) ([]byte, string, error) {
	if st, err := os.Stat(path); err == nil && st.Size() > maxLogo {
		return nil, "", errors.New("LOGO_FILE: larger than 512 KiB")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, "", fmt.Errorf("LOGO_FILE: %w", err)
	}
	if len(b) > maxLogo {
		return nil, "", errors.New("LOGO_FILE: larger than 512 KiB")
	}
	switch t := http.DetectContentType(b); t {
	case "image/png", "image/webp":
		return b, t, nil
	}
	if t := bytes.TrimSpace(bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))); bytes.HasPrefix(t, []byte("<svg")) || bytes.HasPrefix(t, []byte("<?xml")) {
		return b, "image/svg+xml", nil
	}
	return nil, "", errors.New("LOGO_FILE: not an SVG, PNG or WebP image")
}

func loadConfig() (*Config, error) {
	var c Config
	var err error
	var errs []error
	add := func(e error) {
		if e != nil {
			errs = append(errs, e)
		}
	}
	c.UnifiURL = strings.TrimRight(getenv("UNIFI_URL", ""), "/")
	c.UnifiUser = getenv("UNIFI_USERNAME", "")
	c.UnifiPass, err = secret("UNIFI_PASSWORD")
	add(err)
	c.UnifiCAFile = getenv("UNIFI_CA_FILE", "")
	c.UnifiInsecure = getenv("UNIFI_INSECURE_TLS", "") == "true"
	for _, r := range strings.Split(getenv("ALLOWED_ROLES", ""), ",") {
		if r = strings.TrimSpace(r); r != "" {
			c.AllowedRoles = append(c.AllowedRoles, strings.ToLower(r))
		}
	}
	c.SMTPHost = getenv("SMTP_HOST", "")
	c.SMTPPort, err = envInt("SMTP_PORT", 465)
	add(err)
	c.SMTPMode = getenv("SMTP_MODE", "tls")
	c.SMTPUser = getenv("SMTP_USERNAME", "")
	c.SMTPPass, err = secret("SMTP_PASSWORD")
	add(err)
	c.SMTPFrom = getenv("SMTP_FROM", "")
	c.SMTPFromName = getenv("SMTP_FROM_NAME", "Password reset")
	c.PublicURL = strings.TrimRight(getenv("PUBLIC_URL", ""), "/")
	c.SiteName = getenv("SITE_NAME", "Freifunk München")
	c.Listen = getenv("LISTEN", ":8080")
	// LANG is often set by the base image (e.g. C.UTF-8): anything but en* means de.
	c.Lang = "de"
	if strings.HasPrefix(strings.ToLower(os.Getenv("LANG")), "en") {
		c.Lang = "en"
	}
	c.TokenTTL, err = envDur("TOKEN_TTL", 15*time.Minute)
	add(err)
	c.MinResponse, err = envDur("MIN_RESPONSE_TIME", 800*time.Millisecond)
	add(err)
	c.RateWindow, err = envDur("RATE_WINDOW", 15*time.Minute)
	add(err)
	c.RateIPMax, err = envInt("RATE_IP_MAX", 20)
	add(err)
	c.RateUserMax, err = envInt("RATE_USER_MAX", 3)
	add(err)
	c.TrustedProxies, err = parseProxies(getenv("TRUSTED_PROXIES", ""))
	add(err)
	c.HSTS = getenv("HSTS", "") == "true"
	c.LogoFile = getenv("LOGO_FILE", "")
	if c.LogoFile != "" {
		c.Logo, c.LogoType, err = loadLogo(c.LogoFile)
		add(err)
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return &c, c.validate()
}

func (c *Config) validate() error {
	var errs []error
	req := func(name, v string) {
		if v == "" {
			errs = append(errs, fmt.Errorf("%s is required", name))
		}
	}
	req("UNIFI_URL", c.UnifiURL)
	req("UNIFI_USERNAME", c.UnifiUser)
	req("UNIFI_PASSWORD(_FILE)", c.UnifiPass)
	req("SMTP_HOST", c.SMTPHost)
	req("SMTP_FROM", c.SMTPFrom)
	req("PUBLIC_URL", c.PublicURL)
	if u, err := url.Parse(c.UnifiURL); err != nil || u.Host == "" || (u.Scheme != "https" && (u.Scheme != "http" || !isLoopback(u.Hostname()))) {
		errs = append(errs, errors.New("UNIFI_URL must be an https URL"))
	}
	if u, err := url.Parse(c.PublicURL); err != nil || u.Host == "" || (u.Scheme != "https" && (u.Scheme != "http" || !isLoopback(u.Hostname()))) {
		errs = append(errs, errors.New("PUBLIC_URL must be an https URL"))
	}
	switch c.SMTPMode {
	case "tls", "starttls":
	case "plain":
		if !isLoopback(c.SMTPHost) {
			errs = append(errs, errors.New("SMTP_MODE=plain is only allowed for a loopback SMTP_HOST"))
		}
	default:
		errs = append(errs, errors.New("SMTP_MODE must be tls or starttls"))
	}
	if c.TokenTTL <= 0 || c.TokenTTL > 24*time.Hour {
		errs = append(errs, errors.New("TOKEN_TTL must be between 1s and 24h"))
	}
	if c.RateIPMax < 1 || c.RateUserMax < 1 || c.RateWindow <= 0 {
		errs = append(errs, errors.New("rate limits must be positive"))
	}
	if c.SMTPPort < 1 || c.SMTPPort > 65535 {
		errs = append(errs, errors.New("SMTP_PORT out of range"))
	}
	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		errs = append(errs, errors.New("LISTEN must be host:port"))
	}
	return errors.Join(errs...)
}
