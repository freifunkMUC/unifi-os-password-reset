package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func setEnv(t *testing.T, kv map[string]string) {
	for _, k := range []string{"UNIFI_URL", "UNIFI_USERNAME", "UNIFI_PASSWORD", "UNIFI_PASSWORD_FILE", "SMTP_HOST", "SMTP_FROM", "PUBLIC_URL", "SMTP_PASSWORD_FILE", "SMTP_MODE", "TOKEN_TTL", "LANG", "TRUSTED_PROXIES"} {
		t.Setenv(k, "")
	}
	for k, v := range kv {
		t.Setenv(k, v)
	}
}

func TestConfigFromEnvAndFiles(t *testing.T) {
	d := t.TempDir()
	pf := filepath.Join(d, "pw")
	_ = os.WriteFile(pf, []byte("s3cret\n"), 0o600)
	setEnv(t, map[string]string{"UNIFI_URL": "https://unifi.example/", "UNIFI_USERNAME": "svc", "UNIFI_PASSWORD_FILE": pf,
		"SMTP_HOST": "mail.example", "SMTP_FROM": "a@example.org", "PUBLIC_URL": "https://r.example", "SMTP_PASSWORD_FILE": pf,
		"TOKEN_TTL": "5m", "LANG": "en_US.UTF-8", "TRUSTED_PROXIES": "10.0.0.0/8,192.0.2.1"})
	c, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if c.UnifiPass != "s3cret" || c.SMTPPass != "s3cret" || c.UnifiURL != "https://unifi.example" || c.TokenTTL.Minutes() != 5 ||
		c.Lang != "en" || c.SMTPMode != "tls" || c.SMTPPort != 465 || len(c.TrustedProxies) != 2 {
		t.Fatalf("%+v", c)
	}
}

func TestConfigRejects(t *testing.T) {
	base := map[string]string{"UNIFI_URL": "https://unifi.example", "UNIFI_USERNAME": "svc", "UNIFI_PASSWORD": "x",
		"SMTP_HOST": "mail.example", "SMTP_FROM": "a@example.org", "PUBLIC_URL": "https://r.example"}
	for name, mod := range map[string]map[string]string{
		"plain smtp to remote host": {"SMTP_MODE": "plain"},
		"http public url":           {"PUBLIC_URL": "http://r.example"},
		"http unifi url":            {"UNIFI_URL": "http://unifi.example"},
		"bad ttl":                   {"TOKEN_TTL": "soon"},
		"huge ttl":                  {"TOKEN_TTL": "48h"},
		"bad proxy":                 {"TRUSTED_PROXIES": "nonsense"},
		"missing password":          {"UNIFI_PASSWORD": ""},
	} {
		kv := map[string]string{}
		for k, v := range base {
			kv[k] = v
		}
		for k, v := range mod {
			kv[k] = v
		}
		setEnv(t, kv)
		if _, err := loadConfig(); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "x") && false {
			t.Log(err)
		}
	}
}
