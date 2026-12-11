package main

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/smtp"
	"strconv"
	"strings"
	"time"
)

// Sender sends one plain-text mail.
type Sender interface {
	Send(to, subject, body string) error
}

type SMTPSender struct{ c *Config }

func NewSMTPSender(c *Config) *SMTPSender { return &SMTPSender{c: c} }

func (s *SMTPSender) Send(to, subject, body string) error {
	c := s.c
	if !validAddr(to) || !validAddr(c.SMTPFrom) {
		return errors.New("mail: bad address")
	}
	addr := net.JoinHostPort(c.SMTPHost, strconv.Itoa(c.SMTPPort))
	d := net.Dialer{Timeout: 15 * time.Second}
	conn, err := d.Dial("tcp", addr)
	if err != nil {
		return err
	}
	deadline := time.Now().Add(60 * time.Second)
	if err := conn.SetDeadline(deadline); err != nil {
		_ = conn.Close()
		return err
	}
	tc := &tls.Config{ServerName: c.SMTPHost, MinVersion: tls.VersionTLS12}
	if c.SMTPMode == "tls" {
		conn = tls.Client(conn, tc)
	}
	cl, err := smtp.NewClient(conn, c.SMTPHost)
	if err != nil {
		_ = conn.Close()
		return err
	}
	defer func() { _ = cl.Close() }()
	if c.SMTPMode == "starttls" {
		if err := cl.StartTLS(tc); err != nil {
			return err
		}
	}
	if c.SMTPUser != "" {
		if err := cl.Auth(smtp.PlainAuth("", c.SMTPUser, c.SMTPPass, c.SMTPHost)); err != nil {
			return err
		}
	}
	if err := cl.Mail(c.SMTPFrom); err != nil {
		return err
	}
	if err := cl.Rcpt(to); err != nil {
		return err
	}
	w, err := cl.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write([]byte(s.compose(to, subject, body))); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return cl.Quit()
}

func (s *SMTPSender) compose(to, subject, body string) string {
	var id [12]byte
	_, _ = rand.Read(id[:])
	dom := "localhost"
	if i := strings.LastIndex(s.c.SMTPFrom, "@"); i >= 0 {
		dom = s.c.SMTPFrom[i+1:]
	}
	var qp strings.Builder
	w := quotedprintable.NewWriter(&qp)
	_, _ = w.Write([]byte(strings.ReplaceAll(body, "\r\n", "\n"))) // writes to a Builder cannot fail
	_ = w.Close()
	h := []string{
		"From: " + mime.QEncoding.Encode("utf-8", s.c.SMTPFromName) + " <" + s.c.SMTPFrom + ">",
		"To: <" + to + ">",
		"Subject: " + mime.QEncoding.Encode("utf-8", subject),
		"Date: " + time.Now().Format(time.RFC1123Z),
		"Message-ID: <" + hex.EncodeToString(id[:]) + "@" + dom + ">",
		"MIME-Version: 1.0",
		"Content-Type: text/plain; charset=utf-8",
		"Content-Transfer-Encoding: quoted-printable",
		"Auto-Submitted: auto-generated",
	}
	return strings.Join(h, "\r\n") + "\r\n\r\n" + strings.ReplaceAll(qp.String(), "\r\n", "\n") + "\r\n"
}
