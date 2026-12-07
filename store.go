package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"sync"
	"time"
)

type tokenEntry struct {
	UserID   string
	Username string
	Expires  time.Time
}

// TokenStore keeps only SHA-256 hashes of the tokens, in memory. One active token per user.
type TokenStore struct {
	mu     sync.Mutex
	ttl    time.Duration
	now    func() time.Time
	byHash map[[32]byte]tokenEntry
	byUser map[string][32]byte
}

func NewTokenStore(ttl time.Duration) *TokenStore {
	return &TokenStore{ttl: ttl, now: time.Now, byHash: map[[32]byte]tokenEntry{}, byUser: map[string][32]byte{}}
}

func userKey(name string) string { return strings.ToLower(name) }

// Issue creates a token and voids any earlier one of the same user.
func (s *TokenStore) Issue(userID, username string) (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	tok := base64.RawURLEncoding.EncodeToString(raw[:])
	h := sha256.Sum256([]byte(tok))
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gcLocked()
	k := userKey(username)
	if old, ok := s.byUser[k]; ok {
		delete(s.byHash, old)
	}
	s.byHash[h] = tokenEntry{UserID: userID, Username: username, Expires: s.now().Add(s.ttl)}
	s.byUser[k] = h
	return tok, nil
}

func (s *TokenStore) gcLocked() {
	n := s.now()
	for h, e := range s.byHash {
		if !n.Before(e.Expires) {
			delete(s.byHash, h)
			if s.byUser[userKey(e.Username)] == h {
				delete(s.byUser, userKey(e.Username))
			}
		}
	}
}

// Peek validates without consuming (for showing the form).
func (s *TokenStore) Peek(tok string) (tokenEntry, bool) {
	h := sha256.Sum256([]byte(tok))
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.byHash[h]
	if !ok || !s.now().Before(e.Expires) {
		return tokenEntry{}, false
	}
	return e, true
}

// Take consumes the token (single use).
func (s *TokenStore) Take(tok string) (tokenEntry, bool) {
	h := sha256.Sum256([]byte(tok))
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.byHash[h]
	if !ok {
		return tokenEntry{}, false
	}
	delete(s.byHash, h)
	if s.byUser[userKey(e.Username)] == h {
		delete(s.byUser, userKey(e.Username))
	}
	if !s.now().Before(e.Expires) {
		return tokenEntry{}, false
	}
	return e, true
}

// Restore puts a taken token back after a failed attempt, unless a newer one was issued meanwhile.
func (s *TokenStore) Restore(tok string, e tokenEntry) {
	h := sha256.Sum256([]byte(tok))
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.byUser[userKey(e.Username)]; ok || !s.now().Before(e.Expires) {
		return
	}
	s.byHash[h] = e
	s.byUser[userKey(e.Username)] = h
}

// Len is the number of live tokens (for tests and logs).
func (s *TokenStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gcLocked()
	return len(s.byHash)
}
