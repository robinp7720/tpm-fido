// Package authstate persists discoverable credential metadata and signature counters.
// Private key material remains wrapped by the signing backend.
package authstate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

type User struct {
	ID          []byte `json:"id" cbor:"id"`
	Name        string `json:"name,omitempty" cbor:"name,omitempty"`
	DisplayName string `json:"displayName,omitempty" cbor:"displayName,omitempty"`
}
type Credential struct {
	ID   []byte `json:"id"`
	RPID string `json:"rpId"`
	User User   `json:"user"`
}
type snapshot struct {
	Version     int          `json:"version"`
	Counter     uint32       `json:"counter"`
	Credentials []Credential `json:"credentials"`
}
type Store struct {
	mu   sync.Mutex
	path string
	lock *os.File
	data snapshot
}

// Open uses an exclusive process lock. An empty directory creates ephemeral state.
func Open(dir string) (*Store, error) {
	s := &Store{data: snapshot{Version: 1}}
	if dir == "" {
		return s, nil
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("state directory must be a private directory (0700): %s", dir)
	}
	s.path = filepath.Join(dir, "credentials.json")
	s.lock, err = os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(s.lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		s.lock.Close()
		return nil, fmt.Errorf("state already in use: %w", err)
	}
	raw, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err == nil {
		err = json.Unmarshal(raw, &s.data)
	}
	if err == nil && s.data.Version != 1 {
		err = fmt.Errorf("unsupported credential state version %d", s.data.Version)
	}
	if err != nil {
		s.Close()
		return nil, fmt.Errorf("read credential state: %w", err)
	}
	return s, nil
}
func (s *Store) Close() error {
	if s.lock != nil {
		return s.lock.Close()
	}
	return nil
}
func (s *Store) save(next snapshot) error {
	if s.path == "" {
		s.data = next
		return nil
	}
	raw, err := json.Marshal(next)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(s.path), ".credentials-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(raw); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), s.path); err != nil {
		return err
	}
	// Once renamed, never reuse a counter even if syncing the directory fails.
	s.data = next
	d, err := os.Open(filepath.Dir(s.path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
func (s *Store) NextCounter() (uint32, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.data
	// Start above counters emitted by older releases, which used seconds since 2021.
	now := time.Now().Unix() - 1609459200
	if now > int64(next.Counter) && now < math.MaxUint32 {
		next.Counter = uint32(now)
	}
	if next.Counter == math.MaxUint32 {
		return 0, errors.New("signature counter exhausted")
	}
	next.Counter++
	if err := s.save(next); err != nil {
		return 0, err
	}
	return next.Counter, nil
}
func (s *Store) Put(c Credential) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.data
	next.Credentials = make([]Credential, 0, len(s.data.Credentials)+1)
	for _, old := range s.data.Credentials {
		if old.RPID != c.RPID || !bytes.Equal(old.User.ID, c.User.ID) {
			next.Credentials = append(next.Credentials, old)
		}
	}
	if len(next.Credentials) >= 1000 {
		return errors.New("resident credential storage is full")
	}
	next.Credentials = append(next.Credentials, c)
	return s.save(next)
}
func (s *Store) Find(rp string) []Credential {
	s.mu.Lock()
	defer s.mu.Unlock()
	var found []Credential
	for i := len(s.data.Credentials) - 1; i >= 0; i-- {
		if s.data.Credentials[i].RPID == rp {
			found = append(found, s.data.Credentials[i])
		}
	}
	return found
}
