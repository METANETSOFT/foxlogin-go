package core

import (
	"context"
	"sync"
)

// SessionStorage is where the client keeps the session (refresh token and user) between runs.
// Implementations must be safe for concurrent use.
type SessionStorage interface {
	Get(ctx context.Context, key string) (value string, ok bool, err error)
	Set(ctx context.Context, key, value string) error
	Remove(ctx context.Context, key string) error
}

// NewMemoryStorage returns a SessionStorage that keeps the session in memory only: it is lost
// when the process exits. This is the default, and the right choice unless the platform offers
// durable secure storage (Keychain, Android Keystore, ...).
func NewMemoryStorage() SessionStorage {
	return &memoryStorage{data: map[string]string{}}
}

type memoryStorage struct {
	mu   sync.Mutex
	data map[string]string
}

func (m *memoryStorage) Get(_ context.Context, key string) (string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.data[key]
	return v, ok, nil
}

func (m *memoryStorage) Set(_ context.Context, key, value string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.data[key] = value
	return nil
}

func (m *memoryStorage) Remove(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.data, key)
	return nil
}
