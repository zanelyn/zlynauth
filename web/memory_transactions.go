package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"sync"
	"time"
)

const maxClientPending = 4096

type memoryTransaction struct {
	payload     []byte
	bindingHash [sha256.Size]byte
	expires     time.Time
}

type memoryTransactions struct {
	mu        sync.Mutex
	pending   map[[sha256.Size]byte]memoryTransaction
	nextSweep time.Time
	timer     *time.Timer
}

var _ TransactionStore = (*memoryTransactions)(nil)

func (s *memoryTransactions) Save(ctx context.Context, key TransactionKey, payload []byte, expiresAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	now := time.Now()
	if s.timer != nil && !now.Before(s.nextSweep) {
		s.sweepLocked(now)
	}
	if len(s.pending) >= maxClientPending {
		return ErrTransactionStoreUnavailable
	}
	previous := s.pending[key.State]
	s.pending[key.State] = memoryTransaction{payload: bytes.Clone(payload), bindingHash: key.Binding, expires: expiresAt}
	switch {
	case !now.Before(expiresAt):
		s.sweepLocked(now)
	case s.timer == nil || expiresAt.Before(s.nextSweep):
		s.scheduleLocked(expiresAt)
	case previous.expires.Equal(s.nextSweep) && expiresAt.After(s.nextSweep):
		s.sweepLocked(now)
	}
	return nil
}

func (s *memoryTransactions) Consume(ctx context.Context, key TransactionKey, now time.Time) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	entry, ok := s.pending[key.State]
	if !ok || now.Before(entry.expires) && subtle.ConstantTimeCompare(entry.bindingHash[:], key.Binding[:]) != 1 {
		return nil, ErrInvalidCallback
	}
	delete(s.pending, key.State)
	if len(s.pending) == 0 {
		s.scheduleLocked(time.Time{})
	}
	if !now.Before(entry.expires) {
		return nil, ErrInvalidCallback
	}
	return entry.payload, nil
}

func (s *memoryTransactions) sweepLocked(now time.Time) {
	var next time.Time
	for state, entry := range s.pending {
		if !now.Before(entry.expires) {
			delete(s.pending, state)
		} else if next.IsZero() || entry.expires.Before(next) {
			next = entry.expires
		}
	}
	s.scheduleLocked(next)
}

func (s *memoryTransactions) scheduleLocked(next time.Time) {
	s.nextSweep = next
	if next.IsZero() {
		if s.timer != nil {
			s.timer.Stop()
			s.timer = nil
		}
		return
	}
	if s.timer != nil {
		s.timer.Reset(time.Until(next))
		return
	}
	s.timer = time.AfterFunc(time.Until(next), func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.sweepLocked(time.Now())
	})
}
