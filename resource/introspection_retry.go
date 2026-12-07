package resource

import (
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const maxIntrospectionBackoff = time.Minute

type introspectionBackoffs struct {
	mu sync.Mutex
	// Deadlines retain their monotonic clock readings across wall-clock changes.
	deadlines map[string]time.Time
	// nextCleanup never falls after the earliest deadline. An extension may
	// leave an earlier cleanup scheduled until it runs.
	nextCleanup time.Time
}

func (r *introspectionBackoffs) active(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.removeExpired(time.Now())
	_, ok := r.deadlines[id]
	return ok
}

func (r *introspectionBackoffs) observe(id, value string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	r.removeExpired(now)
	delay := introspectionRetryDelay(value, now)
	if delay <= 0 {
		return
	}
	deadline := now.Add(delay)
	if r.deadlines[id].Before(deadline) {
		r.deadlines[id] = deadline
		if r.nextCleanup.IsZero() || deadline.Before(r.nextCleanup) {
			r.nextCleanup = deadline
		}
	}
}

// removeExpired runs with mu held and also retires clients that never return.
func (r *introspectionBackoffs) removeExpired(now time.Time) {
	if r.nextCleanup.IsZero() || now.Before(r.nextCleanup) {
		return
	}
	r.nextCleanup = time.Time{}
	for id, deadline := range r.deadlines {
		if !now.Before(deadline) {
			delete(r.deadlines, id)
		} else if r.nextCleanup.IsZero() || deadline.Before(r.nextCleanup) {
			r.nextCleanup = deadline
		}
	}
}

func introspectionRetryDelay(value string, now time.Time) time.Duration {
	value = strings.Trim(value, " \t")
	if value == "" {
		return 0
	}
	if strings.IndexFunc(value, func(r rune) bool { return r < '0' || r > '9' }) < 0 {
		seconds, err := strconv.ParseUint(value, 10, 64)
		if err != nil || seconds > uint64(maxIntrospectionBackoff/time.Second) {
			return maxIntrospectionBackoff
		}
		return time.Duration(seconds) * time.Second
	}
	if date, err := http.ParseTime(value); err == nil {
		return min(date.Sub(now), maxIntrospectionBackoff)
	}
	return 0
}
