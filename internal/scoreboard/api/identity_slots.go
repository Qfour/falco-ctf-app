package api

import "sync"

// identitySlots lets each key hold at most one slot at a time (app#341: one detect
// grade in flight per proven identity). The key is ratelimit.IdentityKeyed's — the
// trimmed, lower-cased X-Auth-Request-Email — the same one detectMW's bucket uses.
//
// acquire never blocks: a held key is refused, not queued, like the global in-flight
// cap. The map holds only keys with a running grade, so it cannot grow past the
// number of concurrent grades (which the global cap bounds); release deletes the key.
type identitySlots struct {
	mu   sync.Mutex          // guards held
	held map[string]struct{} // keys with a grade running
}

func newIdentitySlots() *identitySlots {
	return &identitySlots{held: map[string]struct{}{}}
}

// acquire takes key's slot. ok=false means key already holds one (nothing taken,
// release is nil). Otherwise release frees the slot; it is idempotent, so a
// `defer release()` is safe on every path.
func (s *identitySlots) acquire(key string) (release func(), ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, busy := s.held[key]; busy {
		return nil, false
	}
	s.held[key] = struct{}{}
	var once sync.Once
	return func() {
		once.Do(func() {
			s.mu.Lock()
			delete(s.held, key)
			s.mu.Unlock()
		})
	}, true
}

// size is the number of keys holding a slot (tests).
func (s *identitySlots) size() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.held)
}
