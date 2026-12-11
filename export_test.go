package foxlogin

import (
	"net/http"
	"time"
)

// AgeJWKSCache makes the cached key set look fetched d earlier (tests of the refetch cooldown).
func AgeJWKSCache(j *JWKSKeySource, d time.Duration) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.fetched = j.fetched.Add(-d)
}

// SetDiscoveryClock replaces the clock of a client's discovery document cache (tests of
// max-age and revalidation). x is a *Client or an *AdminClient.
func SetDiscoveryClock(x any, now func() time.Time) {
	discoveryOf(x).now = now
}

// WaitDiscovery waits for a background revalidation of the discovery document.
func WaitDiscovery(x any) {
	discoveryOf(x).wait()
}

func discoveryOf(x any) *discovery {
	switch v := x.(type) {
	case *Client:
		return v.discovery
	case *AdminClient:
		return v.discovery
	}
	panic("not a client")
}

// AgeSharedDiscovery makes VerifyToken's copy of the discovery document (for this HTTP client
// and address) look read d earlier.
func AgeSharedDiscovery(client *http.Client, discoveryURL string, d time.Duration) {
	s := sharedDiscovery(client, discoveryURL, nil)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.copy != nil {
		next := *s.copy
		next.FetchedAt = next.FetchedAt.Add(-d)
		s.copy = &next
	}
}
