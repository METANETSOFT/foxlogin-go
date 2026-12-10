package foxlogin

import "time"

// AgeJWKSCache makes the cached key set look fetched d earlier (tests of the refetch cooldown).
func AgeJWKSCache(j *JWKSKeySource, d time.Duration) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.fetched = j.fetched.Add(-d)
}
