package foxlogin

import (
	"net/http"
	"time"

	"github.com/METANETSOFT/foxlogin-go/internal/core"
)

// verifyMLDSA44 is the server package's ML-DSA-44 check (mldsa_internal_test.go).
var verifyMLDSA44 = core.VerifyMLDSA44

// AgeJWKSCache makes the cached key set look fetched d earlier (tests of the refetch cooldown).
func AgeJWKSCache(j *JWKSKeySource, d time.Duration) {
	core.AgeJWKSCache(j, d)
}

// SetDiscoveryClock replaces the clock of a client's discovery document cache (tests of
// max-age and revalidation). x is a *Client or an *AdminClient.
func SetDiscoveryClock(x any, now func() time.Time) {
	discoveryOf(x).SetClock(now)
}

// WaitDiscovery waits for a background revalidation of the discovery document.
func WaitDiscovery(x any) {
	discoveryOf(x).Wait()
}

func discoveryOf(x any) *core.Discovery {
	if c, ok := x.(*Client); ok {
		return core.FrontendOf(c.FoxLoginFrontend).Discovery()
	}
	if d, ok := core.ServerDiscoveryOf(x); ok {
		return d
	}
	panic("not a client")
}

// AgeSharedDiscovery makes VerifyToken's copy of the discovery document (for this HTTP client
// and address) look read d earlier.
func AgeSharedDiscovery(client *http.Client, discoveryURL string, d time.Duration) {
	core.SharedDiscovery(client, discoveryURL, nil).Age(d)
}
