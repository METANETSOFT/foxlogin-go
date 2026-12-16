package foxlogin

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// The RFC 9964 example: the SDK's ML-DSA-44 check accepts the published signature and refuses
// it once a byte of the signed text or of the signature changes.
func TestRFC9964VectorVerifiesWithTheSDKCheck(t *testing.T) {
	raw, err := os.ReadFile("testdata/rfc9964-ml-dsa-44.json")
	if err != nil {
		t.Fatal(err)
	}
	var fx struct {
		JWK struct {
			Pub string `json:"pub"`
		} `json:"jwk"`
		JWS string `json:"jws"`
	}
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	pub, err := base64.RawURLEncoding.DecodeString(fx.JWK.Pub)
	if err != nil || len(pub) != 1312 {
		t.Fatalf("public key: %d bytes, err %v", len(pub), err)
	}
	parts := strings.Split(fx.JWS, ".")
	if len(parts) != 3 {
		t.Fatalf("jws has %d parts", len(parts))
	}
	if e := verifyMLDSA44(pub, parts); e != nil {
		t.Fatalf("RFC 9964 vector refused: %v", e)
	}

	tamperedPayload := []string{parts[0], parts[1][:len(parts[1])-2] + "AA", parts[2]}
	if e := verifyMLDSA44(pub, tamperedPayload); e == nil || e.Code != "invalid_token" {
		t.Fatalf("tampered payload: %v", e)
	}
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	sig[10] ^= 0x01
	tamperedSig := []string{parts[0], parts[1], base64.RawURLEncoding.EncodeToString(sig)}
	if e := verifyMLDSA44(pub, tamperedSig); e == nil || e.Code != "invalid_token" {
		t.Fatalf("tampered signature: %v", e)
	}
	if e := verifyMLDSA44(pub, []string{parts[0], parts[1], base64.RawURLEncoding.EncodeToString(sig[:100])}); e == nil {
		t.Fatal("short signature accepted")
	}
	if e := verifyMLDSA44(pub[:100], parts); e == nil {
		t.Fatal("short public key accepted")
	}
}
