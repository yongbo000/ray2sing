package ray2sing_test

import (
	"strings"
	"testing"

	"github.com/hiddify/ray2sing/ray2sing"
)

// TestVlessRealityVision covers the only VLESS variant kept in this slim build:
// standard TCP + Reality with an XTLS-Vision flow.
func TestVlessRealityVision(t *testing.T) {
	url := "vless://409f106a-b2f2-4416-b186-5429c9979cd9@54.38.144.4:2053?encryption=none&flow=xtls-rprx-vision&fp=chrome&pbk=SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc&security=reality&sid=0123abcd&sni=discordapp.com&type=tcp#REALITY%20%7C%20Vision"

	expectedJSON := `
	{
		"outbounds": [
		  {
			"type": "vless",
			"tag": "REALITY | Vision § 0",
			"server": "54.38.144.4",
			"server_port": 2053,
			"uuid": "409f106a-b2f2-4416-b186-5429c9979cd9",
			"flow": "xtls-rprx-vision",
			"tls": {
			  "enabled": true,
			  "server_name": "discordapp.com",
			  "utls": {
				"enabled": true,
				"fingerprint": "chrome"
			  },
			  "reality": {
				"enabled": true,
				"public_key": "SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc",
				"short_id": "0123abcd"
			  }
			},
			"packet_encoding": "xudp"
		  }
		]
	  }
	`
	CheckUrlAndJson(url, expectedJSON, t)
}

// TestVlessPlainTCP ensures a plain VLESS+TLS TCP link has no transport and no
// multiplex, i.e. the slim build never emits those fields.
func TestVlessPlainTCP(t *testing.T) {
	url := "vless://25da296e-1d96-48ae-9867-4342796cd742@example.com:443?encryption=none&fp=chrome&security=tls&sni=example.com&type=tcp#VLESS%20TCP"

	expectedJSON := `
	{
		"outbounds": [
		  {
			"type": "vless",
			"tag": "VLESS TCP § 0",
			"server": "example.com",
			"server_port": 443,
			"uuid": "25da296e-1d96-48ae-9867-4342796cd742",
			"tls": {
			  "enabled": true,
			  "server_name": "example.com",
			  "utls": {
				"enabled": true,
				"fingerprint": "chrome"
			  }
			},
			"packet_encoding": "xudp"
		  }
		]
	  }
	`
	CheckUrlAndJson(url, expectedJSON, t)
}

// TestVlessRealityMissingPublicKey ensures a Reality link without `pbk` is
// rejected instead of producing an unusable Reality outbound.
func TestVlessRealityMissingPublicKey(t *testing.T) {
	url := "vless://409f106a-b2f2-4416-b186-5429c9979cd9@54.38.144.4:2053?encryption=none&flow=xtls-rprx-vision&fp=chrome&security=reality&sid=0123abcd&sni=discordapp.com&type=tcp#REALITY%20missing%20pbk"

	outbound, err := ray2sing.VlessSingbox(url)
	if err == nil {
		t.Fatalf("expected an error for a Reality link without pbk, got outbound %+v", outbound)
	}
	if !strings.Contains(err.Error(), "missing reality public key (pbk)") {
		t.Fatalf("unexpected error: %v", err)
	}
}

// TestVlessRealityDefaultFingerprint ensures Reality links always carry a uTLS
// fingerprint, defaulting to "chrome" when the link does not provide `fp`.
func TestVlessRealityDefaultFingerprint(t *testing.T) {
	url := "vless://409f106a-b2f2-4416-b186-5429c9979cd9@54.38.144.4:2053?encryption=none&flow=xtls-rprx-vision&pbk=SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc&security=reality&sid=0123abcd&sni=discordapp.com&type=tcp#REALITY%20default%20fp"

	expectedJSON := `
	{
		"outbounds": [
		  {
			"type": "vless",
			"tag": "REALITY default fp § 0",
			"server": "54.38.144.4",
			"server_port": 2053,
			"uuid": "409f106a-b2f2-4416-b186-5429c9979cd9",
			"flow": "xtls-rprx-vision",
			"tls": {
			  "enabled": true,
			  "server_name": "discordapp.com",
			  "utls": {
				"enabled": true,
				"fingerprint": "chrome"
			  },
			  "reality": {
				"enabled": true,
				"public_key": "SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc",
				"short_id": "0123abcd"
			  }
			},
			"packet_encoding": "xudp"
		  }
		]
	  }
	`
	CheckUrlAndJson(url, expectedJSON, t)
}
