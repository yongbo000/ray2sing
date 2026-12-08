package ray2sing_test

import (
	"encoding/base64"
	"testing"
)

// TestWireGuardURL covers `wg://` / `wireguard://` share links.
func TestWireGuardURL(t *testing.T) {
	url := "wg://wg.example.com:222/?pk=[private_key]&localaddress=10.0.0.2/24&peerpublickey=[peer_public_key]&presharedkey=[pre_shared_key]&workers=4&mtu=1280&reserved=0,0,0"

	expectedJSON := `
	{
		"outbounds": [],
		"endpoints": [
		  {
			"type": "wireguard",
			"tag": "WG § 0",
			"mtu": 1280,
			"address": ["10.0.0.2/24"],
			"private_key": "[private_key]",
			"workers": 4,
			"peers": [
			  {
				"address": "wg.example.com",
				"port": 222,
				"public_key": "[peer_public_key]",
				"pre_shared_key": "[pre_shared_key]",
				"allowed_ips": ["0.0.0.0/0", "::/0"],
				"reserved": [0, 0, 0]
			  }
			]
		  }
		]
	  }
	`
	CheckUrlAndJson(url, expectedJSON, t)
}

// TestWireGuardConf covers the `.conf` text import, including comma separated
// AllowedIPs, MTU override and PersistentKeepalive.
func TestWireGuardConf(t *testing.T) {
	conf := `[Interface]
PrivateKey = aGVsbG8tcHJpdmF0ZS1rZXk=
Address = 10.20.33.158/32, fd00::2/128
MTU = 1280
DNS = 10.20.128.1

[Peer]
PublicKey = cGVlci1wdWJsaWMta2V5
PresharedKey = cHNr
AllowedIPs = 10.0.0.0/8, 192.168.0.0/16, 2000::/3
Endpoint = 8.1.10.26:8080
PersistentKeepalive = 15
`

	expectedJSON := `
	{
		"outbounds": [],
		"endpoints": [
		  {
			"type": "wireguard",
			"tag": "wireguard § 0",
			"mtu": 1280,
			"address": ["10.20.33.158/32", "fd00::2/128"],
			"private_key": "aGVsbG8tcHJpdmF0ZS1rZXk=",
			"peers": [
			  {
				"address": "8.1.10.26",
				"port": 8080,
				"public_key": "cGVlci1wdWJsaWMta2V5",
				"pre_shared_key": "cHNr",
				"allowed_ips": ["10.0.0.0/8", "192.168.0.0/16", "2000::/3"],
				"persistent_keepalive_interval": 15
			  }
			]
		  }
		]
	  }
	`
	CheckUrlAndJson(conf, expectedJSON, t)
}

func TestWireGuardConfWithCommentsAndBase64URI(t *testing.T) {
	conf := `# home tunnel config
[Interface]
PrivateKey = aGVsbG8tcHJpdmF0ZS1rZXk=
Address = 10.20.33.158/32
# peer comment between Interface and Peer must not split the block
[Peer]
PublicKey = cGVlci1wdWJsaWMta2V5
AllowedIPs = 192.168.10.0/24
Endpoint = 8.1.10.26:51820
`
	expectedJSON := `
	{
		"outbounds": [],
		"endpoints": [
		  {
			"type": "wireguard",
			"tag": "wireguard § 0",
			"mtu": 1280,
			"address": ["10.20.33.158/32"],
			"private_key": "aGVsbG8tcHJpdmF0ZS1rZXk=",
			"peers": [
			  {
				"address": "8.1.10.26",
				"port": 51820,
				"public_key": "cGVlci1wdWJsaWMta2V5",
				"allowed_ips": ["192.168.10.0/24"]
			  }
			]
		  }
		]
	  }
	`
	CheckUrlAndJson(conf, expectedJSON, t)
	CheckUrlAndJson("wg://"+base64.StdEncoding.EncodeToString([]byte(conf)), expectedJSON, t)
}
