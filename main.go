package main

import (
	_ "embed"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"

	"github.com/hiddify/ray2sing/ray2sing"
	"github.com/sagernet/sing-box/experimental/libbox"
	_ "github.com/sagernet/sing-box/include"
)

var examples = map[string][]string{
	"reality": {
		"vless://409f106a-b2f2-4416-b186-5429c9979cd9@54.38.144.4:2053?encryption=none&flow=xtls-rprx-vision&fp=chrome&pbk=SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc&security=reality&sid=&sni=discordapp.com&type=tcp#REALITY | Vision",
	},
	"vless": {
		"vless://25da296e-1d96-48ae-9867-4342796cd742@example.com:443?encryption=none&fp=chrome&security=tls&sni=example.com&type=tcp#VLESS | TCP TLS",
	},
	"wg": {
		"wg://[server]:222/?pk=[private_key]&localaddress=10.0.0.2/24&peerpublickey=[peer_public_key]&presharedkey=[pre_shared_key]&mtu=1280#WireGuard URL",
		`
[Interface]
PrivateKey = PK=
Address = 10.20.33.158/32
DNS = 10.20.128.1

[Peer]
PublicKey = pub=
AllowedIPs = 0.0.0.0/0
Endpoint = 8.1.10.26:8080
PersistentKeepalive = 15
`},
}

func main() {
	// Replace "path/to/your/config/file" with the actual path to your config file
	var configs string
	if len(os.Args) > 1 {
		if len(examples[os.Args[1]]) != 0 {
			configs = strings.Join(examples[os.Args[1]], "\n")
			fmt.Printf("%s\n", configs)
		} else {
			configs = strings.Join(os.Args[1:], "\n")
		}
	} else {
		configs = read()
	}
	clash_conf, err := ray2sing.Ray2Singbox(libbox.BaseContext(nil), configs, false)

	if err != nil {
		log.Fatalf("Failed to parse config: %v", err)
	}

	fmt.Printf("Parsed config: \n%+v\n", string(clash_conf))
	fmt.Printf("==============\n===========\n=============")

}

func read() string {
	url := "https://raw.githubusercontent.com/ImMyron/V2ray/main/V2ray.txt"

	resp, err := http.Get(url)
	if err != nil {
		fmt.Println("Error fetching URL content:", err)
		return ""
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		fmt.Println("Error reading response body:", err)
		return ""
	}

	fmt.Println("URL Content:")
	fmt.Println(string(body))
	return string(body)
}
