package ray2sing

// Shared helpers for converting share links into sing-box options.
// This slim build only handles VLESS Reality/TCP + Vision and WireGuard.
import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/sagernet/sing-box/option"
	T "github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
)

const USER_AGENT string = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/127.0.0.0 Safari/537.36"

type ParserFunc func(string) (*option.Outbound, error)
type EndpointParserFunc func(string) (*T.Endpoint, error)

// getTLSOptions builds standard TLS/uTLS/Reality options from share-link query
// parameters. No transport-specific ALPN heuristics are applied: this build
// only supports VLESS over TCP.
func getTLSOptions(decoded map[string]string) T.OutboundTLSOptionsContainer {
	if !(decoded["tls"] == "tls" || decoded["security"] == "tls" || decoded["security"] == "reality") {
		return T.OutboundTLSOptionsContainer{TLS: nil}
	}

	serverName := decoded["sni"]
	if serverName == "" {
		serverName = decoded["add"]
	}

	var ECHOpts *option.OutboundECHOptions
	valECH, hasECH := decoded["ech"]
	if hasECH {
		ECHOpts = &option.OutboundECHOptions{
			Enabled: true,
		}
		if len(valECH) > 5 {
			if !strings.Contains(valECH, "-----BEGIN ECH CONFIGS-----") {
				valECH = "-----BEGIN ECH CONFIGS-----\n" + valECH + "\n-----END ECH CONFIGS-----"
			}
			ECHOpts.Config = badoption.Listable[string]{valECH}
		}
	}

	fp := decoded["fp"]
	if fp == "" && decoded["security"] == "reality" {
		fp = "chrome"
	}
	insecure, err := getOneOf(decoded, "insecure", "allowinsecure")
	if err != nil {
		insecure = "false"
	}
	tlsOptions := &option.OutboundTLSOptions{
		Enabled:    true,
		ServerName: serverName,
		Insecure:   insecure == "true" || insecure == "1",
		DisableSNI: getOneOfN(decoded, "", "nosni") != "",
		ECH:        ECHOpts,
	}
	if fp != "" && (!tlsOptions.DisableSNI || decoded["security"] == "reality") {
		tlsOptions.UTLS = &option.OutboundUTLSOptions{
			Enabled:     true,
			Fingerprint: fp,
		}
	}

	if alpn, ok := decoded["alpn"]; ok && alpn != "" {
		tlsOptions.ALPN = strings.Split(alpn, ",")
	}

	return T.OutboundTLSOptionsContainer{
		TLS: tlsOptions,
	}
}

// getDialerOptions keeps the TLS fragment trick, which is transport agnostic and
// still useful for the TCP-only Reality path.
func getDialerOptions(decoded map[string]string) option.DialerOptions {
	fragment := getFragmentOptions(decoded)
	return T.DialerOptions{
		TLSFragment: fragment,
	}
}

func getFragmentOptions(decoded map[string]string) option.TLSFragmentOptions {
	trick := option.TLSFragmentOptions{}
	fragment := decoded["fragment"]
	if fragment != "" {
		splt := strings.Split(fragment, ",")
		if len(splt) > 2 {
			if splt[0] == "tlshello" {
				trick.Size = splt[1]
				trick.Sleep = splt[2]
			} else {
				trick.Size = splt[0]
				trick.Sleep = splt[1]
			}
		}
	} else {
		trick.Size = decoded["fgsize"]
		trick.Sleep = decoded["fgsleep"]
	}
	trick.Enabled = trick.Size != ""
	return trick
}

func decodeBase64IfNeeded(b64string string) (string, error) {
	decodedBytes, err := decodeBase64FaultTolerant(b64string)
	if err != nil {
		return b64string, err
	}
	return string(decodedBytes), nil
}

func toInt(s string) int {
	i, _ := strconv.Atoi(s)
	return i
}

func toUInt16(s string, defaultPort uint16) uint16 {
	val, err := strconv.ParseInt(s, 10, 17)
	if err != nil {
		return defaultPort
	}
	return uint16(val)
}

func toInt16(s string, defaultPort int16) int16 {
	val, err := strconv.ParseInt(s, 10, 17)
	if err != nil {
		return defaultPort
	}
	return int16(val)
}

func isIPOnly(s string) bool {
	return net.ParseIP(s) != nil
}

func getOneOf(dic map[string]string, headers ...string) (string, error) {
	for _, h := range headers {
		if str, ok := dic[h]; ok {
			return str, nil
		}
	}
	return "", fmt.Errorf("not found")
}

func getOneOfN(dic map[string]string, defaultval string, headers ...string) string {
	for _, h := range headers {
		if str, ok := dic[h]; ok {
			return str
		}
	}
	return defaultval
}
