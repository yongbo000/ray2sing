package ray2sing

import (
	"fmt"

	T "github.com/sagernet/sing-box/option"
)

// VlessSingbox converts a `vless://` share link into a sing-box outbound.
// This slim build only supports standard VLESS over TCP (optionally wrapped in
// TLS or Reality) with an optional XTLS-Vision flow. Transports and multiplexing
// are intentionally not parsed; the corresponding outbound fields stay nil.
func VlessSingbox(vlessURL string) (*T.Outbound, error) {
	u, err := ParseUrl(vlessURL, 443)
	if err != nil {
		return nil, err
	}
	decoded := u.Params

	tlsOptions := getTLSOptions(decoded)
	if tlsOptions.TLS != nil {
		if security := decoded["security"]; security == "reality" {
			if decoded["pbk"] == "" {
				return nil, fmt.Errorf("missing reality public key (pbk)")
			}
			if tlsOptions.TLS.ServerName == "" {
				return nil, fmt.Errorf("missing reality server_name (sni)")
			}
			tlsOptions.TLS.Reality = &T.OutboundRealityOptions{
				Enabled:   true,
				PublicKey: decoded["pbk"],
				ShortID:   decoded["sid"],
			}
		}
	}

	packetEncoding := decoded["packetencoding"]
	if packetEncoding == "" {
		packetEncoding = "xudp"
	}

	flow := decoded["flow"]
	if flow == "xtls-rprx-vision-udp443" {
		flow = "xtls-rprx-vision"
	}

	return &T.Outbound{
		Tag:  u.Name,
		Type: "vless",
		Options: &T.VLESSOutboundOptions{
			DialerOptions:               getDialerOptions(decoded),
			ServerOptions:               u.GetServerOption(),
			UUID:                        u.Username,
			PacketEncoding:              &packetEncoding,
			Flow:                        flow,
			OutboundTLSOptionsContainer: tlsOptions,
		},
	}, nil
}
