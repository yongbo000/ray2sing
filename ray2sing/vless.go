package ray2sing

import (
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

	return &T.Outbound{
		Tag:  u.Name,
		Type: "vless",
		Options: &T.VLESSOutboundOptions{
			DialerOptions:               getDialerOptions(decoded),
			ServerOptions:               u.GetServerOption(),
			UUID:                        u.Username,
			PacketEncoding:              &packetEncoding,
			Flow:                        decoded["flow"],
			OutboundTLSOptionsContainer: tlsOptions,
		},
	}, nil
}
