package ray2sing

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	C "github.com/sagernet/sing-box/constant"
	T "github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
)

// WireGuardSingboxTxt parses a standard WireGuard `.conf` document into a
// sing-box wireguard endpoint. Only the fields a stock WireGuard server
// understands are honoured; AmneziaWG obfuscation parameters are ignored.
func WireGuardSingboxTxt(content string) (*T.Endpoint, error) {
	var (
		privateKey string
		addresses  []netip.Prefix
		mtu        uint32
		peers      []T.WireGuardPeer
		curPeer    *T.WireGuardPeer
	)

	section := ""

	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.Trim(line, "[]"))
			if section == "peer" {
				peers = append(peers, T.WireGuardPeer{})
				curPeer = &peers[len(peers)-1]
			} else {
				curPeer = nil
			}
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(parts[0]))
		val := strings.TrimSpace(parts[1])

		switch section {
		case "interface":
			switch key {
			case "privatekey":
				privateKey = val
			case "address":
				for _, add := range strings.Split(val, ",") {
					add = strings.TrimSpace(add)
					if add == "" {
						continue
					}
					pfx, err := parsePrefixOrHost(add)
					if err != nil {
						return nil, fmt.Errorf("invalid Address: %w", err)
					}
					addresses = append(addresses, pfx)
				}
			case "mtu":
				if parsed, err := strconv.ParseUint(val, 10, 32); err == nil {
					mtu = uint32(parsed)
				}
			}
		case "peer":
			if curPeer == nil {
				continue
			}
			switch key {
			case "publickey":
				curPeer.PublicKey = val
			case "presharedkey":
				curPeer.PreSharedKey = val
			case "allowedips":
				// AllowedIPs may be comma separated on a single line.
				for _, item := range strings.Split(val, ",") {
					item = strings.TrimSpace(item)
					if item == "" {
						continue
					}
					pfx, err := parsePrefixOrHost(item)
					if err != nil {
						return nil, fmt.Errorf("invalid AllowedIPs: %w", err)
					}
					curPeer.AllowedIPs = append(curPeer.AllowedIPs, pfx)
				}
			case "endpoint":
				host, portStr, err := net.SplitHostPort(val)
				if err != nil {
					return nil, fmt.Errorf("invalid Endpoint: %w", err)
				}
				port, err := strconv.Atoi(portStr)
				if err != nil {
					return nil, fmt.Errorf("invalid Endpoint port: %w", err)
				}
				curPeer.Address = host
				curPeer.Port = uint16(port)
			case "persistentkeepalive":
				v, _ := strconv.Atoi(val)
				curPeer.PersistentKeepaliveInterval = uint16(v)
			}
		}
	}

	if privateKey == "" {
		return nil, errors.New("missing PrivateKey")
	}
	if len(peers) == 0 {
		return nil, errors.New("missing [Peer] section")
	}
	for i := range peers {
		if peers[i].Address == "" || peers[i].Port == 0 {
			return nil, errors.New("missing peer Endpoint")
		}
		if peers[i].PublicKey == "" {
			return nil, errors.New("missing peer PublicKey")
		}
		if len(peers[i].AllowedIPs) == 0 {
			peers[i].AllowedIPs = badoption.Listable[netip.Prefix]([]netip.Prefix{
				netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0"),
			})
		}
	}
	if mtu == 0 {
		mtu = 1280
	}

	return &T.Endpoint{
		Type: C.TypeWireGuard,
		Tag:  "wireguard",
		Options: &T.WireGuardEndpointOptions{
			PrivateKey: privateKey,
			Address:    badoption.Listable[netip.Prefix](addresses),
			MTU:        mtu,
			Peers:      peers,
		},
	}, nil
}

// WireGuardSingbox parses `wg://` and `wireguard://` URLs. URLs without query
// parameters are treated as base64 or plain-text `.conf` documents.
func WireGuardSingbox(raw string) (*T.Endpoint, error) {
	body := raw
	splt := strings.SplitN(raw, "://", 2)
	if len(splt) == 2 {
		d, _ := decodeBase64IfNeeded(splt[1])
		body = d
		raw = splt[0] + "://" + d
	}
	u, err := ParseUrl(raw, 0)
	if err != nil || len(u.Params) == 0 {
		if end, err2 := WireGuardSingboxTxt(body); err2 == nil {
			return end, nil
		} else if err == nil {
			err = err2
		}
		return nil, err
	}

	parsePrefixes := func(raw string) (badoption.Listable[netip.Prefix], error) {
		var out []netip.Prefix
		for _, s := range strings.Split(raw, ",") {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			p, err := parsePrefixOrHost(s)
			if err != nil {
				return nil, fmt.Errorf("invalid prefix %s: %w", raw, err)
			}
			out = append(out, p)
		}
		return badoption.Listable[netip.Prefix](out), nil
	}

	addresses, err := parsePrefixes(getOneOfN(u.Params, "", "ip", "address", "localaddress", "local_address"))
	if err != nil {
		return nil, err
	}

	allowedIPs, err := parsePrefixes(getOneOfN(u.Params, "", "allowedips", "allowed_ips"))
	if err != nil {
		return nil, err
	}
	if len(allowedIPs) == 0 {
		allowedIPs = badoption.Listable[netip.Prefix]([]netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0"),
		})
	}

	peer := T.WireGuardPeer{
		Address:                     u.Hostname,
		Port:                        u.Port,
		PublicKey:                   getOneOfN(u.Params, "", "peerpublickey", "publickey", "pub", "peerpub", "peer_public_key"),
		PreSharedKey:                getOneOfN(u.Params, "", "presharedkey", "psk", "pre_shared_key"),
		AllowedIPs:                  allowedIPs,
		PersistentKeepaliveInterval: uint16(toInt(getOneOfN(u.Params, "0", "keepalive", "persistentkeepalive"))),
	}

	pk := getOneOfN(u.Params, "", "privatekey", "pk", "private_key")
	if pk == "" {
		pk = u.Username
	}
	if pk == "" {
		return nil, errors.New("missing private_key")
	}
	if peer.PublicKey == "" {
		return nil, errors.New("missing peer_public_key")
	}

	opts := T.WireGuardEndpointOptions{
		PrivateKey: pk,
		Address:    addresses,
		Peers:      []T.WireGuardPeer{peer},
		MTU:        uint32(toInt(getOneOfN(u.Params, "1280", "mtu"))),
	}
	if reservedStr, ok := u.Params["reserved"]; ok {
		for _, part := range strings.Split(reservedStr, ",") {
			num, err := strconv.ParseUint(strings.TrimSpace(part), 10, 8)
			if err != nil {
				return nil, err
			}
			peer.Reserved = append(peer.Reserved, uint8(num))
		}
		opts.Peers[0] = peer
	}
	if workerStr, ok := u.Params["workers"]; ok {
		opts.Workers = toInt(workerStr)
	}

	out := &T.Endpoint{
		Type:    C.TypeWireGuard,
		Tag:     u.Name,
		Options: &opts,
	}
	if out.Tag == "" {
		out.Tag = "WG"
	}
	return out, nil
}

// parsePrefixOrHost accepts either a CIDR prefix or a bare address (assumed /24).
func parsePrefixOrHost(s string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p, nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}
