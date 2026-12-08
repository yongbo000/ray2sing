package ray2sing

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"

	_ "github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	T "github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

// configTypes maps share-link schemes to outbound parsers.
// This slim build only keeps VLESS; everything else was removed.
var configTypes = map[string]ParserFunc{
	"vless://": VlessSingbox,
}

// endpointParsers maps share-link schemes / document headers to endpoint parsers.
// Only WireGuard (URL and `.conf`) is supported.
var endpointParsers = map[string]EndpointParserFunc{
	"wg://":        WireGuardSingbox,
	"wireguard://": WireGuardSingbox,
	"[Interface]":  WireGuardSingboxTxt,
}

type OutEnd struct {
	outbound *T.Outbound
	endpoint *T.Endpoint
}

func processSingleConfig(config string) (outend *OutEnd, err error) {
	defer func() {
		if r := recover(); r != nil {
			outend = nil
			stackTrace := make([]byte, 1024)
			s := runtime.Stack(stackTrace, false)
			stackStr := fmt.Sprint(string(stackTrace[:s]))
			err = E.New("Error in Parsing:", r, "Stack trace:", stackStr)
		}
	}()
	outend = &OutEnd{}
	for k, v := range configTypes {
		if strings.HasPrefix(config, k) {
			outend.outbound, err = v(config)
			break
		}
	}
	if outend.outbound == nil {
		for k, v := range endpointParsers {
			if strings.HasPrefix(config, k) {
				outend.endpoint, err = v(config)
				break
			}
		}
	}

	if err != nil {
		return nil, err
	}
	if outend.endpoint == nil && outend.outbound == nil {
		return nil, E.New("Not supported config type")
	}
	if outend.outbound != nil && outend.outbound.Tag == "" {
		outend.outbound.Tag = outend.outbound.Type
	}
	if outend.endpoint != nil && outend.endpoint.Tag == "" {
		outend.endpoint.Tag = outend.endpoint.Type
	}

	return outend, nil
}

func GenerateConfigLite(input string) (*option.Options, error) {

	configArray := expandDecodedConfig(input)

	var outbounds []T.Outbound
	var endpoints []T.Endpoint
	counter := 0

	for _, config := range configArray {
		if len(config) < 5 || config[0] == '#' || config[0] == '/' {
			continue
		}
		detourTag := ""

		chains := strings.Split(config, " -> ")
		for i := len(chains) - 1; i >= 0; i-- {
			chain1 := chains[i]

			chain, _ := decodeBase64IfNeeded(chain1)
			outend, err := processSingleConfig(chain)

			if err != nil {
				// Never log raw config strings to stderr (they contain VLESS
				// UUIDs and WireGuard private keys).
				scheme := config
				if idx := strings.Index(scheme, "://"); idx != -1 {
					scheme = scheme[:idx+3] + "<redacted>"
				} else if len(scheme) > 20 {
					scheme = scheme[:20] + "...<redacted>"
				}
				fmt.Fprintf(os.Stderr, "Error parsing %s: %v\n", scheme, err)

				continue
			}

			if outend.outbound != nil {
				outend.outbound.Tag += " § " + strconv.Itoa(counter)
				if dialerOpt, ok := outend.outbound.Options.(T.DialerOptionsWrapper); ok {
					d := dialerOpt.TakeDialerOptions()
					d.Detour = detourTag
					dialerOpt.ReplaceDialerOptions(d)
				}

				detourTag = outend.outbound.Tag
				outbounds = append(outbounds, *outend.outbound)

			} else if outend.endpoint != nil {
				outend.endpoint.Tag += " § " + strconv.Itoa(counter)
				if dialerOpt, ok := outend.endpoint.Options.(T.DialerOptionsWrapper); ok {
					d := dialerOpt.TakeDialerOptions()
					d.Detour = detourTag
					dialerOpt.ReplaceDialerOptions(d)
				}

				detourTag = outend.endpoint.Tag
				endpoints = append(endpoints, *outend.endpoint)

			}

			counter += 1

		}

	}

	if len(outbounds) == 0 && len(endpoints) == 0 {
		return nil, E.New("No outbounds found")
	}

	fullConfig := T.Options{
		Outbounds: outbounds,
		Endpoints: endpoints,
	}

	return &fullConfig, nil
}

func Ray2Singbox(ctx context.Context, configs string, useXrayWhenPossible bool) (out []byte, err error) {
	convertedData, err := Ray2SingboxOptions(ctx, configs, useXrayWhenPossible)
	if err != nil {
		return nil, err
	}
	return convertedData.MarshalJSONContext(ctx)
}

func Ray2SingboxOptions(ctx context.Context, configs string, useXrayWhenPossible bool) (out *option.Options, err error) {
	defer func() {
		if r := recover(); r != nil {
			out = nil
			stackTrace := make([]byte, 1024)
			s := runtime.Stack(stackTrace, false)
			stackStr := fmt.Sprint(string(stackTrace[:s]))
			err = E.New("Error in Parsing: ", r, " Stack trace: ", stackStr)

		}
	}()

	configs, _ = decodeBase64IfNeeded(configs)

	convertedData, err := GenerateConfigLite(configs)
	return convertedData, err
}
