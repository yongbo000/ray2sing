package ray2sing_test

import (
	"encoding/json"
	"fmt"
	"reflect"
	"testing"

	"github.com/hiddify/ray2sing/ray2sing"
	"github.com/sagernet/sing-box/experimental/libbox"
	T "github.com/sagernet/sing-box/option"
)

// CheckUrlAndJson parses a share link / .conf document and compares the result
// against the expected sing-box options JSON.
//
// Both inputs are decoded through the context-aware unmarshaller and re-encoded
// through the context-aware marshaller so the comparison covers the full option
// payload, not just type/tag.
func CheckUrlAndJson(url string, expectedJSON string, t *testing.T) {
	t.Helper()

	configJSON, err := ray2sing.Ray2Singbox(libbox.BaseContext(nil), url, false)
	if err != nil {
		t.Fatalf("Error parsing config: %v", err)
	}

	expectedMap, expectedPretty, err := canonicalOptions(expectedJSON)
	if err != nil {
		t.Fatalf("Failed to unmarshal expected JSON: %v\n%s", err, expectedPretty)
	}
	configMap, configPretty, err := canonicalOptions(string(configJSON))
	if err != nil {
		t.Fatalf("Failed to unmarshal config JSON: %v\n%s", err, configPretty)
	}

	if !reflect.DeepEqual(configMap, expectedMap) {
		t.Errorf("Parsed options do not match expected configuration.\nGot:\n%s\n\n=====want=====\n%s", configPretty, expectedPretty)
	}
}

func canonicalOptions(injson string) (map[string]any, string, error) {
	ctx := libbox.BaseContext(nil)
	var conf T.Options
	if err := conf.UnmarshalJSONContext(ctx, []byte(injson)); err != nil {
		return nil, "", err
	}
	if len(conf.Outbounds) == 0 && len(conf.Endpoints) == 0 {
		return nil, "", fmt.Errorf("no outbound or endpoint")
	}
	encoded, err := conf.MarshalJSONContext(ctx)
	if err != nil {
		return nil, "", err
	}
	var canonical map[string]any
	if err := json.Unmarshal(encoded, &canonical); err != nil {
		return nil, "", err
	}
	pretty, err := json.MarshalIndent(canonical, "", " ")
	if err != nil {
		return nil, "", err
	}
	return canonical, string(pretty), nil
}
