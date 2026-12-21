package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Mihomo v1.19.31 GET /configs returns executor.GetGeneral(), which
// includes active TUN settings but does not expose DNS configuration.
// Only compare fields that this endpoint actually returns.
var mihomoRuntimeConfigSections = map[string][]string{
	"tun": {
		"enable",
		"stack",
		"dns-hijack",
		"inet6-address",
		"auto-route",
		"auto-detect-interface",
		"strict-route",
		"route-exclude-address",
		"mtu",
		"device",
	},
}

func mihomoConfigValueOmittedAsZero(value any) bool {
	if value == nil {
		return true
	}
	v := reflect.ValueOf(value)
	switch v.Kind() {
	case reflect.Array, reflect.Map, reflect.Slice, reflect.String:
		return v.Len() == 0
	default:
		return v.IsZero()
	}
}

func canonicalMihomoConfigValue(value any) (any, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var normalized any
	if err := json.Unmarshal(data, &normalized); err != nil {
		return nil, err
	}
	return normalized, nil
}

// mihomoStringListSetEqual compares string-list fields whose order has no
// runtime meaning. TUN route exclusions are a set of independent CIDRs;
// Mihomo may serialize the same entries in a different order after reload.
func mihomoStringListSetEqual(left, right any) bool {
	leftValues, leftOK := left.([]any)
	rightValues, rightOK := right.([]any)
	if !leftOK || !rightOK {
		return false
	}
	leftSet := make(map[string]struct{}, len(leftValues))
	rightSet := make(map[string]struct{}, len(rightValues))
	for _, raw := range leftValues {
		value, ok := raw.(string)
		if !ok {
			return false
		}
		leftSet[value] = struct{}{}
	}
	for _, raw := range rightValues {
		value, ok := raw.(string)
		if !ok {
			return false
		}
		rightSet[value] = struct{}{}
	}
	if len(leftSet) != len(rightSet) {
		return false
	}
	for value := range leftSet {
		if _, exists := rightSet[value]; !exists {
			return false
		}
	}
	return true
}

// verifyMihomoRuntimeConfig reads the active configuration back from the
// Mihomo controller and verifies explicitly configured TUN fields. Mihomo's
// /configs endpoint does not expose DNS settings, so DNS cannot be attested here.
func verifyMihomoRuntimeConfig(client *http.Client, controllerURL, secret string, config []byte) error {
	var expected map[string]any
	if err := yaml.Unmarshal(config, &expected); err != nil {
		return fmt.Errorf("解析待验证 Mihomo 配置失败: %w", err)
	}
	if len(expected) == 0 {
		return fmt.Errorf("待验证 Mihomo 配置为空")
	}

	req, err := http.NewRequest(http.MethodGet, strings.TrimRight(controllerURL, "/")+"/configs", nil)
	if err != nil {
		return fmt.Errorf("创建 Mihomo 配置回读请求失败: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+secret)
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("读取 Mihomo 当前运行配置失败: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return fmt.Errorf("读取 Mihomo 当前运行配置响应失败: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("读取 Mihomo 当前运行配置返回 HTTP %d", resp.StatusCode)
	}
	var actual map[string]any
	if err := json.Unmarshal(body, &actual); err != nil {
		return fmt.Errorf("解析 Mihomo 当前运行配置响应失败: %w", err)
	}

	checked := 0
	for section, keys := range mihomoRuntimeConfigSections {
		expectedSection, configured := expected[section]
		if !configured {
			continue
		}
		expectedMap, ok := expectedSection.(map[string]any)
		if !ok {
			return fmt.Errorf("待验证 Mihomo %s 配置不是对象", section)
		}
		actualSection, exists := actual[section]
		if !exists {
			for _, key := range keys {
				if _, configured := expectedMap[key]; configured {
					return fmt.Errorf("Mihomo 运行配置缺少 %s 对象", section)
				}
			}
			continue
		}
		actualMap, ok := actualSection.(map[string]any)
		if !ok {
			return fmt.Errorf("Mihomo 运行配置 %s 不是对象", section)
		}
		for _, key := range keys {
			want, configured := expectedMap[key]
			if !configured {
				continue
			}
			got, exists := actualMap[key]
			if !exists {
				// Mihomo omits zero-value TUN fields from its /configs response.
				if mihomoConfigValueOmittedAsZero(want) {
					checked++
					continue
				}
				return fmt.Errorf("Mihomo 运行配置缺少已配置字段 %s.%s", section, key)
			}
			wantValue, err := canonicalMihomoConfigValue(want)
			if err != nil {
				return fmt.Errorf("规范化期望字段 %s.%s 失败: %w", section, key, err)
			}
			gotValue, err := canonicalMihomoConfigValue(got)
			if err != nil {
				return fmt.Errorf("规范化运行字段 %s.%s 失败: %w", section, key, err)
			}
			// Mihomo's /configs endpoint serializes the TUN stack using
			// its canonical enum spelling (for example, "System"), while
			// YAML commonly uses lowercase values (for example, "system").
			// Compare this enum case-insensitively without weakening checks
			// for any other runtime field.
			matches := reflect.DeepEqual(wantValue, gotValue)
			if section == "tun" && key == "stack" {
				wantStack, wantOK := wantValue.(string)
				gotStack, gotOK := gotValue.(string)
				matches = wantOK && gotOK && strings.EqualFold(strings.TrimSpace(wantStack), strings.TrimSpace(gotStack))
			}
			if section == "tun" && key == "route-exclude-address" {
				matches = mihomoStringListSetEqual(wantValue, gotValue)
			}
			if !matches {
				return fmt.Errorf("Mihomo 运行字段 %s.%s 与提交配置不一致", section, key)
			}
			checked++
		}
	}
	if checked == 0 {
		return fmt.Errorf("待验证 Mihomo 配置没有可回读的 TUN 关键字段")
	}
	return nil
}
