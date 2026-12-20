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

// mihomoRuntimeConfigSections contains only configuration fields whose
// effective runtime value affects DNS routing or TUN packet capture. We compare
// fields explicitly present in the submitted YAML; unrelated Mihomo defaults
// and dynamically populated values are intentionally excluded.
var mihomoRuntimeConfigSections = map[string][]string{
	"dns": {
		"enable",
		"listen",
		"ipv6",
		"default-nameserver",
		"nameserver",
		"fallback",
		"fallback-filter",
		"nameserver-policy",
		"respect-rules",
		"enhanced-mode",
		"fake-ip-range",
		"fake-ip-filter",
		"fake-ip-filter-mode",
		"use-hosts",
		"use-system-hosts",
		"prefer-h3",
		"proxy-server-nameserver",
		"direct-nameserver",
		"direct-nameserver-follow-policy",
	},
	"tun": {
		"enable",
		"stack",
		"dns-hijack",
		"auto-route",
		"auto-detect-interface",
		"strict-route",
		"route-exclude-address",
		"mtu",
		"device",
	},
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

// verifyMihomoRuntimeConfig reads the active configuration back from the
// Mihomo controller and verifies the explicitly configured DNS and TUN fields.
// A successful /configs reload response alone is not proof that those
// dataplane settings became active.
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
			if !reflect.DeepEqual(wantValue, gotValue) {
				return fmt.Errorf("Mihomo 运行字段 %s.%s 与提交配置不一致", section, key)
			}
			checked++
		}
	}
	if checked == 0 {
		return fmt.Errorf("待验证 Mihomo 配置没有可回读的 DNS 或 TUN 关键字段")
	}
	return nil
}
