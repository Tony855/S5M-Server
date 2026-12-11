package app

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

func decodeProxyBase64(value string) ([]byte, error) {
	value = strings.TrimSpace(value)
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if decoded, err := enc.DecodeString(value); err == nil {
			return decoded, nil
		}
	}
	return nil, fmt.Errorf("Base64 内容无效")
}

func proxyPort(value any) (int, error) {
	switch v := value.(type) {
	case string:
		return strconv.Atoi(strings.TrimSpace(v))
	case float64:
		if v != float64(int(v)) {
			return 0, fmt.Errorf("端口无效")
		}
		return int(v), nil
	case json.Number:
		n, err := v.Int64()
		return int(n), err
	case int:
		return v, nil
	default:
		return 0, fmt.Errorf("缺少有效端口")
	}
}

// normalizeProxyType handles the socks5h URI alias without broadening the
// accepted protocol set of the proxy CRUD API. Mihomo's SOCKS5 outbound sends
// the original destination hostname in the SOCKS5 request whenever hostname
// metadata is available, so proxy-side DNS resolution needs no custom YAML key.
func normalizeProxyType(value string) string {
	protocol := strings.ToLower(strings.TrimSpace(value))
	if protocol == "socks5h" {
		return "socks5"
	}
	return protocol
}

func parseShadowsocksPlugin(raw string) (string, map[string]any, error) {
	parts := strings.Split(raw, ";")
	name := strings.ToLower(strings.TrimSpace(parts[0]))
	if name == "" { return "", nil, fmt.Errorf("Shadowsocks 插件名称不能为空") }
	values := make(map[string]string)
	flags := make(map[string]bool)
	for _, item := range parts[1:] {
		item = strings.TrimSpace(item)
		if item == "" { continue }
		key, value, hasValue := strings.Cut(item, "=")
		key = strings.ToLower(strings.TrimSpace(key))
		if key == "" { return "", nil, fmt.Errorf("Shadowsocks 插件参数无效") }
		if _, exists := values[key]; exists { return "", nil, fmt.Errorf("Shadowsocks 插件参数重复: %s", key) }
		if _, exists := flags[key]; exists { return "", nil, fmt.Errorf("Shadowsocks 插件参数重复: %s", key) }
		if hasValue { values[key] = value } else { flags[key] = true }
	}
	toBool := func(key string) (bool, error) {
		if v, ok := values[key]; ok {
			parsed, err := strconv.ParseBool(v)
			if err != nil { return false, fmt.Errorf("Shadowsocks 插件参数 %s 必须是布尔值", key) }
			return parsed, nil
		}
		return flags[key], nil
	}
	opts := make(map[string]any)
	switch name {
	case "obfs-local", "simple-obfs", "obfs":
		name = "obfs"
		mode := values["obfs"]
		if mode == "" { mode = values["mode"] }
		if mode != "http" && mode != "tls" { return "", nil, fmt.Errorf("Shadowsocks obfs 插件必须指定 obfs=http 或 obfs=tls") }
		opts["mode"] = mode
		if host := values["obfs-host"]; host != "" { opts["host"] = host } else if host := values["host"]; host != "" { opts["host"] = host }
		for key := range values { if key != "obfs" && key != "mode" && key != "obfs-host" && key != "host" { return "", nil, fmt.Errorf("不支持的 Shadowsocks obfs 参数: %s", key) } }
		for key := range flags { return "", nil, fmt.Errorf("不支持的 Shadowsocks obfs 标记: %s", key) }
	case "v2ray-plugin":
		if mode := values["mode"]; mode != "" { opts["mode"] = mode } else { opts["mode"] = "websocket" }
		for _, key := range []string{"host", "path"} { if value := values[key]; value != "" { opts[key] = value } }
		for _, key := range []string{"tls", "mux", "skip-cert-verify"} {
			value, err := toBool(key); if err != nil { return "", nil, err }
			if value { opts[key] = true }
		}
		for key := range values { if key != "mode" && key != "host" && key != "path" && key != "tls" && key != "mux" && key != "skip-cert-verify" { return "", nil, fmt.Errorf("不支持的 v2ray-plugin 参数: %s", key) } }
		for key := range flags { if key != "tls" && key != "mux" && key != "skip-cert-verify" { return "", nil, fmt.Errorf("不支持的 v2ray-plugin 标记: %s", key) } }
		if opts["mode"] == "websocket" { /* Mihomo's documented default transport */ }
	default:
		return "", nil, fmt.Errorf("暂不支持 Shadowsocks 插件: %s", name)
	}
	return name, opts, nil
}

func parseProxyLine(line string) (*Proxy, error) {
	line = strings.TrimSpace(line)
	if line == "" {
		return nil, fmt.Errorf("内容为空")
	}
	p := &Proxy{Mode: "rule", SourceCIDR: "0.0.0.0/0", Enabled: true, Extra: map[string]any{}}
	if idx := strings.LastIndex(line, "#"); idx != -1 {
		name, err := url.PathUnescape(line[idx+1:])
		if err != nil {
			return nil, fmt.Errorf("代理名称片段编码无效")
		}
		p.Name = strings.TrimSpace(name)
		line = line[:idx]
	}
	schemeIdx := strings.Index(line, "://")
	if schemeIdx == -1 {
		return nil, fmt.Errorf("缺少协议前缀")
	}
	p.Type = normalizeProxyType(line[:schemeIdx])
	if p.Type == "socks" {
		p.Type = "socks5"
	}
	if p.Type == "https" {
		p.Type = "http"
	}
	if p.Type == "vmess" {
		raw, err := decodeProxyBase64(line[schemeIdx+3:])
		if err != nil {
			return nil, fmt.Errorf("VMess 配置解码失败")
		}
		var vm map[string]any
		if err := json.Unmarshal(raw, &vm); err != nil {
			return nil, fmt.Errorf("VMess 配置 JSON 无效")
		}
		p.Server = strings.TrimSpace(fmt.Sprint(vm["add"]))
		p.Port, err = proxyPort(vm["port"])
		if err != nil {
			return nil, err
		}
		if p.Name == "" {
			p.Name = strings.TrimSpace(fmt.Sprint(vm["ps"]))
		}
		for key, value := range vm {
			switch key {
			case "add", "port", "ps", "v", "aid", "scy", "net", "tls", "sni", "host", "path", "type", "id", "alpn", "fp":
				continue
			}
			p.Extra[key] = value
		}
		if uuid := strings.TrimSpace(fmt.Sprint(vm["id"])); uuid != "" && uuid != "<nil>" {
			p.Extra["uuid"] = uuid
		}
		if cipher := strings.TrimSpace(fmt.Sprint(vm["scy"])); cipher != "" && cipher != "<nil>" {
			p.Extra["cipher"] = cipher
		} else {
			p.Extra["cipher"] = "auto"
		}
		if alterID, err := proxyPort(vm["aid"]); err == nil {
			p.Extra["alterId"] = alterID
		}
		network := strings.TrimSpace(fmt.Sprint(vm["net"]))
		if network != "" && network != "<nil>" {
			p.Extra["network"] = network
			host := strings.TrimSpace(fmt.Sprint(vm["host"]))
			path := strings.TrimSpace(fmt.Sprint(vm["path"]))
			if host == "<nil>" { host = "" }
			if path == "<nil>" { path = "" }
			switch network {
			case "ws":
				ws := map[string]any{}
				if path != "" { ws["path"] = path }
				if host != "" { ws["headers"] = map[string]any{"Host": host} }
				p.Extra["ws-opts"] = ws
			case "grpc":
				if path != "" { p.Extra["grpc-opts"] = map[string]any{"grpc-service-name": path} }
			case "tcp":
				headerType := strings.TrimSpace(fmt.Sprint(vm["type"]))
				if headerType == "http" {
					httpOpts := map[string]any{"method": "GET"}
					if path != "" { httpOpts["path"] = []string{path} }
					if host != "" { httpOpts["headers"] = map[string]any{"Host": []string{host}} }
					p.Extra["http-opts"] = httpOpts
				}
			}
		}
		if tls := strings.TrimSpace(fmt.Sprint(vm["tls"])); tls != "" && tls != "none" && tls != "<nil>" {
			p.Extra["tls"] = true
		}
		if sni := strings.TrimSpace(fmt.Sprint(vm["sni"])); sni != "" && sni != "<nil>" {
			p.Extra["servername"] = sni
		}
		if fingerprint := strings.TrimSpace(fmt.Sprint(vm["fp"])); fingerprint != "" && fingerprint != "<nil>" {
			p.Extra["client-fingerprint"] = fingerprint
		}
		if rawALPN := strings.TrimSpace(fmt.Sprint(vm["alpn"])); rawALPN != "" && rawALPN != "<nil>" {
			alpn := make([]string, 0)
			for _, item := range strings.Split(rawALPN, ",") {
				if item = strings.TrimSpace(item); item != "" { alpn = append(alpn, item) }
			}
			if len(alpn) > 0 { p.Extra["alpn"] = alpn }
		}
	} else if p.Type == "ss" {
		payload := line[schemeIdx+3:]
		// SIP002 plugin parameters live outside the encoded credentials. Keep
		// the query separately so both URI encodings retain plugin settings.
		queryValues := url.Values{}
		if q := strings.IndexByte(payload, '?'); q >= 0 {
			queryRaw := strings.SplitN(payload[q+1:], "#", 2)[0]
			var queryErr error
			queryValues, queryErr = url.ParseQuery(queryRaw)
			if queryErr != nil { return nil, fmt.Errorf("Shadowsocks 查询参数无效: %w", queryErr) }
			payload = payload[:q]
		}
		if at := strings.LastIndex(payload, "@"); at != -1 {
			auth, hostpart := payload[:at], payload[at+1:]
			if decoded, err := decodeProxyBase64(auth); err == nil { auth = string(decoded) }
			method, password, ok := strings.Cut(auth, ":")
			if !ok || method == "" || password == "" { return nil, fmt.Errorf("Shadowsocks 认证信息无效") }
			p.Extra["cipher"], p.Extra["password"] = method, password
			payload = hostpart
		} else {
			decoded, err := decodeProxyBase64(payload)
			if err != nil { return nil, fmt.Errorf("Shadowsocks URI 缺少认证信息") }
			decodedText := string(decoded)
			at = strings.LastIndex(decodedText, "@")
			if at < 0 { return nil, fmt.Errorf("Shadowsocks 认证信息无效") }
			auth := decodedText[:at]
			method, password, ok := strings.Cut(auth, ":")
			if !ok || method == "" || password == "" { return nil, fmt.Errorf("Shadowsocks 认证信息无效") }
			p.Extra["cipher"], p.Extra["password"] = method, password
			payload = decodedText[at+1:]
		}
		parsed, err := url.Parse("ss://" + payload)
		if err != nil || parsed.Hostname() == "" { return nil, fmt.Errorf("Shadowsocks URI 无效") }
		port, portErr := strconv.Atoi(parsed.Port())
		if portErr != nil || port < 1 || port > 65535 { return nil, fmt.Errorf("Shadowsocks 端口无效") }
		p.Server, p.Port = parsed.Hostname(), port
		if plugin := queryValues.Get("plugin"); plugin != "" {
			pluginName, pluginOpts, pluginErr := parseShadowsocksPlugin(plugin)
			if pluginErr != nil { return nil, pluginErr }
			p.Extra["plugin"], p.Extra["plugin-opts"] = pluginName, pluginOpts
		}

	} else {
		parsed, err := url.Parse(line)
		if err != nil {
			return nil, fmt.Errorf("代理 URI 无效")
		}
		p.Server = parsed.Hostname()
		port, portErr := strconv.Atoi(parsed.Port())
		if portErr != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("端口无效")
		}
		p.Port = port
		if parsed.User != nil {
			user := parsed.User.Username()
			password, hasPassword := parsed.User.Password()
			switch p.Type {
			case "socks5", "http":
				if user != "" {
					p.Extra["username"] = user
				}
				if hasPassword {
					p.Extra["password"] = password
				}
			case "trojan":
				p.Extra["password"] = user
			case "vless", "vmess":
				if user != "" {
					p.Extra["uuid"] = user
				}
			}
		}
		query := parsed.Query()
		if value := query.Get("type"); value != "" {
			p.Extra["network"] = value
		}
		security := strings.ToLower(query.Get("security"))
		if security == "tls" || security == "reality" || query.Get("tls") == "true" {
			p.Extra["tls"] = true
		}
		if sni := query.Get("sni"); sni != "" {
			p.Extra["servername"] = sni
		} else if sni := query.Get("peer"); sni != "" {
			p.Extra["servername"] = sni
		}
		if fp := query.Get("fp"); fp != "" {
			p.Extra["client-fingerprint"] = fp
		}
		if security == "reality" {
			reality := map[string]any{}
			if publicKey := query.Get("pbk"); publicKey != "" { reality["public-key"] = publicKey }
			if shortID := query.Get("sid"); shortID != "" { reality["short-id"] = shortID }
			if len(reality) > 0 { p.Extra["reality-opts"] = reality }
		}
		if flow := query.Get("flow"); flow != "" {
			p.Extra["flow"] = flow
		}
		if network := query.Get("type"); network == "ws" {
			ws := map[string]any{}
			if path := query.Get("path"); path != "" {
				ws["path"] = path
			}
			if host := query.Get("host"); host != "" {
				ws["headers"] = map[string]any{"Host": host}
			}
			p.Extra["ws-opts"] = ws
		} else if network == "grpc" {
			if service := query.Get("serviceName"); service != "" {
				p.Extra["grpc-opts"] = map[string]any{"grpc-service-name": service}
			}
		}
		if method := query.Get("encryption"); method != "" {
			p.Extra["encryption"] = method
		}
		if cipher := query.Get("method"); cipher != "" {
			p.Extra["cipher"] = cipher
		}
		if p.Type == "ss" {
			if parsed.User != nil {
				credential, _ := parsed.User.Password()
				raw := parsed.User.Username()
				if decoded, err := decodeProxyBase64(raw); err == nil {
					raw = string(decoded)
				}
				method, password, ok := strings.Cut(raw, ":")
				if ok {
					p.Extra["cipher"], p.Extra["password"] = method, password
				} else if credential != "" {
					p.Extra["password"] = credential
				}
			}
		}
	}
	if p.Server == "" || p.Port < 1 || p.Port > 65535 {
		return nil, fmt.Errorf("服务器或端口无效")
	}
	if p.Name == "" {
		p.Name = fmt.Sprintf("%s-%s:%d", p.Type, p.Server, p.Port)
	}
	if p.Type == "vless" || p.Type == "vmess" || p.Type == "trojan" || p.Type == "socks5" {
		p.Extra["udp"] = true
	}
	return p, nil
}

func parseProxyImportContent(content string) ([]*Proxy, []string) {
	trimmed := strings.TrimSpace(content)
	if trimmed == "" {
		return nil, []string{"导入内容为空"}
	}
	if strings.HasPrefix(trimmed, "{") {
		var input struct {
			Protocol       string `json:"protocol"`
			Authentication struct {
				Enabled  bool   `json:"enabled"`
				Username string `json:"username"`
				Password string `json:"password"`
			} `json:"authentication"`
			Servers []struct {
				Server     string `json:"server"`
				Address    string `json:"address"`
				Port       int    `json:"port"`
				Username   string `json:"username"`
				Password   string `json:"password"`
				UDP        bool   `json:"udp"`
				Name       string `json:"name"`
				Remarks    string `json:"remarks"`
				VmessLink  string `json:"vmess_link"`
				UUID       string `json:"uuid"`
				ID         string `json:"id"`
				AlterID    int    `json:"alterId"`
				Cipher     string `json:"cipher"`
				Security   string `json:"security"`
				Network    string `json:"network"`
				TLS        bool   `json:"tls"`
				ServerName string `json:"servername"`
				SNI        string `json:"sni"`
				Host       string `json:"host"`
				Path       string `json:"path"`
			} `json:"servers"`
		}
		if err := json.Unmarshal([]byte(trimmed), &input); err != nil {
			return nil, []string{"JSON 文件格式错误: " + err.Error()}
		}
		protocol := strings.ToLower(strings.TrimSpace(input.Protocol))
		if len(input.Servers) == 0 {
			return nil, []string{"JSON 文件缺少 servers 节点"}
		}
		// Legacy v2rayN exports omit a top-level protocol and use address/id/
		// alterId/security/network fields instead of server/type/protocol.
		if protocol == "" {
			for _, server := range input.Servers {
				if strings.TrimSpace(server.ID) != "" || strings.TrimSpace(server.UUID) != "" {
					if strings.TrimSpace(server.Network) != "" || server.AlterID > 0 {
						protocol = "vmess"
						break
					}
				}
			}
		}
		if protocol == "" {
			return nil, []string{"JSON 文件缺少 protocol，且无法根据节点字段识别代理协议"}
		}
		proxies := make([]*Proxy, 0, len(input.Servers))
		var failures []string
		for i, server := range input.Servers {
			serverAddress := strings.TrimSpace(server.Server)
			if serverAddress == "" { serverAddress = strings.TrimSpace(server.Address) }
			p := &Proxy{Mode: "rule", Type: protocol, Server: serverAddress, Port: server.Port, SourceCIDR: "0.0.0.0/0", Enabled: true, Extra: map[string]any{}}
			p.Name = strings.TrimSpace(server.Name)
			if p.Name == "" { p.Name = strings.TrimSpace(server.Remarks) }
			// Some provider JSON formats include a complete vmess:// URI per server.
			// Parse that URI through the same tested path used by text imports so UUID,
			// cipher, transport, WebSocket path/Host and TLS/SNI are not discarded.
			if protocol == "vmess" && strings.TrimSpace(server.VmessLink) != "" {
				parsed, err := parseProxyLine(strings.TrimSpace(server.VmessLink))
				if err != nil {
					failures = append(failures, fmt.Sprintf("第 %d 个节点 VMess 链接无效: %s", i+1, err))
					continue
				}
				p = parsed
				p.Mode = "rule"
				p.SourceCIDR = "0.0.0.0/0"
				p.Enabled = true
				if name := strings.TrimSpace(server.Name); name != "" {
					p.Name = name
				}
			} else {
				if p.Name == "" {
					p.Name = fmt.Sprintf("%s-%s:%d", protocol, p.Server, p.Port)
				}
				if protocol == "vmess" {
					uuid := strings.TrimSpace(server.UUID)
					if uuid == "" { uuid = strings.TrimSpace(server.ID) }
					if uuid != "" { p.Extra["uuid"] = uuid }
					if server.AlterID >= 0 {
						p.Extra["alterId"] = server.AlterID
					}
					cipher := strings.TrimSpace(server.Cipher)
					if cipher == "" { cipher = strings.TrimSpace(server.Security) }
					if cipher == "" { cipher = "auto" }
					p.Extra["cipher"] = cipher
					if network := strings.TrimSpace(server.Network); network != "" {
						p.Extra["network"] = network
					}
					if server.TLS {
						p.Extra["tls"] = true
					}
					serverName := strings.TrimSpace(server.ServerName)
					if serverName == "" {
						serverName = strings.TrimSpace(server.SNI)
					}
					if serverName != "" {
						p.Extra["servername"] = serverName
					}
					if strings.EqualFold(strings.TrimSpace(server.Network), "ws") {
						ws := map[string]any{}
						if path := strings.TrimSpace(server.Path); path != "" {
							ws["path"] = path
						}
						if host := strings.TrimSpace(server.Host); host != "" {
							ws["headers"] = map[string]any{"Host": host}
						}
						p.Extra["ws-opts"] = ws
					}
				}
			}
			username, password := server.Username, server.Password
			if username == "" && password == "" && input.Authentication.Enabled {
				username, password = input.Authentication.Username, input.Authentication.Password
			}
			if username != "" {
				p.Extra["username"] = username
			}
			if password != "" {
				p.Extra["password"] = password
			}
			// Preserve URI-derived VMess UDP defaults unless JSON explicitly enables UDP.
			if protocol != "vmess" || server.UDP {
				p.Extra["udp"] = server.UDP
			}
			if msg := (&App{}).validateProxy(p); msg != "" {
				failures = append(failures, fmt.Sprintf("第 %d 个节点失败: %s", i+1, msg))
				continue
			}
			proxies = append(proxies, p)
		}
		return proxies, failures
	}
	var proxies []*Proxy
	var failures []string
	lines := strings.Split(strings.ReplaceAll(trimmed, "\r\n", "\n"), "\n")
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		p, err := parseProxyLine(line)
		if err != nil {
			failures = append(failures, fmt.Sprintf("第 %d 行失败: %v", i+1, err))
			continue
		}
		if msg := (&App{}).validateProxy(p); msg != "" {
			failures = append(failures, fmt.Sprintf("第 %d 行失败: %s", i+1, msg))
			continue
		}
		proxies = append(proxies, p)
	}
	return proxies, failures
}

func proxyImportFingerprint(p *Proxy) string {
	if p == nil { return "" }
	extra, _ := json.Marshal(p.Extra)
	payload, _ := json.Marshal(struct {
		Type string `json:"type"`
		Server string `json:"server"`
		Port int `json:"port"`
		Extra json.RawMessage `json:"extra"`
	}{Type: strings.ToLower(strings.TrimSpace(p.Type)), Server: strings.ToLower(strings.TrimSpace(p.Server)), Port: p.Port, Extra: extra})
	return string(payload)
}

func filterDuplicateProxyImports(existing []Proxy, incoming []*Proxy) (unique []*Proxy, skipped int) {
	seen := make(map[string]struct{}, len(existing)+len(incoming))
	for i := range existing {
		seen[proxyImportFingerprint(&existing[i])] = struct{}{}
	}
	for _, proxy := range incoming {
		key := proxyImportFingerprint(proxy)
		if key == "" { continue }
		if _, ok := seen[key]; ok { skipped++; continue }
		seen[key] = struct{}{}
		unique = append(unique, proxy)
	}
	return unique, skipped
}

func (a *App) handleImportProxies(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Content string `json:"content"`
		MachineCode string `json:"machine_code"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := decode(r, &in); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeErr(w, http.StatusRequestEntityTooLarge, "代理导入请求超过 1 MiB 限制")
		} else {
			writeErr(w, http.StatusBadRequest, "参数错误")
		}
		return
	}
	in.MachineCode = strings.TrimSpace(in.MachineCode)
	if in.MachineCode != "" {
		if in.MachineCode == "__GLOBAL__" || len(in.MachineCode) > 64 || !regexp.MustCompile("^[A-Za-z0-9_-]+$").MatchString(in.MachineCode) {
			writeErr(w, http.StatusBadRequest, "导入关联的节点实例无效")
			return
		}
		settings, err := a.store.GetSettings()
		if err != nil { writeErr(w, http.StatusInternalServerError, "读取实例授权失败"); return }
		if strings.TrimSpace(settings["agent_machine_"+in.MachineCode]) == "" {
			writeErr(w, http.StatusBadRequest, "所选实例尚未授权，不能关联导入代理")
			return
		}
	}
	successCount := 0
	proxies, failReasons := parseProxyImportContent(in.Content)
	for _, p := range proxies { p.MachineCode = in.MachineCode }
	existing, err := a.store.ListProxies()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取现有代理列表失败，未执行导入")
		return
	}
	proxies, skippedCount := filterDuplicateProxyImports(existing, proxies)
	for _, p := range proxies {
		if err := a.store.CreateProxy(p); err != nil {
			p.Name = p.Name + "-" + strconv.FormatInt(time.Now().UnixNano(), 36)
			if err := a.store.CreateProxy(p); err != nil {
				failReasons = append(failReasons, fmt.Sprintf("节点 %q 存入失败", p.Name))
				continue
			}
		}
		successCount++
	}
	msg := "导入完成"
	if skippedCount > 0 {
		msg = fmt.Sprintf("已跳过 %d 条已存在的相同节点", skippedCount)
	}
	if len(failReasons) > 0 {
		msg = strings.Join(failReasons, "; ")
	}
	syncFailed := false
	if successCount > 0 {
		if err := a.syncAuthorizedNodeConfigs(); err != nil {
			syncFailed = true
			msg = strings.TrimSpace(msg + "; 已导入 " + strconv.Itoa(successCount) + " 条，但节点配置同步失败: " + err.Error())
		}
	}
	writeJSON(w, 200, map[string]any{
		"success":     successCount,
		"fail":        len(failReasons),
		"skipped":     skippedCount,
		"sync_failed": syncFailed,
		"message":     msg,
	})
}
