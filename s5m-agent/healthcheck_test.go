package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestHealthcheckSupportsSmartDNSDisabledMode(t *testing.T) {
	runHealthcheckFixture(t, true, false)
}

func TestHealthcheckRejectsRunningSmartDNSWhenDisabled(t *testing.T) {
	config := `{"config_exists":true,"config_readable":true,"config_valid":true,"has_token":true,"connected":true}`
	// Only SmartDNS-enabled images enforce the SmartDNS process contract.
	runHealthcheckFixtureWithAgentConfig(t, true, true, false, config, false, false, false, false, false, true)
	runHealthcheckFixtureWithAgentConfig(t, true, true, false, config, false, false, true)
}

func TestHealthcheckRequiresSmartDNSWhenEnabled(t *testing.T) {
	config := `{"config_exists":true,"config_readable":true,"config_valid":true,"has_token":true,"connected":true}`
	// No-SmartDNS and RouterOS images have different process contracts.
	runHealthcheckFixtureWithAgentConfig(t, false, true, true, config, false, false, false, false, false, true)
	runHealthcheckFixtureWithAgentConfig(t, false, true, true, config, false, false, true)
}

func TestSmartDNSDisabledHealthcheckAcceptsNOERRORNODATAForAAAA(t *testing.T) {
	config := `{"config_exists":true,"config_readable":true,"config_valid":true,"has_token":true,"connected":true}`
	// The standalone Mihomo fallback path must use the same valid AAAA response semantics.
	runHealthcheckFixtureWithAgentConfig(t, true, false, true, config, false, false, false, true, false, false, true)
}

func TestSmartDNSHealthcheckAcceptsNOERRORNODATAForAAAA(t *testing.T) {
	config := `{"config_exists":true,"config_readable":true,"config_valid":true,"has_token":true,"connected":true}`
	// NOERROR/NODATA is a valid DNS response even when the queried name has no AAAA record.
	runHealthcheckFixtureWithAgentConfig(t, false, true, true, config, false, false, true, true)
}

func TestSmartDNSHealthcheckRejectsNXDOMAINForMihomoAAAA(t *testing.T) {
	config := `{"config_exists":true,"config_readable":true,"config_valid":true,"has_token":true,"connected":true}`
	// NXDOMAIN is not a healthy response for a known existing domain. NOERROR/NODATA
	// remains acceptable because IPv4-only upstreams may legitimately lack AAAA.
	runHealthcheckFixtureWithAgentConfig(t, false, true, false, config, false, true, true)
}

func TestRouterOSHealthcheckReportsUnboundRegistrationAsNotReady(t *testing.T) {
	config := `{"config_exists":false,"config_readable":true,"config_valid":true,"has_token":false,"connected":false}`
	runHealthcheckFixtureWithAgentConfig(t, false, false, false, config, false, false, false, false, false, false, false, true)
}

func TestRouterOSHealthcheckAllowsBoundAgent(t *testing.T) {
	config := `{"config_exists":true,"config_readable":true,"config_valid":true,"has_token":true,"connected":true}`
	runHealthcheckFixtureWithAgentConfig(t, false, false, true, config, false, false, false, false, false, false, false, true)
}

func TestNoSmartDNSHealthcheckReportsUnboundRegistrationAsNotReady(t *testing.T) {
	config := `{"config_exists":false,"config_readable":true,"config_valid":true,"has_token":false,"connected":false}`
	runHealthcheckFixtureWithAgentConfig(t, false, false, false, config, false, false, false, false, false, false, true)
}

func TestHealthcheckReportsUnboundRegistrationAsNotReadyWithoutSmartDNSListener(t *testing.T) {
	config := `{"config_exists":false,"config_readable":true,"config_valid":true,"has_token":false,"connected":false}`
	// The registration UI remains available, but Docker health must not report DNS-ready.
	runHealthcheckFixtureWithAgentConfig(t, false, false, false, config, true, false, false, false, true)
}

func TestHealthcheckReportsUnboundRegistrationAsNotReadyWithoutMihomoOrSmartDNS(t *testing.T) {
	config := `{"config_exists":false,"config_readable":true,"config_valid":true,"has_token":false,"connected":false}`
	// A clean volume has no DNS route; the container remains running but health is not ready.
	runHealthcheckFixtureWithAgentConfig(t, false, false, false, config, false, false, false, true, true)
}


func TestHealthcheckReportsUnboundNotReadyWhenSmartDNSDisabled(t *testing.T) {
	config := `{"config_exists":false,"config_readable":true,"config_valid":true,"has_token":false,"connected":false}`
	// The disabled-SmartDNS fallback must not bypass the unbound registration gate.
	runHealthcheckFixtureWithAgentConfig(t, true, false, false, config, false, false, false, false, true)
}

func TestHealthcheckRejectsSmartDNSWhileRegistrationPending(t *testing.T) {
	config := `{"config_exists":false,"config_readable":true,"config_valid":true,"has_token":false,"connected":false}`
	runHealthcheckFixtureWithAgentConfig(t, false, true, false, config, true, false, true)
}

func TestHealthcheckReportsBoundAgentWithoutMasterRouteAsNotReady(t *testing.T) {
	config := `{"config_exists":true,"config_readable":true,"config_valid":true,"has_token":true,"connected":false}`
	// A saved token is not production readiness: the controller must deliver a valid proxy route first.
	runHealthcheckFixtureWithAgentConfig(t, false, false, false, config, false, false, true)
}

func runHealthcheckFixture(t *testing.T, disabled, smartDNSRunning bool) {
	t.Helper()
	runHealthcheckFixtureExpected(t, disabled, smartDNSRunning, true)
}

func runHealthcheckFixtureExpected(t *testing.T, disabled, smartDNSRunning, wantSuccess bool) {
	runHealthcheckFixtureWithAgentConfig(t, disabled, smartDNSRunning, wantSuccess,
		`{"config_exists":true,"config_readable":true,"config_valid":true,"has_token":true,"connected":true}`, false)
}

func runHealthcheckFixtureWithAgentConfig(t *testing.T, disabled, smartDNSRunning, wantSuccess bool, agentConfig string, digFail bool, extra ...bool) {
	mockNXDomain := len(extra) > 0 && extra[0]
	smartDNSOnly := len(extra) > 1 && extra[1]
	healthcheckOnly := len(extra) > 4 && extra[4]
	noSmartDNSOnly := len(extra) > 5 && extra[5]
	routerOSOnly := len(extra) > 6 && extra[6]
	t.Helper()
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(dataDir, 0700); err != nil { t.Fatal(err) }
	if err := os.MkdirAll(binDir, 0700); err != nil { t.Fatal(err) }

	configPath := filepath.Join(dataDir, "config.yaml")
	config := "dns:\n  ipv6: true\n  listen: 127.0.0.1:5353\n"
	if err := os.WriteFile(configPath, []byte(config), 0600); err != nil { t.Fatal(err) }
	smartConfigPath := filepath.Join(dataDir, "smartdns.conf")
	smartConfig := "bind 127.0.0.1:6054 -group china-dot\nbind-tcp 127.0.0.1:6054 -group china-dot\nserver-https https://dns.alidns.com/dns-query -host-ip 223.5.5.5 -host-name dns.alidns.com -tls-host-verify dns.alidns.com -group china-dot -exclude-default-group\n"
	if err := os.WriteFile(smartConfigPath, []byte(smartConfig), 0600); err != nil { t.Fatal(err) }

	expectedMMDBSHA := "4d6e48b9e08fc4e7c5caa7dcda5f12d56648e515dcfc9303954b27c28963dfd9"
	expectedGeoSiteSHA := "346e6ea9fe56ad1d72d5b1b9a91cd849fdfae705c09c4c2619e283d53e7fbf4d"
	if err := os.WriteFile(filepath.Join(dataDir, "GeoSite.dat"), []byte("fixture geosite"), 0600); err != nil { t.Fatal(err) }
	geositeStatus := "schema=1\nstate=ready\nexpected_sha256=" + expectedGeoSiteSHA + "\nactual_sha256=" + expectedGeoSiteSHA + "\nsource_commit=58e9d88210c19388870c70ec83ca00980492761e\nreason=already_current\n"
	if err := os.WriteFile(filepath.Join(dataDir, "geosite-bootstrap.status"), []byte(geositeStatus), 0600); err != nil { t.Fatal(err) }
	if err := os.WriteFile(filepath.Join(dataDir, "Country.mmdb"), []byte("fixture mmdb"), 0600); err != nil { t.Fatal(err) }
	mmdbStatus := "schema=1\nstate=ready\nexpected_sha256=" + expectedMMDBSHA + "\nactual_sha256=" + expectedMMDBSHA + "\nprevious_state=already_current\nrelease_id=469995017\nasset_id=835123985\nreason=verified_and_mihomo_config_valid\n"
	if err := os.WriteFile(filepath.Join(dataDir, "mmdb-bootstrap.status"), []byte(mmdbStatus), 0600); err != nil { t.Fatal(err) }

	markerPath := filepath.Join(dataDir, "smartdns.disabled")
	if disabled {
		if err := os.WriteFile(markerPath, []byte("disabled\n"), 0600); err != nil { t.Fatal(err) }
	}

	stubs := map[string]string{
		"wget": "#!/bin/sh\nprintf '%s\\n' \"$MOCK_AGENT_CONFIG\"\nexit 0\n",
		"sha256sum": "#!/bin/sh\ncase \"$1\" in */GeoSite.dat) printf '%s  %s\\n' \"$MOCK_GEOSITE_SHA256\" \"$1\" ;; *) printf '%s  %s\\n' \"$MOCK_MMDB_SHA256\" \"$1\" ;; esac\n",
		"s5m-agent": "#!/bin/sh\n[ \"$MOCK_ROUTE_READY\" = 1 ] && exit 0\nexit 2\n",
		"pidof": "#!/bin/sh\ncase \"$1\" in mihomo) [ \"$MOCK_MIHOMO\" = 1 ] ;; smartdns) [ \"$MOCK_SMARTDNS\" = 1 ] ;; *) exit 1 ;; esac\n",
		"dig": "#!/bin/sh\n[ \"$MOCK_DIG_FAIL\" != 1 ] || exit 1\nport=default\nqtype=\nnoall=0\nprevious=\nfor arg in \"$@\"; do\n  if [ \"$previous\" = -p ]; then port=\"$arg\"; fi\n  case \"$arg\" in A|AAAA) qtype=\"$arg\" ;; +noall) noall=1 ;; esac\n  previous=\"$arg\"\ndone\nif [ \"$MOCK_DNS_NXDOMAIN\" = 1 ] && [ \"$port\" = 5353 ] && [ \"$qtype\" = AAAA ]; then echo ';; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN'; exit 0; fi\nif [ \"$MOCK_DNS_NODATA\" = 1 ] && [ \"$qtype\" = AAAA ] && [ \"$noall\" = 1 ]; then echo ';; ->>HEADER<<- opcode: QUERY, status: NOERROR'; exit 0; fi\ncase \"$qtype\" in AAAA) echo 2001:db8::1 ;; *) echo 192.0.2.1 ;; esac\n",
	}
	for name, content := range stubs {
		path := filepath.Join(binDir, name)
		if err := os.WriteFile(path, []byte(content), 0700); err != nil { t.Fatal(err) }
	}

	scriptNames := []string{"healthcheck.sh", filepath.Join("smartdns", "healthcheck.sh"), "healthcheck-no-smartdns.sh", "healthcheck-routeros.sh"}
	if smartDNSOnly { scriptNames = []string{scriptNames[1]} }
	if healthcheckOnly { scriptNames = []string{scriptNames[0]} }
	if noSmartDNSOnly { scriptNames = []string{scriptNames[2]} }
	if routerOSOnly { scriptNames = []string{scriptNames[3]} }
	for _, scriptName := range scriptNames {
		t.Run(scriptName, func(t *testing.T) {
			script, err := os.ReadFile(scriptName)
			if err != nil { t.Fatal(err) }
			body := strings.ReplaceAll(string(script), "/data/smartdns.disabled", markerPath)
			body = strings.ReplaceAll(body, "/data/config.yaml", configPath)
			body = strings.ReplaceAll(body, "/data/smartdns.conf", smartConfigPath)
			body = strings.ReplaceAll(body, "/app/s5m-agent", filepath.Join(binDir, "s5m-agent"))
			scriptPath := filepath.Join(root, "healthcheck.sh")
			if err := os.WriteFile(scriptPath, []byte(body), 0700); err != nil { t.Fatal(err) }

			cmd := exec.Command("sh", scriptPath)
			cmd.Env = append(os.Environ(),
				"PATH="+binDir+":"+os.Getenv("PATH"),
				"MIHOMO_HOME="+dataDir,
				"MOCK_MMDB_SHA256="+expectedMMDBSHA,
				"MOCK_GEOSITE_SHA256="+expectedGeoSiteSHA,
				"MOCK_SMARTDNS="+map[bool]string{true:"1", false:"0"}[smartDNSRunning],
				"MOCK_MIHOMO="+map[bool]string{true:"0", false:"1"}[len(extra) > 3 && extra[3]],
				"MOCK_AGENT_CONFIG="+agentConfig,
				"MOCK_ROUTE_READY="+map[bool]string{true:"1", false:"0"}[strings.Contains(agentConfig, "\"has_token\":true") && strings.Contains(agentConfig, "\"connected\":true")],
				"MOCK_DIG_FAIL="+map[bool]string{true:"1", false:"0"}[digFail],
				"MOCK_DNS_NXDOMAIN="+map[bool]string{true:"1", false:"0"}[mockNXDomain],
				"MOCK_DNS_NODATA="+map[bool]string{true:"1", false:"0"}[len(extra) == 0 || (len(extra) > 2 && extra[2])],
			)
			output, err := cmd.CombinedOutput()
			if wantSuccess && err != nil {
				t.Fatalf("healthcheck disabled=%v smartDNSRunning=%v failed: %v\n%s", disabled, smartDNSRunning, err, output)
			}
			if !wantSuccess && err == nil {
				t.Fatalf("healthcheck disabled=%v smartDNSRunning=%v unexpectedly succeeded:\n%s", disabled, smartDNSRunning, output)
			}
		})
	}
}
