package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const (
	healthcheckMMDBSHA = "4d6e48b9e08fc4e7c5caa7dcda5f12d56648e515dcfc9303954b27c28963dfd9"
	healthcheckGeoSiteSHA = "346e6ea9fe56ad1d72d5b1b9a91cd849fdfae705c09c4c2619e283d53e7fbf4d"
)

func TestMihomoHealthcheckReadinessContract(t *testing.T) {
	tests := []struct {
		name, config, mihomo, dnsFail, aaaaStatus, wantError string
	}{
		{"bound agent with healthy IPv4 and IPv6 DNS", `{"config_exists":true,"config_readable":true,"config_valid":true,"has_token":true,"connected":true}`, "1", "0", "NOERROR", ""},
		{"registration pending remains not ready", `{"config_exists":false,"config_readable":true,"config_valid":true,"has_token":false,"connected":false}`, "1", "0", "NOERROR", "Registration pending"},
		{"Mihomo process is mandatory", `{"config_exists":true,"config_readable":true,"config_valid":true,"has_token":true,"connected":true}`, "0", "0", "NOERROR", "Mihomo process is not running"},
		{"IPv4 DNS probe failure is not ready", `{"config_exists":true,"config_readable":true,"config_valid":true,"has_token":true,"connected":true}`, "1", "1", "NOERROR", "UDP A returned no valid address"},
		{"AAAA NOERROR NODATA is valid", `{"config_exists":true,"config_readable":true,"config_valid":true,"has_token":true,"connected":true}`, "1", "0", "NOERROR", ""},
		{"AAAA NXDOMAIN is rejected for known existing domain", `{"config_exists":true,"config_readable":true,"config_valid":true,"has_token":true,"connected":true}`, "1", "0", "NXDOMAIN", "UDP AAAA returned no valid DNS response"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			output, err := runMihomoHealthcheckFixture(t, tc.config, tc.mihomo, tc.dnsFail, tc.aaaaStatus)
			if tc.wantError == "" {
				if err != nil { t.Fatalf("healthcheck unexpectedly failed: %v\n%s", err, output) }
				return
			}
			if err == nil || !strings.Contains(output, tc.wantError) {
				t.Fatalf("healthcheck error = %v, output = %q; want %q", err, output, tc.wantError)
			}
		})
	}
}

func runMihomoHealthcheckFixture(t *testing.T, agentConfig, mihomo, dnsFail, aaaaStatus string) (string, error) {
	t.Helper()
	root := t.TempDir()
	dataDir, binDir := filepath.Join(root, "data"), filepath.Join(root, "bin")
	if err := os.MkdirAll(dataDir, 0700); err != nil { t.Fatal(err) }
	if err := os.MkdirAll(binDir, 0700); err != nil { t.Fatal(err) }
	if err := os.WriteFile(filepath.Join(dataDir, "config.yaml"), []byte("dns:\n  ipv6: true\n  listen: 127.0.0.1:5353\n"), 0600); err != nil { t.Fatal(err) }
	for _, name := range []string{"Country.mmdb", "GeoSite.dat"} {
		if err := os.WriteFile(filepath.Join(dataDir, name), []byte("fixture"), 0600); err != nil { t.Fatal(err) }
	}
	mmdb := "state=ready\nexpected_sha256="+healthcheckMMDBSHA+"\nactual_sha256="+healthcheckMMDBSHA+"\n"
	geo := "state=ready\nexpected_sha256="+healthcheckGeoSiteSHA+"\nactual_sha256="+healthcheckGeoSiteSHA+"\n"
	if err := os.WriteFile(filepath.Join(dataDir, "mmdb-bootstrap.status"), []byte(mmdb), 0600); err != nil { t.Fatal(err) }
	if err := os.WriteFile(filepath.Join(dataDir, "geosite-bootstrap.status"), []byte(geo), 0600); err != nil { t.Fatal(err) }

	stubs := map[string]string{
		"wget": "#!/bin/sh\nprintf '%s\\n' \"$MOCK_AGENT_CONFIG\"\n",
		"sha256sum": "#!/bin/sh\ncase \"$1\" in */Country.mmdb) printf '%s  %s\\n' \"$MOCK_MMDB_SHA\" \"$1\" ;; *) printf '%s  %s\\n' \"$MOCK_GEOSITE_SHA\" \"$1\" ;; esac\n",
		"pidof": "#!/bin/sh\n[ \"$1\" = mihomo ] && [ \"$MOCK_MIHOMO\" = 1 ]\n",
		"dig": "#!/bin/sh\n[ \"$MOCK_DNS_FAIL\" != 1 ] || exit 1\nlast=\nfor arg in \"$@\"; do last=\"$arg\"; done\ncase \"$last\" in AAAA) printf ';; ->>HEADER<<- opcode: QUERY, status: %s\\n' \"$MOCK_AAAA_STATUS\" ;; *) printf '192.0.2.1\\n' ;; esac\n",
	}
	for name, body := range stubs {
		if err := os.WriteFile(filepath.Join(binDir, name), []byte(body), 0700); err != nil { t.Fatal(err) }
	}
	cmd := exec.Command("sh", "healthcheck.sh")
	cmd.Env = append(os.Environ(), "PATH="+binDir+":"+os.Getenv("PATH"), "MIHOMO_HOME="+dataDir,
		"MOCK_AGENT_CONFIG="+agentConfig, "MOCK_MMDB_SHA="+healthcheckMMDBSHA,
		"MOCK_GEOSITE_SHA="+healthcheckGeoSiteSHA, "MOCK_MIHOMO="+mihomo,
		"MOCK_DNS_FAIL="+dnsFail, "MOCK_AAAA_STATUS="+aaaaStatus)
	output, err := cmd.CombinedOutput()
	return string(output), err
}
