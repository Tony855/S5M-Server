package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestValidateSupportLinkAcceptsSupportedDestinations(t *testing.T) {
	tests := []struct {
		name string
		link supportLink
	}{
		{name: "telegram", link: supportLink{ID: "tg-main", Type: "telegram", Title: "Telegram", URL: "https://t.me/example", Enabled: true}},
		{name: "whatsapp", link: supportLink{ID: "wa-main", Type: "whatsapp", Title: "WhatsApp", URL: "https://wa.me/123456", Enabled: true}},
		{name: "website", link: supportLink{ID: "site", Type: "website", Title: "Website", URL: "https://support.example.com/help", Enabled: true}},
		{name: "docs", link: supportLink{ID: "docs", Type: "docs", Title: "Docs", URL: "https://docs.example.com", Enabled: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, ok := validateSupportLink(tt.link); !ok {
				t.Fatalf("valid support link was rejected: %#v", tt.link)
			}
		})
	}
}

func TestValidateSupportLinkRejectsUnsafeDestinations(t *testing.T) {
	tests := []supportLink{
		{ID: "tg", Type: "telegram", Title: "Telegram", URL: "http://t.me/example"},
		{ID: "tg", Type: "telegram", Title: "Telegram", URL: "https://t.me.evil.example/example"},
		{ID: "tg", Type: "telegram", Title: "Telegram", URL: "https://user:pass@t.me/example"},
		{ID: "tg", Type: "telegram", Title: "Telegram", URL: "https://t.me:443/example"},
		{ID: "tg", Type: "telegram", Title: "Telegram", URL: "https://t.me/example\r\nX-Test: injected"},
		{ID: "bad id", Type: "telegram", Title: "Telegram", URL: "https://t.me/example"},
		{ID: "unknown", Type: "other", Title: "Other", URL: "https://example.com"},
	}
	for i, link := range tests {
		if _, ok := validateSupportLink(link); ok {
			t.Errorf("unsafe support link %d was accepted: %#v", i, link)
		}
	}
}

func TestConfiguredSupportLinksFiltersDisabledInvalidAndDuplicateEntries(t *testing.T) {
	configured := []supportLink{
		{ID: "tg", Type: "telegram", Title: "Telegram", URL: "https://t.me/first", Enabled: true},
		{ID: "off", Type: "telegram", Title: "Disabled", URL: "https://t.me/disabled", Enabled: false},
		{ID: "tg", Type: "telegram", Title: "Duplicate", URL: "https://t.me/second", Enabled: true},
		{ID: "bad", Type: "telegram", Title: "Invalid", URL: "http://t.me/bad", Enabled: true},
		{ID: "wa", Type: "whatsapp", Title: "WhatsApp", URL: "https://wa.me/123", Enabled: true},
	}
	raw, err := json.Marshal(configured)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("S5M_SUPPORT_LINKS", string(raw))

	got := configuredSupportLinks()
	if len(got) != 2 {
		t.Fatalf("configured links count = %d, want 2: %#v", len(got), got)
	}
	if got[0].URL != "https://t.me/first" || got[1].ID != "wa" {
		t.Fatalf("unexpected filtered links: %#v", got)
	}
}

func TestSupportLinksHandlerRequiresGETAndDisablesCaching(t *testing.T) {
	t.Setenv("S5M_SUPPORT_LINKS", "[]")
	post := httptest.NewRecorder()
	supportLinksHandler(post, httptest.NewRequest(http.MethodPost, "/api/support-links", nil))
	if post.Code != http.StatusMethodNotAllowed || post.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("POST response = %d, Allow=%q", post.Code, post.Header().Get("Allow"))
	}

	get := httptest.NewRecorder()
	supportLinksHandler(get, httptest.NewRequest(http.MethodGet, "/api/support-links", nil))
	if get.Code != http.StatusOK || get.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("GET response = %d, Cache-Control=%q", get.Code, get.Header().Get("Cache-Control"))
	}
}
