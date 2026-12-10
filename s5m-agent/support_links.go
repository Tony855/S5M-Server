package main

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strings"
)

// supportLink is a public, non-secret contact/help destination shown on the
// device registration page. Configuration is supplied as JSON in the Agent env.
type supportLink struct {
	ID          string `json:"id"`
	Type        string `json:"type"`
	Title       string `json:"title"`
	Description string `json:"description,omitempty"`
	URL         string `json:"url"`
	Enabled     bool   `json:"enabled"`
}

func validateSupportLink(link supportLink) (supportLink, bool) {
	link.ID = strings.TrimSpace(link.ID)
	link.Type = strings.ToLower(strings.TrimSpace(link.Type))
	link.Title = strings.TrimSpace(link.Title)
	link.Description = strings.TrimSpace(link.Description)
	if strings.ContainsAny(link.URL, "\r\n") {
		return supportLink{}, false
	}
	link.URL = strings.TrimSpace(link.URL)
	if link.ID == "" || len(link.ID) > 40 || link.Title == "" || len([]rune(link.Title)) > 32 ||
		len([]rune(link.Description)) > 80 || len(link.URL) > 2048 {
		return supportLink{}, false
	}
	for _, ch := range link.ID {
		if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
			(ch >= '0' && ch <= '9') || ch == '-' || ch == '_') {
			return supportLink{}, false
		}
	}
	parsed, err := url.Parse(link.URL)
	if err != nil || !strings.EqualFold(parsed.Scheme, "https") || parsed.User != nil || parsed.Hostname() == "" {
		return supportLink{}, false
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	switch link.Type {
	case "telegram":
		if (host != "t.me" && host != "telegram.me") || parsed.Port() != "" || strings.Trim(parsed.EscapedPath(), "/") == "" {
			return supportLink{}, false
		}
	case "whatsapp":
		if (host != "wa.me" && host != "api.whatsapp.com") || parsed.Port() != "" || strings.Trim(parsed.EscapedPath(), "/") == "" {
			return supportLink{}, false
		}
	case "website", "docs":
	default:
		return supportLink{}, false
	}
	link.URL = parsed.String()
	return link, true
}

func configuredSupportLinks() []supportLink {
	raw := strings.TrimSpace(os.Getenv("S5M_SUPPORT_LINKS"))
	if raw == "" || len(raw) > 32<<10 {
		return nil
	}
	var configured []supportLink
	if err := json.Unmarshal([]byte(raw), &configured); err != nil || len(configured) > 12 {
		return nil
	}
	links := make([]supportLink, 0, len(configured))
	seen := make(map[string]bool, len(configured))
	for _, item := range configured {
		if !item.Enabled {
			continue
		}
		validated, ok := validateSupportLink(item)
		if !ok || seen[validated.ID] {
			continue
		}
		seen[validated.ID] = true
		links = append(links, validated)
	}
	return links
}

func supportLinksHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "仅允许 GET", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	links := configuredSupportLinks()
	if links == nil {
		links = []supportLink{}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"links": links})
}
