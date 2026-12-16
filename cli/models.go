package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/afnscbrl/Norma/llm"
)

type ModelChoice struct {
	Profile  string
	Provider string
	BaseURL  string
	Model    string
	Name     string
}

type fetchedModel struct {
	ID   string
	Name string
}

type modelTarget struct {
	name string
	cfg  Config
}

func targetDisplayName(name string) string {
	if strings.TrimSpace(name) == "" {
		return "active"
	}
	return name
}

func providerConnected(cfg Config) bool {
	providerName, baseURL, apiKey := resolveProviderAuth(cfg)
	if providerName == "codex" {
		_, err := loadCodexAuth(codexAuthPath(cfg.CodexAuth), cfg.LLMProxy)
		return err == nil
	}
	if strings.TrimSpace(apiKey) != "" {
		return true
	}
	lower := strings.ToLower(baseURL)
	return strings.Contains(lower, "localhost") || strings.Contains(lower, "127.0.0.1") || strings.Contains(lower, "[::1]")
}

func (c Config) modelTargets() []modelTarget {
	profiles := c.providerProfiles()
	names := make([]string, 0, len(profiles))
	for name := range profiles {
		names = append(names, name)
	}
	sort.Strings(names)
	identify := func(cfg Config) string {
		providerName, baseURL, apiKey := resolveProviderAuth(cfg)
		return providerName + "\x00" + strings.TrimRight(baseURL, "/") + "\x00" + apiKey
	}
	explicit := map[string]bool{}
	for name := range c.Providers {
		if trimmed := strings.TrimSpace(name); trimmed != "" {
			explicit[trimmed] = true
		}
	}
	activeOpenCode := strings.Contains(strings.ToLower(c.BaseURL), "opencode.ai")
	seen := map[string]bool{}
	targets := make([]modelTarget, 0, len(names)+1)
	for _, name := range names {
		trial := c.withProviderProfile(profiles[name])
		if !providerConnected(trial) {
			continue
		}
		if name == "opencode" && !explicit[name] && !activeOpenCode && strings.TrimSpace(os.Getenv("OPENCODE_API_KEY")) == "" {
			continue
		}
		key := identify(trial)
		if seen[key] {
			continue
		}
		seen[key] = true
		targets = append(targets, modelTarget{name: name, cfg: trial})
	}
	if providerConnected(c) {
		key := identify(c)
		if !seen[key] {
			targets = append(targets, modelTarget{cfg: c})
		}
	}
	return targets
}

func (h *app) ListModelChoices(ctx context.Context) ([]ModelChoice, []string, error) {
	if h == nil {
		return nil, nil, errors.New("app unavailable")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	targets := h.cfg.modelTargets()
	if len(targets) == 0 {
		return nil, nil, errors.New("no connected providers (set an API key or sign in with --codex-login)")
	}
	type outcome struct {
		choices  []ModelChoice
		warnings []string
	}
	outcomes := make([]outcome, len(targets))
	var wg sync.WaitGroup
	for i, target := range targets {
		wg.Add(1)
		go func(i int, target modelTarget) {
			defer wg.Done()
			choices, warnings := modelChoicesForTarget(ctx, target)
			outcomes[i] = outcome{choices: choices, warnings: warnings}
		}(i, target)
	}
	wg.Wait()
	var choices []ModelChoice
	var warnings []string
	for _, out := range outcomes {
		choices = append(choices, out.choices...)
		warnings = append(warnings, out.warnings...)
	}
	return choices, warnings, nil
}

func modelChoicesForTarget(ctx context.Context, target modelTarget) ([]ModelChoice, []string) {
	cfg := target.cfg
	providerName, baseURL, _ := resolveProviderAuth(cfg)
	var models []fetchedModel
	var warnings []string
	if providerName != "codex" {
		fetched, err := fetchProviderModels(ctx, cfg)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s: %v", targetDisplayName(target.name), err))
		} else {
			models = fetched
		}
	}
	configured := strings.TrimSpace(cfg.Model)
	if configured != "" {
		found := false
		for _, m := range models {
			if m.ID == configured {
				found = true
				break
			}
		}
		if !found {
			models = append([]fetchedModel{{ID: configured}}, models...)
		}
	}
	if len(models) == 0 {
		if len(warnings) == 0 {
			warnings = append(warnings, targetDisplayName(target.name)+": no models found")
		}
		return nil, warnings
	}
	provider := strings.TrimSpace(cfg.Provider)
	if provider == "" {
		provider = providerName
	}
	choices := make([]ModelChoice, 0, len(models))
	for _, m := range models {
		choices = append(choices, ModelChoice{
			Profile:  target.name,
			Provider: provider,
			BaseURL:  baseURL,
			Model:    m.ID,
			Name:     m.Name,
		})
	}
	return choices, warnings
}

func fetchProviderModels(ctx context.Context, cfg Config) ([]fetchedModel, error) {
	providerName, baseURL, apiKey := resolveProviderAuth(cfg)
	if providerName == "codex" {
		return nil, errors.New("codex backend does not expose a model catalog")
	}
	client := modelHTTPClient(baseURL, cfg.LLMProxy, "")
	client.Timeout = 20 * time.Second
	if isFireworks(cfg.Provider, baseURL) {
		return fetchFireworksModels(ctx, client, baseURL, apiKey)
	}
	switch providerName {
	case string(llm.FormatAnthropic):
		base := baseURL
		if base == "" {
			base = strings.TrimSpace(os.Getenv("ANTHROPIC_BASE_URL"))
			if base == "" {
				base = "https://api.anthropic.com"
			}
		}
		return fetchAnthropicModels(ctx, client, base, apiKey)
	case string(llm.FormatOpenAI), string(llm.FormatOpenAIResponses):
		base := baseURL
		if base == "" {
			base = strings.TrimSpace(os.Getenv("OPENAI_BASE_URL"))
			if base == "" {
				base = "https://api.openai.com/v1"
			}
		}
		return fetchOpenAIStyleModels(ctx, client, strings.TrimRight(base, "/")+"/models", apiKey)
	default:
		return nil, fmt.Errorf("unknown provider %q", providerName)
	}
}

func fireworksHost(baseURL string) string {
	base := "https://api.fireworks.ai"
	if strings.TrimSpace(baseURL) != "" {
		if u, err := url.Parse(baseURL); err == nil && u.Scheme != "" && u.Host != "" {
			base = u.Scheme + "://" + u.Host
		}
	}
	return strings.TrimRight(base, "/")
}

func fireworksCatalogURL(baseURL string) string {
	return fireworksHost(baseURL) + "/v1/serverless/models?use_cases=coding"
}

func fetchFireworksModels(ctx context.Context, client *http.Client, baseURL, apiKey string) ([]fetchedModel, error) {
	firstErr := error(nil)
	if models, err := fetchOpenAIStyleModels(ctx, client, fireworksCatalogURL(baseURL), apiKey); err == nil {
		return models, nil
	} else {
		firstErr = err
	}
	if models, err := fetchFireworksGatewayModels(ctx, client, fireworksHost(baseURL), apiKey); err == nil {
		return models, nil
	}
	altBase := strings.TrimSpace(baseURL)
	if altBase == "" {
		altBase = fireworksBaseURL
	}
	altURL := strings.TrimRight(altBase, "/") + "/models"
	if models, err := fetchOpenAIStyleModels(ctx, client, altURL, apiKey); err == nil {
		return models, nil
	}
	return nil, firstErr
}

type fireworksGatewayModel struct {
	Name               string `json:"name"`
	DisplayName        string `json:"displayName"`
	Kind               string `json:"kind"`
	SupportsServerless *bool  `json:"supportsServerless"`
}

type fireworksGatewayPage struct {
	Models        []fireworksGatewayModel `json:"models"`
	NextPageToken string                  `json:"nextPageToken"`
}

func fetchFireworksGatewayModels(ctx context.Context, client *http.Client, host, apiKey string) ([]fetchedModel, error) {
	var out []fetchedModel
	seen := map[string]bool{}
	pageToken := ""
	for page := 0; page < 10; page++ {
		endpoint := host + "/v1/accounts/fireworks/models?filter=supports_serverless%3Dtrue&pageSize=200"
		if pageToken != "" {
			endpoint += "&pageToken=" + url.QueryEscape(pageToken)
		}
		headers := map[string]string{}
		if strings.TrimSpace(apiKey) != "" {
			headers["Authorization"] = "Bearer " + apiKey
		}
		raw, err := fetchedModelsRequest(ctx, client, endpoint, headers)
		if err != nil {
			return nil, err
		}
		var doc fireworksGatewayPage
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, fmt.Errorf("decode Fireworks models: %w", err)
		}
		for _, m := range doc.Models {
			id := strings.TrimSpace(m.Name)
			if id == "" || seen[id] {
				continue
			}
			if m.SupportsServerless != nil && !*m.SupportsServerless {
				continue
			}
			kind := strings.ToLower(m.Kind)
			if strings.Contains(kind, "embedding") || strings.Contains(kind, "router") {
				continue
			}
			seen[id] = true
			name := strings.TrimSpace(m.DisplayName)
			if name == id {
				name = ""
			}
			out = append(out, fetchedModel{ID: id, Name: name})
		}
		pageToken = strings.TrimSpace(doc.NextPageToken)
		if pageToken == "" {
			break
		}
	}
	if len(out) == 0 {
		return nil, errors.New("empty Fireworks model catalog")
	}
	return out, nil
}

func fetchedModelsRequest(ctx context.Context, client *http.Client, endpoint string, headers map[string]string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	for k, v := range headers {
		if v != "" {
			req.Header.Set(k, v)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, truncate(strings.TrimSpace(string(raw)), 200))
	}
	return raw, nil
}

func fetchOpenAIStyleModels(ctx context.Context, client *http.Client, endpoint, apiKey string) ([]fetchedModel, error) {
	headers := map[string]string{}
	if strings.TrimSpace(apiKey) != "" {
		headers["Authorization"] = "Bearer " + apiKey
	}
	raw, err := fetchedModelsRequest(ctx, client, endpoint, headers)
	if err != nil {
		return nil, err
	}
	return parseModelList(raw)
}

func fetchAnthropicModels(ctx context.Context, client *http.Client, baseURL, apiKey string) ([]fetchedModel, error) {
	endpoint := strings.TrimRight(baseURL, "/")
	if !strings.HasSuffix(endpoint, "/v1") {
		endpoint += "/v1"
	}
	endpoint += "/models"
	raw, err := fetchedModelsRequest(ctx, client, endpoint, map[string]string{
		"x-api-key":         apiKey,
		"anthropic-version": "2023-06-01",
	})
	if err != nil {
		return nil, err
	}
	return parseModelList(raw)
}

func parseModelList(raw []byte) ([]fetchedModel, error) {
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("decode model list: %w", err)
	}
	var items []any
	switch v := doc.(type) {
	case []any:
		items = v
	case map[string]any:
		for _, key := range []string{"data", "models", "serverlessModels", "items", "results"} {
			if arr, ok := v[key].([]any); ok {
				items = arr
				break
			}
		}
	}
	var out []fetchedModel
	seen := map[string]bool{}
	add := func(id, name string) {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			return
		}
		seen[id] = true
		name = strings.TrimSpace(name)
		if name == id {
			name = ""
		}
		out = append(out, fetchedModel{ID: id, Name: name})
	}
	for _, item := range items {
		switch it := item.(type) {
		case string:
			add(it, "")
		case map[string]any:
			if typ, _ := it["type"].(string); typ != "" {
				lt := strings.ToLower(strings.TrimSpace(typ))
				switch lt {
				case "embedding", "embeddings", "image", "images", "audio", "video", "moderation", "rerank", "reranker":
					continue
				}
			}
			if kind, _ := it["kind"].(string); strings.EqualFold(strings.TrimSpace(kind), "router") {
				continue
			}
			rawName, _ := it["name"].(string)
			rawName = strings.TrimSpace(rawName)
			idExplicit := firstString(it, "id", "model")
			id := idExplicit
			if id == "" {
				id = rawName
			}
			if strings.Contains(rawName, "accounts/") {
				id = rawName
			}
			if id == "" {
				continue
			}
			name := firstString(it, "display_name", "displayName")
			if name == "" && idExplicit != "" && rawName != "" && rawName != id && !strings.Contains(rawName, "/") {
				name = rawName
			}
			add(id, name)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("empty model list")
	}
	return out, nil
}

func firstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func filterModelChoices(choices []ModelChoice, filter string) []ModelChoice {
	filter = strings.ToLower(strings.TrimSpace(filter))
	if filter == "" {
		return choices
	}
	out := make([]ModelChoice, 0, len(choices))
	for _, c := range choices {
		hay := strings.ToLower(strings.Join([]string{c.Profile, c.Provider, c.Model, c.Name}, " "))
		if strings.Contains(hay, filter) {
			out = append(out, c)
		}
	}
	return out
}

func sameBaseURL(a, b string) bool {
	return strings.TrimRight(strings.ToLower(strings.TrimSpace(a)), "/") == strings.TrimRight(strings.ToLower(strings.TrimSpace(b)), "/")
}

func modelChoiceIsCurrent(c ModelChoice, cfg Config) bool {
	if c.Model != cfg.Model || !strings.EqualFold(c.Provider, cfg.Provider) {
		return false
	}
	if c.BaseURL == "" || cfg.BaseURL == "" {
		return true
	}
	return sameBaseURL(c.BaseURL, cfg.BaseURL)
}

func currentModelChoiceIndex(choices []ModelChoice, cfg Config) int {
	for i, c := range choices {
		if modelChoiceIsCurrent(c, cfg) {
			return i
		}
	}
	for i, c := range choices {
		if c.Model == cfg.Model {
			return i
		}
	}
	return 0
}

func (m *tuiModel) modelChoiceVisibleRows() int {
	h := m.height - 14
	if h < 3 {
		h = 3
	}
	if h > 24 {
		h = 24
	}
	return h
}

func (m *tuiModel) renderModelChoices(md *modalState, width int) string {
	if md == nil || len(md.ModelChoices) == 0 {
		return stMuted.Render("No models available.")
	}
	cursor := md.ModelCursor
	if cursor < 0 {
		cursor = 0
	}
	if cursor >= len(md.ModelChoices) {
		cursor = len(md.ModelChoices) - 1
	}
	visible := maxInt(1, m.modelChoiceVisibleRows())
	start := 0
	if cursor >= visible {
		start = cursor - visible + 1
	}
	if start+visible > len(md.ModelChoices) {
		start = maxInt(0, len(md.ModelChoices)-visible)
	}
	end := minInt(len(md.ModelChoices), start+visible)
	lineWidth := maxInt(20, width-8)
	var b strings.Builder
	for i := start; i < end; i++ {
		c := md.ModelChoices[i]
		line := fmt.Sprintf("%-10s %-10s %s", truncate(targetDisplayName(c.Profile), 10), truncate(c.Provider, 10), c.Model)
		if c.Name != "" && c.Name != c.Model {
			line += "  " + c.Name
		}
		if modelChoiceIsCurrent(c, m.app.cfg) {
			line += "  (current)"
		}
		line = truncate(line, lineWidth)
		if i == cursor {
			b.WriteString(stAccent.Render("› ") + stAccent.Render(line) + "\n")
		} else {
			b.WriteString("  " + line + "\n")
		}
	}
	if len(md.ModelChoices) > visible {
		fmt.Fprintf(&b, "%s\n", stMuted.Render(fmt.Sprintf("models %d-%d of %d", start+1, end, len(md.ModelChoices))))
	}
	if note := strings.TrimSpace(md.Body); note != "" {
		b.WriteString(stWarn.Render(truncate(note, lineWidth)) + "\n")
	}
	b.WriteString(stMuted.Render("↑/↓: select · enter: use · esc: cancel"))
	return b.String()
}
