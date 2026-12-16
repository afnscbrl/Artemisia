package cli

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"

	"github.com/afnscbrl/Norma/llm"
)

const (
	fireworksBaseURL      = "https://api.fireworks.ai/inference/v1"
	fireworksDefaultModel = "accounts/fireworks/models/glm-5p3-flash"
)

// ProviderProfile is a named LLM access preset switchable at runtime.
type ProviderProfile struct {
	Provider           string `json:"provider"`
	Model              string `json:"model"`
	BaseURL            string `json:"base_url,omitempty"`
	APIKey             string `json:"api_key,omitempty"`
	CodexAuth          string `json:"codex_auth,omitempty"`
	CyberAccessProgram string `json:"cyber_access_program,omitempty"`
}

// providerProfiles merges configured profiles onto the built-in
// opencode/codex/fireworks presets. Configured entries win; partial entries
// inherit the built-in values.
func (c Config) providerProfiles() map[string]ProviderProfile {
	profiles := map[string]ProviderProfile{
		"opencode":  {Provider: "openai", Model: "deepseek-v4.1-flash", BaseURL: "https://opencode.ai/inference/go/v1"},
		"codex":     {Provider: "codex", Model: "gpt-6-sol"},
		"fireworks": {Provider: "fireworks", Model: fireworksDefaultModel, BaseURL: fireworksBaseURL, APIKey: fireworksAPIKey()},
	}
	// Keep the model/base URL of the session that is already on OpenCode.
	if strings.Contains(strings.ToLower(c.BaseURL), "opencode.ai") {
		p := profiles["opencode"]
		if strings.TrimSpace(c.Model) != "" {
			p.Model = c.Model
		}
		if strings.TrimSpace(c.BaseURL) != "" {
			p.BaseURL = c.BaseURL
		}
		profiles["opencode"] = p
	}
	if isFireworks(c.Provider, c.BaseURL) {
		p := profiles["fireworks"]
		if strings.TrimSpace(c.Model) != "" {
			p.Model = c.Model
		}
		if strings.TrimSpace(c.BaseURL) != "" {
			p.BaseURL = c.BaseURL
		}
		if key := fireworksAPIKey(); key != "" {
			p.APIKey = key
		} else if strings.TrimSpace(c.APIKey) != "" {
			p.APIKey = c.APIKey
		}
		profiles["fireworks"] = p
	}
	for name, p := range c.Providers {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		base := profiles[name]
		if strings.TrimSpace(p.Provider) == "" {
			p.Provider = base.Provider
		}
		if strings.TrimSpace(p.Model) == "" {
			p.Model = base.Model
		}
		if strings.TrimSpace(p.BaseURL) == "" {
			p.BaseURL = base.BaseURL
		}
		if isFireworks(p.Provider, p.BaseURL) {
			if strings.TrimSpace(p.BaseURL) == "" {
				p.BaseURL = fireworksBaseURL
			}
			if strings.TrimSpace(p.APIKey) == "" {
				p.APIKey = fireworksAPIKey()
			}
		}
		if strings.TrimSpace(p.APIKey) == "" {
			p.APIKey = c.APIKey
		}
		profiles[name] = p
	}
	return profiles
}

func (c Config) providerProfileNames() []string {
	profiles := c.providerProfiles()
	names := make([]string, 0, len(profiles))
	for n := range profiles {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

func providerLabel(cfg Config) string {
	p := strings.ToLower(strings.TrimSpace(cfg.Provider))
	model := strings.TrimSpace(cfg.Model)
	if p == "" {
		return model
	}
	if model == "" {
		return p
	}
	return p + "/" + model
}

func modelName(cfg Config) string {
	if model := strings.TrimSpace(cfg.Model); model != "" {
		return model
	}
	return "(no model)"
}

func isFireworks(provider, baseURL string) bool {
	return strings.EqualFold(strings.TrimSpace(provider), "fireworks") ||
		strings.Contains(strings.ToLower(baseURL), "fireworks.ai")
}

func fireworksAPIKey() string {
	return strings.TrimSpace(os.Getenv("FIREWORKS_API_KEY"))
}

func resolveProviderAuth(cfg Config) (providerName, baseURL, apiKey string) {
	providerName = strings.ToLower(strings.TrimSpace(cfg.Provider))
	baseURL = strings.TrimSpace(cfg.BaseURL)
	apiKey = strings.TrimSpace(cfg.APIKey)
	if providerName == "" {
		providerName = string(llm.FormatAnthropic)
	}
	fireworks := isFireworks(providerName, baseURL)
	if fireworks {
		if providerName == "fireworks" {
			providerName = string(llm.FormatOpenAI)
		}
		if baseURL == "" {
			baseURL = fireworksBaseURL
		}
		if apiKey == "" {
			apiKey = fireworksAPIKey()
		}
	}
	if apiKey == "" && !fireworks && strings.Contains(strings.ToLower(baseURL), "opencode.ai") {
		apiKey = strings.TrimSpace(os.Getenv("OPENCODE_API_KEY"))
	}
	if apiKey == "" && !fireworks {
		switch providerName {
		case string(llm.FormatAnthropic):
			apiKey = strings.TrimSpace(os.Getenv("ANTHROPIC_API_KEY"))
		case string(llm.FormatOpenAI), string(llm.FormatOpenAIResponses):
			apiKey = strings.TrimSpace(os.Getenv("OPENAI_API_KEY"))
		}
	}
	return providerName, baseURL, apiKey
}

func (c Config) withProviderProfile(p ProviderProfile) Config {
	trial := c
	trial.Provider = p.Provider
	trial.Model = p.Model
	trial.BaseURL = p.BaseURL
	if strings.TrimSpace(p.APIKey) != "" {
		trial.APIKey = p.APIKey
	} else if isFireworks(p.Provider, p.BaseURL) {
		trial.APIKey = ""
	}
	trial.CodexAuth = p.CodexAuth
	trial.CyberAccessProgram = p.CyberAccessProgram
	return trial
}

// buildProvider creates the underlying LLM provider from cfg: the Codex
// ChatGPT backend, or an OpenAI/Anthropic wire format with the custom client
// needed for OpenCode headers and the Daybreak access program.
func buildProvider(cfg Config, sessionID string) (llm.Provider, error) {
	providerName, baseURL, apiKey := resolveProviderAuth(cfg)
	var (
		prov llm.Provider
		err  error
	)
	if providerName == "codex" {
		prov, err = newCodexProvider(cfg, sessionID)
	} else {
		provCfg := llm.Config{
			Format:  llm.Format(providerName),
			Model:   cfg.Model,
			BaseURL: baseURL,
			APIKey:  apiKey,
			Proxy:   cfg.LLMProxy,
		}
		program := normalizeCyberProgram(cfg.CyberAccessProgram)
		isResponses := providerName == string(llm.FormatOpenAIResponses)
		isOpenCode := strings.Contains(strings.ToLower(baseURL), "opencode.ai")
		if isOpenCode || (isResponses && program != "") {
			var client *http.Client
			if isOpenCode {
				client = modelHTTPClient(baseURL, cfg.LLMProxy, sessionID)
			} else {
				client = &http.Client{Transport: transportWithProxy(cfg.LLMProxy)}
			}
			if isResponses && program != "" {
				client.Transport = accessProgramRoundTripper{base: client.Transport, program: program}
			}
			provCfg.HTTPClient = client
			provCfg.Proxy = "" // the custom client already applies the proxy
		}
		prov, err = llm.NewProvider(provCfg)
	}
	if err != nil {
		return nil, err
	}
	if omitsTemperature(providerName) {
		prov = &noTemperatureProvider{inner: prov}
	}
	return prov, nil
}

// omitsTemperature reports whether the wire format/provider rejects or ignores
// a caller-supplied temperature (OpenAI reasoning models and the Codex backend
// are strict about it), so the harness must not send the field at all.
func omitsTemperature(provider string) bool {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case string(llm.FormatOpenAI), string(llm.FormatOpenAIResponses), "codex":
		return true
	}
	return false
}

// noTemperatureProvider strips temperature from every completion request before
// it reaches an OpenAI/Codex provider.
type noTemperatureProvider struct {
	inner llm.Provider
}

func (p *noTemperatureProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	req.Temperature = nil
	return p.inner.Stream(ctx, req)
}

func (p *noTemperatureProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	req.Temperature = nil
	return p.inner.Complete(ctx, req)
}

// switchableProvider is a stable llm.Provider whose backing implementation can
// be swapped at runtime (e.g. /model, /provider) while sessions keep using it.
type switchableProvider struct {
	mu    sync.RWMutex
	inner llm.Provider
	label string

	usageMu sync.Mutex
	usage   llm.Usage
}

func newSwitchableProvider(inner llm.Provider, label string) *switchableProvider {
	return &switchableProvider{inner: inner, label: label}
}

func (s *switchableProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	s.mu.RLock()
	p := s.inner
	s.mu.RUnlock()
	return func(yield func(llm.StreamEvent, error) bool) {
		var usage llm.Usage
		defer func() { s.addUsage(usage) }()
		for ev, err := range p.Stream(ctx, req) {
			switch ev.Type {
			case llm.SEMessageStart:
				usage.Add(ev.Usage)
			case llm.SEMessageDelta:
				usage.MergeEcho(ev.Usage)
			}
			if !yield(ev, err) {
				return
			}
		}
	}
}

func (s *switchableProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	s.mu.RLock()
	p := s.inner
	s.mu.RUnlock()
	msg, stop, usage, err := p.Complete(ctx, req)
	s.addUsage(usage)
	return msg, stop, usage, err
}

func (s *switchableProvider) addUsage(u llm.Usage) {
	if u == (llm.Usage{}) {
		return
	}
	s.usageMu.Lock()
	s.usage.Add(u)
	s.usageMu.Unlock()
}

// Usage returns the total provider usage observed by this process: the main
// session, /chat turns, the planner and every worker.
func (s *switchableProvider) Usage() llm.Usage {
	if s == nil {
		return llm.Usage{}
	}
	s.usageMu.Lock()
	defer s.usageMu.Unlock()
	return s.usage
}

// Swap replaces the backing provider (safe for concurrent sessions).
func (s *switchableProvider) Swap(p llm.Provider, label string) {
	if p == nil {
		return
	}
	s.mu.Lock()
	s.inner = p
	s.label = label
	s.mu.Unlock()
}

// Label reports the current provider label (e.g. "openai/gpt-4o").
func (s *switchableProvider) Label() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.label
}

func (h *app) applyProviderConfig(trial Config, label string) error {
	prov, err := buildProvider(trial, h.sessionID)
	if err != nil {
		return err
	}
	h.swapper.Swap(prov, label)
	h.cfg.Provider = trial.Provider
	h.cfg.Model = trial.Model
	h.cfg.BaseURL = trial.BaseURL
	h.cfg.APIKey = trial.APIKey
	h.cfg.CodexAuth = trial.CodexAuth
	h.cfg.CyberAccessProgram = trial.CyberAccessProgram
	return nil
}

// SetModel rebuilds the provider with a new model for the current access and
// swaps it in. Sessions and workers using the switchable provider pick it up on
// their next call.
func (h *app) SetModel(model string) error {
	model = strings.TrimSpace(model)
	if model == "" {
		return errors.New("usage: /model <model-id>")
	}
	trial := h.cfg
	trial.Model = model
	return h.applyProviderConfig(trial, providerLabel(trial))
}

// SetProviderProfile switches to a named access profile (opencode, codex, ...).
func (h *app) SetProviderProfile(name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("usage: /provider <name>")
	}
	profiles := h.cfg.providerProfiles()
	p, ok := profiles[name]
	if !ok {
		return fmt.Errorf("unknown provider %q (have: %s)", name, strings.Join(h.cfg.providerProfileNames(), ", "))
	}
	trial := h.cfg.withProviderProfile(p)
	return h.applyProviderConfig(trial, name+" ("+providerLabel(trial)+")")
}

// SelectModelChoice switches to the provider/model chosen from /models.
func (h *app) SelectModelChoice(choice ModelChoice) error {
	model := strings.TrimSpace(choice.Model)
	if model == "" {
		return errors.New("empty model")
	}
	trial := h.cfg
	label := providerLabel(trial)
	if choice.Profile != "" {
		profiles := h.cfg.providerProfiles()
		p, ok := profiles[choice.Profile]
		if !ok {
			return fmt.Errorf("unknown provider profile %q", choice.Profile)
		}
		trial = h.cfg.withProviderProfile(p)
	}
	trial.Model = model
	if choice.Profile != "" {
		label = choice.Profile + " (" + providerLabel(trial) + ")"
	} else {
		label = providerLabel(trial)
	}
	return h.applyProviderConfig(trial, label)
}

// TotalUsage returns the session-wide provider usage (main, chat, planner and
// workers), falling back to the main session when no switchable provider exists.
func (h *app) TotalUsage() llm.Usage {
	if h == nil {
		return llm.Usage{}
	}
	if h.swapper != nil {
		return h.swapper.Usage()
	}
	if h.sess != nil {
		return h.sess.Usage()
	}
	return llm.Usage{}
}

// ProviderProfileNames lists the switchable access profiles.
func (h *app) ProviderProfileNames() []string { return h.cfg.providerProfileNames() }

// ProviderProfiles returns the switchable access profiles.
func (h *app) ProviderProfiles() map[string]ProviderProfile { return h.cfg.providerProfiles() }
