// Package aiassist sends chat prompts to one or more configured LLM providers
// (OpenAI, Anthropic, OpenRouter, Ollama, or any OpenAI-compatible server) so
// testers can ask several models the same question and compare the answers.
//
// Provider base URLs and API keys come only from server configuration, never
// from API clients, so the endpoint cannot be used as an SSRF relay and keys
// never reach the browser.
package aiassist

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

var (
	ErrInvalid         = errors.New("invalid request")
	ErrUnknownProvider = errors.New("unknown or unconfigured provider")
)

const (
	KindOpenAI    = "openai"    // OpenAI-compatible /chat/completions
	KindAnthropic = "anthropic" // Anthropic Messages API

	MaxTargets       = 6
	MaxMessages      = 200
	MaxPromptBytes   = 400 * 1024
	DefaultMaxTokens = 4096
	requestTimeout   = 4 * time.Minute
	modelsCacheTTL   = 5 * time.Minute
)

// ProviderConfig describes one configured provider.
type ProviderConfig struct {
	ID      string   // stable id used by clients, e.g. "openai"
	Name    string   // display name
	Kind    string   // KindOpenAI or KindAnthropic
	BaseURL string   // e.g. https://api.openai.com/v1
	APIKey  string   // may be empty for local servers (Ollama, LM Studio)
	Models  []string // static list; empty means discover via GET {base}/models
	Local   bool     // runs on infrastructure the user controls
}

// Provider is what clients see.
type Provider struct {
	ID     string   `json:"id"`
	Name   string   `json:"name"`
	Kind   string   `json:"kind"`
	Local  bool     `json:"local"`
	Models []string `json:"models"`
	Error  string   `json:"error,omitempty"`
}

// Message is one chat turn.
type Message struct {
	Role    string `json:"role"` // user | assistant
	Content string `json:"content"`
}

// Target picks a provider and model.
type Target struct {
	Provider string `json:"provider"`
	Model    string `json:"model"`
}

// ChatRequest asks every target the same conversation.
type ChatRequest struct {
	Targets     []Target  `json:"targets"`
	System      string    `json:"system"`
	Messages    []Message `json:"messages"`
	Temperature *float64  `json:"temperature,omitempty"`
	MaxTokens   int       `json:"max_tokens,omitempty"`
}

// Usage is token accounting when the provider reports it.
type Usage struct {
	InputTokens  int `json:"input_tokens"`
	OutputTokens int `json:"output_tokens"`
}

// Result is one target's answer.
type Result struct {
	Provider   string `json:"provider"`
	Model      string `json:"model"`
	Content    string `json:"content"`
	StopReason string `json:"stop_reason,omitempty"`
	Error      string `json:"error,omitempty"`
	DurationMS int64  `json:"duration_ms"`
	Usage      *Usage `json:"usage,omitempty"`
}

type modelCache struct {
	models []string
	at     time.Time
}

// Service routes chat requests to providers.
type Service struct {
	providers []ProviderConfig
	byID      map[string]ProviderConfig
	client    *http.Client
	maxTokens int

	mu    sync.Mutex
	cache map[string]modelCache
}

func NewService(providers []ProviderConfig, maxTokens int) *Service {
	if maxTokens <= 0 {
		maxTokens = DefaultMaxTokens
	}
	s := &Service{providers: providers, byID: map[string]ProviderConfig{}, maxTokens: maxTokens,
		client: &http.Client{Timeout: requestTimeout}, cache: map[string]modelCache{}}
	for _, p := range providers {
		p.BaseURL = strings.TrimRight(p.BaseURL, "/")
		s.byID[p.ID] = p
	}
	for i := range s.providers {
		s.providers[i].BaseURL = strings.TrimRight(s.providers[i].BaseURL, "/")
	}
	return s
}

// Providers lists configured providers and their models.
func (s *Service) Providers(ctx context.Context) []Provider {
	out := make([]Provider, len(s.providers))
	var wg sync.WaitGroup
	for i, p := range s.providers {
		wg.Add(1)
		go func(i int, p ProviderConfig) {
			defer wg.Done()
			models, err := s.models(ctx, p)
			out[i] = Provider{ID: p.ID, Name: p.Name, Kind: p.Kind, Local: p.Local, Models: models}
			if err != nil {
				out[i].Error = err.Error()
			}
			if out[i].Models == nil {
				out[i].Models = []string{}
			}
		}(i, p)
	}
	wg.Wait()
	return out
}

func (s *Service) models(ctx context.Context, p ProviderConfig) ([]string, error) {
	if len(p.Models) > 0 {
		return p.Models, nil
	}
	s.mu.Lock()
	c, ok := s.cache[p.ID]
	s.mu.Unlock()
	if ok && time.Since(c.at) < modelsCacheTTL {
		return c.models, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.BaseURL+"/models", nil)
	if err != nil {
		return nil, err
	}
	s.auth(req, p)
	var body struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	err = s.do(req, &body)
	var models []string
	if err == nil {
		for _, m := range body.Data {
			models = append(models, m.ID)
		}
		sort.Strings(models)
	} else {
		err = fmt.Errorf("model discovery failed: %w", err)
	}
	// Cache successes only, so a provider that was down is retried next time.
	if err == nil {
		s.mu.Lock()
		s.cache[p.ID] = modelCache{models: models, at: time.Now()}
		s.mu.Unlock()
	}
	return models, err
}

// Chat runs the conversation against every target in parallel.
func (s *Service) Chat(ctx context.Context, in ChatRequest) ([]Result, error) {
	if len(in.Targets) == 0 || len(in.Targets) > MaxTargets {
		return nil, fmt.Errorf("%w: choose 1-%d models", ErrInvalid, MaxTargets)
	}
	if len(in.Messages) == 0 || len(in.Messages) > MaxMessages {
		return nil, fmt.Errorf("%w: messages must contain 1-%d turns", ErrInvalid, MaxMessages)
	}
	size := len(in.System)
	for _, m := range in.Messages {
		if m.Role != "user" && m.Role != "assistant" {
			return nil, fmt.Errorf("%w: role must be user or assistant", ErrInvalid)
		}
		size += len(m.Content)
	}
	if size > MaxPromptBytes {
		return nil, fmt.Errorf("%w: prompt exceeds %d KB", ErrInvalid, MaxPromptBytes/1024)
	}
	if in.Messages[len(in.Messages)-1].Role != "user" {
		return nil, fmt.Errorf("%w: last message must be from the user", ErrInvalid)
	}
	for _, t := range in.Targets {
		if _, ok := s.byID[t.Provider]; !ok {
			return nil, fmt.Errorf("%w: %q", ErrUnknownProvider, t.Provider)
		}
		if strings.TrimSpace(t.Model) == "" {
			return nil, fmt.Errorf("%w: model is required", ErrInvalid)
		}
	}
	maxTokens := in.MaxTokens
	if maxTokens <= 0 || maxTokens > 64000 {
		maxTokens = s.maxTokens
	}

	results := make([]Result, len(in.Targets))
	var wg sync.WaitGroup
	for i, t := range in.Targets {
		wg.Add(1)
		go func(i int, t Target) {
			defer wg.Done()
			p := s.byID[t.Provider]
			start := time.Now()
			var r Result
			var err error
			if p.Kind == KindAnthropic {
				r, err = s.chatAnthropic(ctx, p, t.Model, in, maxTokens)
			} else {
				r, err = s.chatOpenAI(ctx, p, t.Model, in, maxTokens)
			}
			r.Provider, r.Model, r.DurationMS = t.Provider, t.Model, time.Since(start).Milliseconds()
			if err != nil {
				r.Error = err.Error()
			}
			results[i] = r
		}(i, t)
	}
	wg.Wait()
	return results, nil
}

func (s *Service) chatOpenAI(ctx context.Context, p ProviderConfig, model string, in ChatRequest, maxTokens int) (Result, error) {
	type msg struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	}
	msgs := make([]msg, 0, len(in.Messages)+1)
	if strings.TrimSpace(in.System) != "" {
		msgs = append(msgs, msg{"system", in.System})
	}
	for _, m := range in.Messages {
		msgs = append(msgs, msg{m.Role, m.Content})
	}
	payload := map[string]any{"model": model, "messages": msgs, "max_tokens": maxTokens}
	if in.Temperature != nil {
		payload["temperature"] = *in.Temperature
	}
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
		Usage *struct {
			PromptTokens     int `json:"prompt_tokens"`
			CompletionTokens int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if err := s.post(ctx, p, p.BaseURL+"/chat/completions", payload, &out); err != nil {
		return Result{}, err
	}
	if len(out.Choices) == 0 {
		return Result{}, errors.New("provider returned no choices")
	}
	r := Result{Content: out.Choices[0].Message.Content, StopReason: out.Choices[0].FinishReason}
	if out.Usage != nil {
		r.Usage = &Usage{InputTokens: out.Usage.PromptTokens, OutputTokens: out.Usage.CompletionTokens}
	}
	return r, nil
}

func (s *Service) chatAnthropic(ctx context.Context, p ProviderConfig, model string, in ChatRequest, maxTokens int) (Result, error) {
	// Current Claude models reject sampling parameters, so temperature is not sent.
	payload := map[string]any{"model": model, "max_tokens": maxTokens, "messages": in.Messages}
	if strings.TrimSpace(in.System) != "" {
		payload["system"] = in.System
	}
	var out struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		StopReason  string `json:"stop_reason"`
		StopDetails *struct {
			Category    string `json:"category"`
			Explanation string `json:"explanation"`
		} `json:"stop_details"`
		Usage *struct {
			InputTokens  int `json:"input_tokens"`
			OutputTokens int `json:"output_tokens"`
		} `json:"usage"`
	}
	if err := s.post(ctx, p, p.BaseURL+"/messages", payload, &out); err != nil {
		return Result{}, err
	}
	var b strings.Builder
	for _, c := range out.Content {
		if c.Type == "text" {
			b.WriteString(c.Text)
		}
	}
	r := Result{Content: b.String(), StopReason: out.StopReason}
	if out.StopReason == "refusal" && out.StopDetails != nil && r.Content == "" {
		r.Content = "[model declined: " + strings.TrimSpace(out.StopDetails.Category+" "+out.StopDetails.Explanation) + "]"
	}
	if out.Usage != nil {
		r.Usage = &Usage{InputTokens: out.Usage.InputTokens, OutputTokens: out.Usage.OutputTokens}
	}
	return r, nil
}

func (s *Service) auth(req *http.Request, p ProviderConfig) {
	if p.Kind == KindAnthropic {
		req.Header.Set("anthropic-version", "2023-06-01")
		if p.APIKey != "" {
			req.Header.Set("x-api-key", p.APIKey)
		}
		return
	}
	if p.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+p.APIKey)
	}
}

func (s *Service) post(ctx context.Context, p ProviderConfig, url string, payload any, out any) error {
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	s.auth(req, p)
	return s.do(req, out)
}

func (s *Service) do(req *http.Request, out any) error {
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, providerError(body))
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	return nil
}

// providerError extracts a readable message from an error body.
func providerError(body []byte) string {
	var e struct {
		Error json.RawMessage `json:"error"`
	}
	if json.Unmarshal(body, &e) == nil && len(e.Error) > 0 {
		var obj struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(e.Error, &obj) == nil && obj.Message != "" {
			return obj.Message
		}
		var str string
		if json.Unmarshal(e.Error, &str) == nil && str != "" {
			return str
		}
	}
	s := strings.TrimSpace(string(body))
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}
