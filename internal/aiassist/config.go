package aiassist

import (
	"strings"

	"wsw/internal/config"
)

// ProvidersFromConfig builds the provider list from WSW_AI_* settings.
func ProvidersFromConfig(c config.Config) []ProviderConfig {
	a := c.AI
	var out []ProviderConfig
	if a.OpenAIAPIKey != "" {
		out = append(out, ProviderConfig{ID: "openai", Name: "OpenAI", Kind: KindOpenAI,
			BaseURL: a.OpenAIBaseURL, APIKey: a.OpenAIAPIKey, Models: splitList(a.OpenAIModels)})
	}
	if a.AnthropicAPIKey != "" {
		out = append(out, ProviderConfig{ID: "anthropic", Name: "Anthropic", Kind: KindAnthropic,
			BaseURL: a.AnthropicBaseURL, APIKey: a.AnthropicAPIKey, Models: splitList(a.AnthropicModels)})
	}
	if a.OpenRouterAPIKey != "" {
		out = append(out, ProviderConfig{ID: "openrouter", Name: "OpenRouter", Kind: KindOpenAI,
			BaseURL: "https://openrouter.ai/api/v1", APIKey: a.OpenRouterAPIKey, Models: splitList(a.OpenRouterModels)})
	}
	if a.OllamaURL != "" {
		out = append(out, ProviderConfig{ID: "ollama", Name: "Ollama (local)", Kind: KindOpenAI, Local: true,
			BaseURL: strings.TrimRight(a.OllamaURL, "/") + "/v1", Models: splitList(a.OllamaModels)})
	}
	if a.CustomBaseURL != "" {
		out = append(out, ProviderConfig{ID: "custom", Name: a.CustomName, Kind: KindOpenAI, Local: true,
			BaseURL: a.CustomBaseURL, APIKey: a.CustomAPIKey, Models: splitList(a.CustomModels)})
	}
	return out
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
