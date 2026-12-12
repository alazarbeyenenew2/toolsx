package aiassist

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestChatRoutesToEachProviderKind(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch r.URL.Path {
		case "/oa/chat/completions":
			if r.Header.Get("Authorization") != "Bearer k1" {
				t.Errorf("openai auth header missing")
			}
			if msgs := body["messages"].([]any); msgs[0].(map[string]any)["role"] != "system" {
				t.Errorf("system prompt not first message")
			}
			w.Write([]byte(`{"choices":[{"message":{"content":"hi from oa"},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens":4}}`))
		case "/an/messages":
			if r.Header.Get("x-api-key") != "k2" || r.Header.Get("anthropic-version") == "" {
				t.Errorf("anthropic headers missing")
			}
			if _, ok := body["temperature"]; ok {
				t.Errorf("temperature must not be sent to anthropic")
			}
			w.Write([]byte(`{"content":[{"type":"text","text":"hi from an"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":2}}`))
		case "/bad/chat/completions":
			w.WriteHeader(401)
			w.Write([]byte(`{"error":{"message":"bad key"}}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	s := NewService([]ProviderConfig{
		{ID: "oa", Kind: KindOpenAI, BaseURL: srv.URL + "/oa", APIKey: "k1", Models: []string{"m"}},
		{ID: "an", Kind: KindAnthropic, BaseURL: srv.URL + "/an", APIKey: "k2", Models: []string{"c"}},
		{ID: "bad", Kind: KindOpenAI, BaseURL: srv.URL + "/bad", Models: []string{"x"}},
	}, 0)
	temp := 0.2
	res, err := s.Chat(context.Background(), ChatRequest{
		Targets:     []Target{{"oa", "m"}, {"an", "c"}, {"bad", "x"}},
		System:      "sys",
		Messages:    []Message{{Role: "user", Content: "hello"}},
		Temperature: &temp,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res[0].Content != "hi from oa" || res[0].Usage.OutputTokens != 4 {
		t.Errorf("openai result: %+v", res[0])
	}
	if res[1].Content != "hi from an" || res[1].Usage.InputTokens != 1 {
		t.Errorf("anthropic result: %+v", res[1])
	}
	if res[2].Error != "HTTP 401: bad key" {
		t.Errorf("error result: %+v", res[2])
	}
}

func TestChatValidation(t *testing.T) {
	s := NewService([]ProviderConfig{{ID: "oa", Kind: KindOpenAI, BaseURL: "http://x", Models: []string{"m"}}}, 0)
	cases := []ChatRequest{
		{Messages: []Message{{"user", "x"}}},
		{Targets: []Target{{"nope", "m"}}, Messages: []Message{{"user", "x"}}},
		{Targets: []Target{{"oa", "m"}}, Messages: []Message{{"assistant", "x"}}},
		{Targets: []Target{{"oa", "m"}}, Messages: []Message{{"system", "x"}}},
	}
	for i, c := range cases {
		if _, err := s.Chat(context.Background(), c); err == nil {
			t.Errorf("case %d: expected error", i)
		}
	}
}
