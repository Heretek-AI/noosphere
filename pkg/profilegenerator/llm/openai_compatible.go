package llm

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
)

// openAICompatibleClient talks to an OpenAI-compatible /v1/chat/completions
// endpoint supplied by the operator through NOOSPHERE_AI_BASE_URL.
type openAICompatibleClient struct {
	apiKey     string
	baseURL    string
	httpClient *http.Client
}

func (c *openAICompatibleClient) apiBase() string {
	if strings.HasSuffix(c.baseURL, "/v1") {
		return c.baseURL
	}
	return c.baseURL + "/v1"
}

func (c *openAICompatibleClient) headers() map[string]string {
	h := map[string]string{"Content-Type": "application/json"}
	if c.apiKey != "" {
		h["Authorization"] = "Bearer " + c.apiKey
	}
	return h
}

func (c *openAICompatibleClient) mapError(resp *apiResponse) error {
	category := CategoryUnreadable
	switch resp.statusCode {
	case http.StatusUnauthorized:
		category = CategoryInvalidKey
	case http.StatusForbidden:
		category = CategoryNoAccess
	case http.StatusPaymentRequired:
		category = CategoryNoCredits
	case http.StatusTooManyRequests:
		category = CategoryRateLimited
	case http.StatusNotFound:
		category = CategoryModelNotFound
	}
	return &Error{Category: category, StatusCode: resp.statusCode}
}

func (c *openAICompatibleClient) CheckSettings(ctx context.Context, models ...string) (map[string]Category, error) {
	resp, err := send(ctx, c.httpClient, http.MethodGet, c.apiBase()+"/models", nil, c.headers())
	if err != nil {
		return nil, err
	}
	if resp.statusCode != http.StatusOK {
		return nil, c.mapError(resp)
	}
	var list struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(resp.body, &list); err != nil {
		return nil, &Error{Category: CategoryUnreadable, StatusCode: resp.statusCode}
	}
	available := make(map[string]struct{}, len(list.Data))
	for _, m := range list.Data {
		available[m.ID] = struct{}{}
	}
	problems := map[string]Category{}
	for _, model := range models {
		if err := checkModelID(model); err != nil {
			problems[model] = CategoryModelNotFound
			continue
		}
		if len(available) > 0 {
			if _, ok := available[model]; !ok {
				problems[model] = CategoryModelNotFound
			}
		}
	}
	return problems, nil
}

type chatCompletionsRequest struct {
	Model     string        `json:"model"`
	Messages  []chatMessage `json:"messages"`
	MaxTokens int           `json:"max_tokens,omitempty"`
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatCompletionsResponse struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
	} `json:"usage"`
}

func (c *openAICompatibleClient) Prompt(ctx context.Context, req Request) (*Response, error) {
	if err := checkModelID(req.Model); err != nil {
		return nil, err
	}
	return withRetry(ctx, req.RetryBefore, func() (*Response, error) {
		system := strings.TrimSpace(req.CachedSystemPrompt + "\n\n" + req.SystemPrompt)
		user := req.Prompt
		if !req.TextAnswer {
			user += jsonPromptSuffix
		}
		body := chatCompletionsRequest{
			Model:     req.Model,
			MaxTokens: req.MaxOutputTokens,
		}
		if body.MaxTokens == 0 {
			body.MaxTokens = defaultMaxOutputTokens
		}
		if system != "" {
			body.Messages = append(body.Messages, chatMessage{Role: "system", Content: system})
		}
		body.Messages = append(body.Messages, chatMessage{Role: "user", Content: user})
		resp, err := send(ctx, c.httpClient, http.MethodPost, c.apiBase()+"/chat/completions", body, c.headers())
		if err != nil {
			return nil, err
		}
		if resp.statusCode != http.StatusOK {
			return nil, c.mapError(resp)
		}
		var parsed chatCompletionsResponse
		if err := json.Unmarshal(resp.body, &parsed); err != nil || len(parsed.Choices) == 0 {
			return nil, &Error{Category: CategoryUnreadable, StatusCode: resp.statusCode}
		}
		content := strings.TrimSpace(parsed.Choices[0].Message.Content)
		out := &Response{
			Usage: Usage{
				InputTokens:  parsed.Usage.PromptTokens,
				OutputTokens: parsed.Usage.CompletionTokens,
			},
		}
		if req.TextAnswer {
			out.Text = content
			return out, nil
		}
		content = strings.TrimSpace(strings.TrimPrefix(content, "```json"))
		content = strings.TrimSuffix(strings.TrimSpace(strings.TrimSuffix(content, "```")), "```")
		content = strings.TrimSpace(content)
		if !json.Valid([]byte(content)) {
			return nil, &Error{Category: CategoryUnreadable, StatusCode: resp.statusCode, ModelAnswered: true}
		}
		out.JSON = json.RawMessage(content)
		return out, nil
	})
}

var _ Client = (*openAICompatibleClient)(nil)
