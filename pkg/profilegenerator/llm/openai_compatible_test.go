package llm

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOpenAICompatibleClient(t *testing.T) {
	fake, srv := newFakeProvider(t,
		fakeResponse{status: http.StatusOK, body: `{"data":[{"id":"local-model"}]}`},
		fakeResponse{status: http.StatusOK, body: `{"choices":[{"message":{"content":"{\"name\":\"Disable AirDrop\"}"}}],"usage":{"prompt_tokens":12,"completion_tokens":5}}`},
	)
	t.Setenv("NOOSPHERE_AI_BASE_URL", srv.URL)
	client, err := New(ProviderOpenAICompatible, testAPIKey)
	require.NoError(t, err)

	problems, err := client.CheckSettings(t.Context(), "local-model")
	require.NoError(t, err)
	assert.Empty(t, problems)

	resp, err := client.Prompt(t.Context(), Request{Model: "local-model", Prompt: testPrompt})
	require.NoError(t, err)
	assert.JSONEq(t, `{"name":"Disable AirDrop"}`, string(resp.JSON))
	assert.Equal(t, Usage{InputTokens: 12, OutputTokens: 5}, resp.Usage)

	requests := fake.recorded()
	require.Len(t, requests, 2)
	assert.Equal(t, "/v1/models", requests[0].path)
	assert.Equal(t, "/v1/chat/completions", requests[1].path)
	assert.Equal(t, "Bearer "+testAPIKey, requests[1].header.Get("Authorization"))
	body := requests[1].body
	assert.Equal(t, "local-model", body["model"])
	var messages []map[string]any
	raw, _ := json.Marshal(body["messages"])
	require.NoError(t, json.Unmarshal(raw, &messages))
	require.Len(t, messages, 1)
	assert.Equal(t, "user", messages[0]["role"])
	assert.Contains(t, messages[0]["content"], testPrompt)
}
