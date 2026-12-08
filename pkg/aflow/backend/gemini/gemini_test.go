// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package gemini

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/syzkaller/pkg/aflow/backend"
	"github.com/stretchr/testify/require"
	"google.golang.org/genai"
)

func TestProviderResolveModels(t *testing.T) {
	tests := []struct {
		name          string
		modelOverride string
		category      backend.ModelCategory
		want          []string
	}{
		{
			name:     "resolves core model pool",
			category: backend.CoreModel,
			want:     []string{"gemini-4-hydrogen", "gemini-3.8-flash"},
		},
		{
			name:     "resolves lightweight model pool",
			category: backend.LightweightModel,
			want:     []string{"gemini-3.8-flash", "gemini-3.7-flash"},
		},
		{
			name:     "resolves deep reasoning model pool",
			category: backend.DeepReasoningModel,
			want:     []string{"gemini-4-carbon", "gemini-4-argon"},
		},
		{
			name:     "returns nil for unrecognized category",
			category: "custom-model",
			want:     nil,
		},
		{
			name:          "respects provider level override",
			modelOverride: "override-model",
			category:      backend.CoreModel,
			want:          []string{"override-model"},
		},
		{
			name:          "respects provider level override even for unrecognized model type",
			modelOverride: "override-model",
			category:      "custom-model",
			want:          []string{"override-model"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			provider := &Provider{modelOverride: tc.modelOverride}
			got := provider.ResolveModels(tc.category)
			if !slices.Equal(got, tc.want) {
				t.Errorf("provider.ResolveModels(%v) = %v, want %v", tc.category, got, tc.want)
			}
		})
	}
}

func TestParseLLMError(t *testing.T) {
	type Test struct {
		resp      *genai.GenerateContentResponse
		inputErr  error
		outputErr error
	}
	tpmError1 := genai.APIError{
		Code: 429,
		// nolint:lll
		Message: `You exceeded your current quota, please check your plan and billing details. For more information on this error, head to: https://ai.google.dev/gemini-api/docs/rate-limits. To monitor your current usage, head to: https://ai.dev/rate-limit. * Quota exceeded for metric: generativelanguage.googleapis.com/generate_content_paid_tier_input_token_count, limit: 1000000, model: gemini-3-flash Please retry in 24.180878813s.`,
	}
	tpmError2 := genai.APIError{
		Code: 429,
		// nolint:lll
		Message: `You exceeded your current quota, please check your plan and billing details. For more information on this error, head to: https://ai.google.dev/gemini-api/docs/rate-limits. To monitor your current usage, head to: https://ai.dev/rate-limit. * Quota exceeded for metric: generativelanguage.googleapis.com/generate_content_paid_tier_input_token_count, limit: 1000000, model: gemini-3-flash Please retry in 24s.`,
	}
	tests := []Test{
		{
			inputErr:  tpmError1,
			outputErr: &backend.RetryError{Delay: 25 * time.Second, Err: tpmError1},
		},
		{
			inputErr:  tpmError2,
			outputErr: &backend.RetryError{Delay: 25 * time.Second, Err: tpmError2},
		},
		{
			inputErr: genai.APIError{
				Code:    429,
				Message: `Resource has been exhausted (e.g. check quota).`,
			},
			outputErr: &backend.RetryError{
				Delay:         30 * time.Second,
				IsExponential: true,
				Err: genai.APIError{
					Code:    429,
					Message: `Resource has been exhausted (e.g. check quota).`,
				},
			},
		},
		{
			inputErr: genai.APIError{
				Code: 429,
				// nolint:lll
				Message: `TPM quota exhausted. No spare capacity is currently available to serve over-limit requests. Please try again later, reduce your request rate or request an increase to your PayGo TPM limit. Details: https://docs.cloud.google.com/gemini-enterprise-agent-platform/models/standard-paygo.`,
			},
			outputErr: &backend.RetryError{
				Delay:         30 * time.Second,
				IsExponential: true,
				Err: genai.APIError{
					Code: 429,
					// nolint:lll
					Message: `TPM quota exhausted. No spare capacity is currently available to serve over-limit requests. Please try again later, reduce your request rate or request an increase to your PayGo TPM limit. Details: https://docs.cloud.google.com/gemini-enterprise-agent-platform/models/standard-paygo.`,
				},
			},
		},
		{
			inputErr: genai.APIError{
				Code: 400,
				// nolint:lll
				Message: `The input token count exceeds the maximum limit for this model. The input token count is 1000001, but the maximum limit is 1000000.`,
			},
			outputErr: &backend.InputTokenOverflowError{
				Err: genai.APIError{
					Code: 400,
					// nolint:lll
					Message: `The input token count exceeds the maximum limit for this model. The input token count is 1000001, but the maximum limit is 1000000.`,
				},
			},
		},
		{
			resp: &genai.GenerateContentResponse{
				Candidates: []*genai.Candidate{
					{
						Content: &genai.Content{
							Parts: []*genai.Part{
								{Thought: true, Text: "thinking..."},
								{Text: "partial output"},
							},
						},
						FinishReason: genai.FinishReasonMaxTokens,
					},
				},
			},
			outputErr: &backend.OutputTokenOverflowError{
				Err: errors.New("MAX_TOKENS"),
			},
		},
		{
			resp: &genai.GenerateContentResponse{
				PromptFeedback: &genai.GenerateContentResponsePromptFeedback{
					BlockReason: genai.BlockedReasonSafety,
				},
			},
			outputErr: &backend.BlockedError{
				Err: errors.New("request blocked: SAFETY"),
			},
		},
		{
			resp: &genai.GenerateContentResponse{
				Candidates: []*genai.Candidate{
					{
						FinishReason: genai.FinishReasonSafety,
					},
				},
			},
			outputErr: &backend.BlockedError{
				Err: errors.New("SAFETY"),
			},
		},
		{
			resp: &genai.GenerateContentResponse{
				Candidates: []*genai.Candidate{
					{
						FinishReason: genai.FinishReasonStop,
					},
				},
			},
			outputErr: &backend.RetryError{
				Delay:         0,
				IsExponential: false,
				Err:           errors.New("STOP"),
			},
		},
		{
			resp: &genai.GenerateContentResponse{
				Candidates: []*genai.Candidate{
					{
						FinishReason: genai.FinishReasonRecitation,
					},
				},
			},
			outputErr: &backend.RetryError{
				Delay:         0,
				IsExponential: false,
				Err:           errors.New("RECITATION"),
			},
		},
		{
			resp: &genai.GenerateContentResponse{
				Candidates: []*genai.Candidate{
					{
						Content: &genai.Content{
							Parts: []*genai.Part{
								{Thought: true, Text: "thinking..."},
							},
						},
						FinishReason: genai.FinishReasonMalformedFunctionCall,
					},
				},
			},
			outputErr: &backend.RetryError{
				Delay:         0,
				IsExponential: false,
				Err:           errors.New("MALFORMED_FUNCTION_CALL"),
			},
		},
		{
			inputErr:  io.ErrUnexpectedEOF,
			outputErr: &backend.RetryError{Delay: time.Second, IsExponential: true, Err: io.ErrUnexpectedEOF},
		},
	}
	for i, test := range tests {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			var err error
			if test.inputErr != nil {
				err = parseLLMError(test.inputErr, "smarty")
			} else if test.resp != nil {
				err = parseLLMResp(test.resp)
			}
			require.Equal(t, test.outputErr, err)
		})
	}
}

func TestParseLLMErrorBackoff(t *testing.T) {
	// Let's verify that RetryErrors are correctly parsed to backoff formats from code.
	err0 := genai.APIError{Code: 503}
	err := parseLLMError(err0, "model")
	var rErr *backend.RetryError
	if !errors.As(err, &rErr) || rErr.Delay != time.Second || !rErr.IsExponential {
		t.Errorf("expected RetryError with 1s exponential delay, got %v", err)
	}
}

func TestToGenaiContentEmptyTextParts(t *testing.T) {
	msg := &backend.Message{
		Role: backend.RoleModel,
		Parts: []backend.Part{
			{Text: ""},                // Completely empty part -> skipped.
			{Text: "", Thought: true}, // Thought part with empty text -> replaced with fallback.
			{Text: "hello"},           // Normal text part -> kept as "hello".
			{FunctionCall: &backend.FunctionCall{Name: "test_tool"}}, // Tool call -> kept.
		},
	}
	got := toGenaiContent(msg)
	require.Equal(t, "model", got.Role)
	require.Len(t, got.Parts, 3)
	require.Equal(t, "<no text generated>", got.Parts[0].Text)
	require.True(t, got.Parts[0].Thought)
	require.Equal(t, "hello", got.Parts[1].Text)
	require.NotNil(t, got.Parts[2].FunctionCall)
	require.Equal(t, "test_tool", got.Parts[2].FunctionCall.Name)
}

func TestToGenaiContentThoughtSignature(t *testing.T) {
	msg := &backend.Message{
		Role: backend.RoleModel,
		Parts: []backend.Part{
			{
				FunctionCall: &backend.FunctionCall{Name: "tool_without_sig"},
			},
			{
				FunctionCall:     &backend.FunctionCall{Name: "tool_with_sig"},
				ThoughtSignature: []byte("custom_sig"),
			},
		},
	}
	got := toGenaiContent(msg)
	require.Len(t, got.Parts, 2)
	require.Equal(t, []byte(skipThoughtSignatureValidator), got.Parts[0].ThoughtSignature)
	require.Equal(t, []byte("custom_sig"), got.Parts[1].ThoughtSignature)
}

func TestProviderAPIKeys(t *testing.T) {
	keys := ParseAPIKeys(" key1\nkey2 \r\n\n\tkey3\n")
	require.Equal(t, []string{"key1", "key2", "key3"}, keys)

	p, err := NewProvider(t.Context(), Config{APIKeys: keys})
	require.NoError(t, err)
	used := map[string]int{}
	for range 2 * len(keys) {
		c, err := p.Client(t.Context())
		require.NoError(t, err)
		used[c.(*client).client.ClientConfig().APIKey]++
	}
	require.Equal(t, map[string]int{"key1": 2, "key2": 2, "key3": 2}, used)
}

// streamOf returns a fake response stream that yields the chunks, each after the delay.
// A nil chunk never arrives: the stream hangs until its context is canceled, as a dead connection would.
func streamOf(delay time.Duration, chunks ...*genai.GenerateContentResponse) func(context.Context) chunkStream {
	return func(ctx context.Context) chunkStream {
		return func(yield func(*genai.GenerateContentResponse, error) bool) {
			for _, chunk := range chunks {
				var arrived <-chan time.Time
				if chunk != nil {
					arrived = time.After(delay)
				}
				select {
				case <-arrived:
				case <-ctx.Done():
					yield(nil, ctx.Err())
					return
				}
				if !yield(chunk, nil) {
					return
				}
			}
		}
	}
}

func streamChunk(finish genai.FinishReason, parts ...*genai.Part) *genai.GenerateContentResponse {
	return &genai.GenerateContentResponse{Candidates: []*genai.Candidate{{
		Content:      &genai.Content{Parts: parts},
		FinishReason: finish,
	}}}
}

func TestCollectStream(t *testing.T) {
	first := streamChunk("", &genai.Part{Thought: true, Text: "step 1 "})
	first.UsageMetadata = &genai.GenerateContentResponseUsageMetadata{PromptTokenCount: 100}
	// The last chunk usually carries only metadata and an empty text part.
	last := streamChunk(genai.FinishReasonStop, &genai.Part{Text: ""})
	last.UsageMetadata = &genai.GenerateContentResponseUsageMetadata{
		PromptTokenCount:     100,
		CandidatesTokenCount: 25,
		ThoughtsTokenCount:   40,
	}
	call := &genai.FunctionCall{ID: "1", Name: "grep", Args: map[string]any{"q": "foo"}}
	tests := []struct {
		name   string
		chunks []*genai.GenerateContentResponse
		parts  []backend.Part
		usage  *backend.UsageMetadata
		err    error // from parseLLMResp
	}{
		{
			name: "merge",
			chunks: []*genai.GenerateContentResponse{
				first,
				streamChunk("",
					&genai.Part{Thought: true, Text: "step 2"},
					&genai.Part{Thought: true, ThoughtSignature: []byte("sig-thought")}),
				streamChunk("",
					&genai.Part{Text: "hello "},
					&genai.Part{Text: "world", ThoughtSignature: []byte("sig-text")}),
				// A signature ends the part, the following text is not appended to it.
				streamChunk("", &genai.Part{Text: "bye"}),
				streamChunk("", &genai.Part{FunctionCall: call, ThoughtSignature: []byte("sig-call")}),
				last,
			},
			parts: []backend.Part{
				{Thought: true, Text: "step 1 step 2", ThoughtSignature: []byte("sig-thought")},
				{Text: "hello world", ThoughtSignature: []byte("sig-text")},
				{Text: "bye"},
				{
					FunctionCall:     &backend.FunctionCall{ID: "1", Name: "grep", Args: map[string]any{"q": "foo"}},
					ThoughtSignature: []byte("sig-call"),
				},
			},
			usage: &backend.UsageMetadata{InputTokens: 100, OutputTokens: 25, OutputThoughtsTokens: 40},
		},
		{
			name: "thoughts only",
			chunks: []*genai.GenerateContentResponse{
				streamChunk("", &genai.Part{Thought: true, Text: "only thinking"}),
				streamChunk(genai.FinishReasonStop, &genai.Part{Text: ""}),
			},
			parts: []backend.Part{{Thought: true, Text: "only thinking"}},
			err:   &backend.RetryError{Err: errors.New("STOP")},
		},
		{
			name:   "truncated",
			chunks: []*genai.GenerateContentResponse{streamChunk("", &genai.Part{Text: "partial"})},
			parts:  []backend.Part{{Text: "partial"}},
			err: &backend.RetryError{
				Delay:         time.Second,
				IsExponential: true,
				Err:           errors.New("stream ended without finish reason"),
			},
		},
		{
			name: "blocked prompt",
			chunks: []*genai.GenerateContentResponse{{
				PromptFeedback: &genai.GenerateContentResponsePromptFeedback{BlockReason: genai.BlockedReasonSafety},
			}},
			err: &backend.BlockedError{Err: errors.New("request blocked: SAFETY")},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			resp, err := collectStream(t.Context(), "test-model", streamOf(0, test.chunks...))
			require.NoError(t, err)
			require.Equal(t, test.err, parseLLMResp(resp))
			got := fromGenaiResponse(resp)
			require.Equal(t, test.parts, got.Parts)
			require.Equal(t, test.usage, got.UsageMetadata)
		})
	}
}

func TestCollectStreamIdleTimeout(t *testing.T) {
	text := streamChunk("", &genai.Part{Text: "a"})
	last := streamChunk(genai.FinishReasonStop, &genai.Part{Text: "b"})
	// Use synctest to not actually wait for the timeouts.
	synctest.Test(t, func(t *testing.T) {
		// The whole stream takes longer than the idle timeout, but it never stalls for that long.
		start := time.Now()
		resp, err := collectStream(t.Context(), "test-model", streamOf(streamIdleTimeout-time.Second, text, text, last))
		require.NoError(t, err)
		require.Greater(t, time.Since(start), 2*streamIdleTimeout)
		require.Equal(t, []backend.Part{{Text: "aab"}}, fromGenaiResponse(resp).Parts)

		// The stream hangs before the first chunk, or in the middle.
		for _, chunks := range [][]*genai.GenerateContentResponse{{nil}, {text, nil}} {
			start := time.Now()
			_, err := collectStream(t.Context(), "test-model", streamOf(0, chunks...))
			require.Equal(t, &backend.RetryError{Delay: time.Second, Err: errStreamIdleTimeout}, err)
			require.Equal(t, streamIdleTimeout, time.Since(start))
		}

		// Cancellation of the parent context is not an idle timeout.
		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(time.Minute, cancel)
		_, err = collectStream(ctx, "test-model", streamOf(0, nil))
		require.ErrorIs(t, err, context.Canceled)
		require.NotErrorIs(t, err, errStreamIdleTimeout)
	})
}

func TestClientGenerateContentStreamingSSE(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.RequestURI()
		w.Header().Set("Content-Type", "text/event-stream")
		flusher := w.(http.Flusher)
		chunks := []string{
			`{"candidates":[{"content":{"role":"model","parts":[{"thought":true,"text":"plan "}]}}]}`,
			`{"candidates":[{"content":{"role":"model","parts":[{"thought":true,"text":"done"}]}}]}`,
			`{"candidates":[{"content":{"role":"model","parts":[{"text":"final answer"}]},` +
				`"finishReason":"STOP"}],` +
				`"usageMetadata":{"promptTokenCount":12,"candidatesTokenCount":5,"thoughtsTokenCount":8}}`,
		}
		for _, c := range chunks {
			fmt.Fprintf(w, "data: %s\n\n", c)
			flusher.Flush()
		}
	}))
	defer srv.Close()

	genaiClient, err := genai.NewClient(t.Context(), &genai.ClientConfig{
		APIKey:      "test-key",
		HTTPClient:  srv.Client(),
		HTTPOptions: genai.HTTPOptions{BaseURL: srv.URL},
	})
	require.NoError(t, err)

	p := &Provider{
		clients:         []*genai.Client{genaiClient},
		modelPathPrefix: "models/",
		models: map[string]*modelInfo{
			"gemini-4-carbon": {
				Thinking:         true,
				MinThinkingLevel: backend.ThinkingLevelLow,
			},
		},
	}
	c, err := p.Client(t.Context())
	require.NoError(t, err)

	resp, err := c.GenerateContent(t.Context(), "gemini-4-carbon", &backend.GenerateConfig{
		IncludeThoughts: true,
		ThinkingLevel:   backend.ThinkingLevelHigh,
	}, []*backend.Message{{Role: backend.RoleUser, Parts: []backend.Part{{Text: "hi"}}}})
	require.NoError(t, err)
	require.Contains(t, gotPath, ":streamGenerateContent?alt=sse")
	require.Equal(t, &backend.UsageMetadata{
		InputTokens:          12,
		OutputTokens:         5,
		OutputThoughtsTokens: 8,
	}, resp.UsageMetadata)
	require.Equal(t, []backend.Part{
		{Thought: true, Text: "plan done"},
		{Text: "final answer"},
	}, resp.Parts)
}
