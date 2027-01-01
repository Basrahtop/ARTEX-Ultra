package server

import "net/http"

// llmPreset describes a vetted, production-ready LLM profile template that
// operators can apply in one click on the LLM settings page. Presets supply
// protocol, base URL, model ID, context/output limits, and per-role reasoning
// recommendations — never credentials.
type llmPreset struct {
	ID              string            `json:"id"`
	Name            string            `json:"name"`
	Category        string            `json:"category"` // cloud | aggregator | local
	Format          string            `json:"format"`   // openai | anthropic | openai-responses
	BaseURL         string            `json:"base_url"`
	Model           string            `json:"model"`
	ContextWindowK  int               `json:"context_window_k"`
	MaxTokens       int               `json:"max_tokens"`
	MaxTokensField  string            `json:"max_tokens_field,omitempty"`
	ThinkingType    string            `json:"thinking_type,omitempty"`
	ReasoningEffort string            `json:"reasoning_effort,omitempty"`
	Streaming       bool              `json:"streaming"`
	DocsURL         string            `json:"docs_url,omitempty"`
	Notes           string            `json:"notes,omitempty"`
	RoleEfforts     map[string]string `json:"role_efforts,omitempty"`
}

func defaultRoleEfforts() map[string]string {
	return map[string]string{
		"planner":               "high",
		"sast_auditor":          "high",
		"patch_engineer":        "high",
		"intel_analyst":         "high",
		"binary_triage_analyst": "medium",
		"worker":                "medium",
		"reporter":              "medium",
		"retester":              "medium",
	}
}

// llmPresetCatalog returns the curated set of cloud, aggregator, and local
// OpenAI/Anthropic-compatible presets tuned for ARTEX-Ultra and its AppSec
// analysis modules.
func llmPresetCatalog() []llmPreset {
	efforts := defaultRoleEfforts()
	return []llmPreset{
		{
			ID:              "deepseek-v4.1-flash-official",
			Name:            "DeepSeek-V4.1-Flash-1214 (Official API)",
			Category:        "cloud",
			Format:          "openai",
			BaseURL:         "https://api.deepseek.com/v1",
			Model:           "deepseek-v4.1-flash-1214",
			ContextWindowK:  1000,
			MaxTokens:       32768,
			ReasoningEffort: "high",
			Streaming:       true,
			DocsURL:         "https://api-docs.deepseek.com/",
			Notes:           "MIT-licensed sparse MoE (552B backbone, 8B/16B active) with 1M context window. Ideal default for SAST slicing, patch verification, and long-form threat-intel QA.",
			RoleEfforts:     efforts,
		},
		{
			ID:              "deepseek-v4.1-flash-openrouter",
			Name:            "DeepSeek-V4.1-Flash-1214 (OpenRouter)",
			Category:        "aggregator",
			Format:          "openai",
			BaseURL:         "https://openrouter.ai/api/v1",
			Model:           "deepseek/deepseek-v4.1-flash-1214",
			ContextWindowK:  1000,
			MaxTokens:       32768,
			ReasoningEffort: "high",
			Streaming:       true,
			DocsURL:         "https://openrouter.ai/deepseek/deepseek-v4.1-flash",
			Notes:           "Routes DeepSeek-V4.1-Flash-1214 through OpenRouter with unified billing and automatic upstream provider fallback.",
			RoleEfforts:     efforts,
		},
		{
			ID:              "deepseek-v4.1-flash-vllm",
			Name:            "DeepSeek-V4.1-Flash-1214 (Self-Hosted vLLM)",
			Category:        "local",
			Format:          "openai",
			BaseURL:         "http://127.0.0.1:8000/v1",
			Model:           "deepseek-ai/DeepSeek-V4.1-Flash-1214",
			ContextWindowK:  256,
			MaxTokens:       16384,
			ReasoningEffort: "high",
			Streaming:       true,
			DocsURL:         "https://docs.vllm.ai/en/latest/serving/openai_compatible_server.html",
			Notes:           "For air-gapped or private VPC vLLM deployments. Adjust ContextWindowK (up to 1000) to match --max-model-len.",
			RoleEfforts:     efforts,
		},
		{
			ID:              "deepseek-v4.1-flash-litellm",
			Name:            "DeepSeek-V4.1-Flash-1214 (LiteLLM Gateway)",
			Category:        "local",
			Format:          "openai",
			BaseURL:         "http://127.0.0.1:4000/v1",
			Model:           "deepseek-v4.1-flash-1214",
			ContextWindowK:  1000,
			MaxTokens:       32768,
			ReasoningEffort: "high",
			Streaming:       true,
			DocsURL:         "https://docs.litellm.ai/docs/simple_proxy",
			Notes:           "Routes through a local or enterprise LiteLLM proxy for centralized audit, rate limits, and multi-key failover.",
			RoleEfforts:     efforts,
		},
		{
			ID:              "deepseek-v4.1-flash-llamacpp",
			Name:            "DeepSeek-V4.1-Flash-1214 (llama.cpp / GGUF)",
			Category:        "local",
			Format:          "openai",
			BaseURL:         "http://127.0.0.1:8080/v1",
			Model:           "deepseek-v4.1-flash-1214",
			ContextWindowK:  128,
			MaxTokens:       16384,
			ReasoningEffort: "medium",
			Streaming:       true,
			DocsURL:         "https://unsloth.ai/docs/models/deepseek-v4.1-flash",
			Notes:           "For quantized GGUF deployments with Engram SSD offloading. Keep ContextWindowK aligned with -c.",
			RoleEfforts:     efforts,
		},
		{
			ID:              "anthropic-claude-enterprise",
			Name:            "Anthropic Claude (Official API)",
			Category:        "cloud",
			Format:          "anthropic",
			BaseURL:         "https://api.anthropic.com",
			Model:           "claude-sonnet-4-6",
			ContextWindowK:  200,
			MaxTokens:       16384,
			ThinkingType:    "enabled",
			ReasoningEffort: "high",
			Streaming:       true,
			DocsURL:         "https://docs.anthropic.com/",
			Notes:           "Native Anthropic Messages protocol with extended thinking support.",
			RoleEfforts:     efforts,
		},
		{
			ID:              "openai-enterprise",
			Name:            "OpenAI (Official API)",
			Category:        "cloud",
			Format:          "openai",
			BaseURL:         "https://api.openai.com/v1",
			Model:           "gpt-4o",
			ContextWindowK:  128,
			MaxTokens:       16384,
			MaxTokensField:  "max_completion_tokens",
			Streaming:       true,
			DocsURL:         "https://platform.openai.com/docs",
			Notes:           "Caps max_tokens at 16,384 to avoid 400 errors on OpenAI-family endpoints.",
			RoleEfforts:     efforts,
		},
	}
}

// llmPresets serves the curated cloud, aggregator, and local model presets.
// GET /api/llm/presets
func (s *Server) llmPresets(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"presets": llmPresetCatalog()})
}
