// Package llm is the engine's only path to an OpenAI-compatible LLM.
//
// Every call goes through one pipeline owned by this package: request
// validation, secret masking, prompt size check, a process-wide concurrency
// limit, a single HTTP request to the configured base URL, response parsing,
// and a synchronous usage record. Callers (normalization, oracle assistance,
// report writing) receive either a metered result or a classified *Error and
// fall back to deterministic processing on any failure.
//
// Prompt and response bodies and the API key are never persisted or logged.
package llm
