package llm

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// A 429 establishment failure waits at least the rate-limit ladder before the
// retry, so a concurrency-capped gateway gets a real window instead of the
// sub-second generic ladder. With MaxRetries=1 the call makes exactly 2 requests
// and the wait between them must be >= rateLimitBackoff(0).
func TestDoStreamRateLimitWaitsRateLimitLadder(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", "3")
			w.WriteHeader(http.StatusTooManyRequests)
			w.Write([]byte(`{"error":{"code":"rate_limit_exceeded"}}`))
			return
		}
		w.Write([]byte(sse(`data: {"choices":[{"index":0,"delta":{"content":"ok"}}]}`, ``, `data: [DONE]`, ``)))
	}))
	defer srv.Close()

	start := time.Now()
	p, err := NewProvider(Config{Format: FormatOpenAI, BaseURL: srv.URL, APIKey: "k", Model: "m", MaxRetries: 1})
	if err != nil {
		t.Fatal(err)
	}
	msg := collect(t, p, CompletionRequest{Messages: []Message{UserText("go")}})
	elapsed := time.Since(start)

	if msg.Text() != "ok" {
		t.Fatalf("text=%q, want recovered attempt", msg.Text())
	}
	if calls.Load() != 2 {
		t.Fatalf("calls=%d, want 2", calls.Load())
	}
	if min := rateLimitBackoff(0); elapsed < min {
		t.Fatalf("retried after %s, want >= %s (429 ladder)", elapsed, min)
	}
}

// Retry-After in delta-seconds wins over the ladder when it is longer.
func TestRetryAfterParsesSecondsAndHTTPDate(t *testing.T) {
	if got := retryAfter("7"); got != 7*time.Second {
		t.Fatalf("retryAfter(7)=%s", got)
	}
	if got := retryAfter(""); got != 0 {
		t.Fatalf("retryAfter(empty)=%s", got)
	}
	if got := retryAfter("not-a-date"); got != 0 {
		t.Fatalf("retryAfter(garbage)=%s", got)
	}
	past := time.Now().Add(-time.Hour).UTC().Format(http.TimeFormat)
	if got := retryAfter(past); got != 0 {
		t.Fatalf("retryAfter(past)=%s, want 0", got)
	}
	future := time.Now().Add(5 * time.Second).UTC().Format(http.TimeFormat)
	if got := retryAfter(future); got <= 0 || got > 5*time.Second {
		t.Fatalf("retryAfter(future)=%s", got)
	}
}

// The 429 ladder is longer than the generic ladder at every step: that is the
// whole point of having a separate one.
func TestRateLimitLadderExceedsGeneric(t *testing.T) {
	for attempt := 0; attempt < 4; attempt++ {
		if rateLimitBackoff(attempt) <= expBackoff(attempt) {
			t.Fatalf("attempt %d: 429 ladder %s <= generic %s", attempt, rateLimitBackoff(attempt), expBackoff(attempt))
		}
	}
}
