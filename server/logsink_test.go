package server

import (
	"sync"
	"testing"
)

// TestLogSinkSubscribeUnsubscribeIsRaceFree closes the SSE subscription while
// log lines are still being written: add() must never send on the closed
// channel (that panics the whole process, see issue #1).
func TestLogSinkSubscribeUnsubscribeIsRaceFree(t *testing.T) {
	s := &logSinkT{cap: 64, subs: map[chan LogLine]struct{}{}}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 2000; i++ {
			s.add(LogLine{Text: "line"})
		}
	}()

	for i := 0; i < 50; i++ {
		ch, unsub := s.subscribe()
		go func() {
			for range ch {
			}
		}()
		unsub()
		unsub() // idempotent
	}
	wg.Wait()

	s.mu.Lock()
	n := len(s.subs)
	s.mu.Unlock()
	if n != 0 {
		t.Fatalf("subscribers leaked: %d", n)
	}
}

// TestLogSinkSlowSubscriberDrops verifies a full subscriber buffer never blocks
// the writer.
func TestLogSinkSlowSubscriberDrops(t *testing.T) {
	s := &logSinkT{cap: 8, subs: map[chan LogLine]struct{}{}}
	_, unsub := s.subscribe() // nobody reads ch
	defer unsub()

	done := make(chan struct{})
	go func() {
		for i := 0; i < 1000; i++ {
			s.add(LogLine{Text: "line"})
		}
		close(done)
	}()
	<-done
}
