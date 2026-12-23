package db

import (
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func readRSSBytes() int64 {
	raw, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0
	}
	f := strings.Fields(string(raw))
	if len(f) < 2 {
		return 0
	}
	pages, err := strconv.ParseInt(f[1], 10, 64)
	if err != nil {
		return 0
	}
	return pages * int64(os.Getpagesize())
}

// samplePeakGo 在执行期间持续采样 RSS 与 HeapAlloc 峰值。
func samplePeakGo(t *testing.T, fn func()) (peakRSS, peakHeap int64) {
	t.Helper()
	var stop atomic.Bool
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		var ms runtime.MemStats
		for !stop.Load() {
			if r := readRSSBytes(); r > peakRSS {
				peakRSS = r
			}
			runtime.ReadMemStats(&ms)
			if int64(ms.HeapAlloc) > peakHeap {
				peakHeap = int64(ms.HeapAlloc)
			}
			time.Sleep(2 * time.Millisecond)
		}
	}()
	fn()
	stop.Store(true)
	wg.Wait()
	return
}
