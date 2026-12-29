package logger

import (
	"fmt"
	"strings"
	"sync"
	"testing"
)

type captureLogger struct {
	mu      sync.Mutex
	debugOn bool
	warnOn  bool
	records []string
}

func (c *captureLogger) DebugEnabled() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.debugOn
}

func (c *captureLogger) WarnEnabled() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.warnOn
}

func (c *captureLogger) recordKV(level, msg string, kvs []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var b strings.Builder
	fmt.Fprintf(&b, "%s:%s", level, msg)
	for i := 0; i+1 < len(kvs); i += 2 {
		fmt.Fprintf(&b, " %s=%s", kvs[i], kvs[i+1])
	}
	if len(kvs)%2 == 1 {
		fmt.Fprintf(&b, " %s=!MISSING", kvs[len(kvs)-1])
	}
	c.records = append(c.records, b.String())
}

func (c *captureLogger) recordFmt(level, format string, args []any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.records = append(c.records, level+":"+fmt.Sprintf(format, args...))
}

func (c *captureLogger) Debugf(format string, args ...any) { c.recordFmt("debug", format, args) }
func (c *captureLogger) Infof(format string, args ...any)  { c.recordFmt("info", format, args) }
func (c *captureLogger) Warnf(format string, args ...any)  { c.recordFmt("warning", format, args) }
func (c *captureLogger) Errorf(format string, args ...any) { c.recordFmt("error", format, args) }
func (c *captureLogger) DebugKV(msg string, kvs ...string) { c.recordKV("debug", msg, kvs) }
func (c *captureLogger) WarnKV(msg string, kvs ...string)  { c.recordKV("warning", msg, kvs) }
func (c *captureLogger) ErrorKV(msg string, kvs ...string) { c.recordKV("error", msg, kvs) }

func TestDefaultNopLogger(t *testing.T) {
	Set(nil)
	if DebugEnabled() || WarnEnabled() {
		t.Fatal("default nopLogger should report all levels disabled")
	}
	// None of these should panic.
	Debugf("d %d", 1)
	Infof("i %d", 2)
	Warnf("w %d", 3)
	Errorf("e %d", 4)
	DebugKV("d", "k", "v")
	WarnKV("w", "k", "v")
	ErrorKV("e", "k", "v")
}

func TestSetAndForwarding(t *testing.T) {
	c := &captureLogger{debugOn: false, warnOn: true}
	Set(c)
	t.Cleanup(func() { Set(nil) })

	if DebugEnabled() {
		t.Fatal("DebugEnabled() = true, want false")
	}
	if !WarnEnabled() {
		t.Fatal("WarnEnabled() = false, want true")
	}

	Debugf("d %d", 1)
	Infof("i %s", "ok")
	Warnf("w %d", 2)
	Errorf("e %d", 3)
	DebugKV("dm", "k", "v")
	WarnKV("wm", "local", "127.0.0.1:80")
	ErrorKV("em", "err", "boom")

	c.mu.Lock()
	got := append([]string(nil), c.records...)
	c.mu.Unlock()

	want := []string{
		"debug:d 1",
		"info:i ok",
		"warning:w 2",
		"error:e 3",
		"debug:dm k=v",
		"warning:wm local=127.0.0.1:80",
		"error:em err=boom",
	}
	if len(got) != len(want) {
		t.Fatalf("got %d records %q, want %d %q", len(got), got, len(want), want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("record[%d] = %q, want %q", i, got[i], want[i])
		}
	}

	// Resetting to nil restores nopLogger.
	Set(nil)
	if WarnEnabled() {
		t.Fatal("WarnEnabled() should be false after Set(nil)")
	}
}

func TestConcurrentSetAndLog(t *testing.T) {
	c := &captureLogger{debugOn: true, warnOn: true}
	t.Cleanup(func() { Set(nil) })

	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := range 50 {
				if j%10 == 0 {
					Set(c)
				} else if j%10 == 5 {
					Set(nil)
				}
				_ = DebugEnabled()
				_ = WarnEnabled()
				WarnKV("tick", "worker", fmt.Sprintf("w%d", id))
			}
		}(i)
	}
	wg.Wait()
}
