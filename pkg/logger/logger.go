// Package logger defines a minimal injectable logging interface for outbound.
// It defaults to a silent no-op logger so library consumers produce no output
// unless the host application explicitly calls Set(l).
package logger

import "sync/atomic"

// Logger is the minimal logging interface injected by the host application.
// All implementations must be safe for concurrent use.
type Logger interface {
	DebugEnabled() bool
	WarnEnabled() bool
	Debugf(format string, args ...any)
	Infof(format string, args ...any)
	Warnf(format string, args ...any)
	Errorf(format string, args ...any)
	DebugKV(msg string, kvs ...string)
	WarnKV(msg string, kvs ...string)
	ErrorKV(msg string, kvs ...string)
}

type nopLogger struct{}

func (nopLogger) DebugEnabled() bool        { return false }
func (nopLogger) WarnEnabled() bool         { return false }
func (nopLogger) Debugf(string, ...any)     {}
func (nopLogger) Infof(string, ...any)      {}
func (nopLogger) Warnf(string, ...any)      {}
func (nopLogger) Errorf(string, ...any)     {}
func (nopLogger) DebugKV(string, ...string) {}
func (nopLogger) WarnKV(string, ...string)  {}
func (nopLogger) ErrorKV(string, ...string) {}

type loggerBox struct {
	l Logger
}

var active atomic.Pointer[loggerBox]

func init() {
	active.Store(&loggerBox{l: nopLogger{}})
}

// Set installs l as the process-wide logger for outbound packages.
// Passing nil restores the no-op default logger.
func Set(l Logger) {
	if l == nil {
		l = nopLogger{}
	}
	active.Store(&loggerBox{l: l})
}

// Get returns the currently installed logger.
func Get() Logger {
	return active.Load().l
}

func DebugEnabled() bool                { return Get().DebugEnabled() }
func WarnEnabled() bool                 { return Get().WarnEnabled() }
func Debugf(format string, args ...any) { Get().Debugf(format, args...) }
func Infof(format string, args ...any)  { Get().Infof(format, args...) }
func Warnf(format string, args ...any)  { Get().Warnf(format, args...) }
func Errorf(format string, args ...any) { Get().Errorf(format, args...) }
func DebugKV(msg string, kvs ...string) { Get().DebugKV(msg, kvs...) }
func WarnKV(msg string, kvs ...string)  { Get().WarnKV(msg, kvs...) }
func ErrorKV(msg string, kvs ...string) { Get().ErrorKV(msg, kvs...) }
