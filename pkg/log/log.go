// Package log provides structured JSON logging for KubeGuard.
package log

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"
)

// Level represents log severity.
type Level int

const (
	LevelDebug Level = iota
	LevelInfo
	LevelWarn
	LevelError
)

var levelNames = map[Level]string{
	LevelDebug: "DEBUG",
	LevelInfo:  "INFO",
	LevelWarn:  "WARN",
	LevelError: "ERROR",
}

// Logger is a simple structured JSON logger.
type Logger struct {
	mu    sync.Mutex
	level Level
}

var defaultLogger = &Logger{
	level: LevelInfo,
}

// SetLevel sets the minimum log level.
func SetLevel(l Level) {
	defaultLogger.level = l
}

// logEntry is a single log line.
type logEntry struct {
	Timestamp string `json:"timestamp"`
	Level     string `json:"level"`
	Message   string `json:"message"`
	Component string `json:"component,omitempty"`
	Extra     any    `json:"extra,omitempty"`
}

func (l *Logger) log(level Level, component, msg string, extra any) {
	if level < l.level {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	entry := logEntry{
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		Level:     levelNames[level],
		Message:   msg,
		Component: component,
		Extra:     extra,
	}
	if err := json.NewEncoder(os.Stdout).Encode(entry); err != nil {
		fmt.Fprintf(os.Stderr, "log error: %v\n", err)
	}
}

// Debug logs a debug message.
func Debug(msg string) {
	defaultLogger.log(LevelDebug, "", msg, nil)
}

// Info logs an info message.
func Info(msg string) {
	defaultLogger.log(LevelInfo, "", msg, nil)
}

// Warn logs a warning message.
func Warn(msg string) {
	defaultLogger.log(LevelWarn, "", msg, nil)
}

// Error logs an error message.
func Error(msg string) {
	defaultLogger.log(LevelError, "", msg, nil)
}

// ============================================================
// Component-level loggers
// ============================================================

// Component returns a logger prefixed with a component name.
func Component(name string) *ComponentLogger {
	return &ComponentLogger{name: name, logger: defaultLogger}
}

// ComponentLogger prefixes each log line with a component name
// (e.g. "enforcer", "monitor", "policy") for source attribution.
type ComponentLogger struct {
	name   string  // component label in JSON "component" field
	logger *Logger // underlying logger (shared, defaultLogger)
}

// Debug logs a debug message from a component.
func (c *ComponentLogger) Debug(format string, args ...any) {
	c.logger.log(LevelDebug, c.name, fmt.Sprintf(format, args...), nil)
}

// Info logs an info message from a component.
func (c *ComponentLogger) Info(format string, args ...any) {
	c.logger.log(LevelInfo, c.name, fmt.Sprintf(format, args...), nil)
}

// Warn logs a warning from a component.
func (c *ComponentLogger) Warn(format string, args ...any) {
	c.logger.log(LevelWarn, c.name, fmt.Sprintf(format, args...), nil)
}

// Error logs an error from a component.
func (c *ComponentLogger) Error(format string, args ...any) {
	c.logger.log(LevelError, c.name, fmt.Sprintf(format, args...), nil)
}

// Print is an alias for Info.
func (c *ComponentLogger) Print(format string, args ...any) {
	c.Info(format, args...)
}

// Event logs a structured event (alert, policy match, etc.).
func (c *ComponentLogger) Event(eventType string, data any) {
	c.logger.log(LevelInfo, c.name, eventType, data)
}

// Now returns the current time (wrapper for convenience).
func Now() time.Time {
	return time.Now()
}
