package tui

import (
	"sync"
	"time"
)

// EventLevel classifies TUI event severity.
type EventLevel string

const (
	LevelInfo  EventLevel = "INFO"
	LevelWarn  EventLevel = "WARN"
	LevelError EventLevel = "ERROR"
)

// Event represents a structured application event displayed in the TUI.
type Event struct {
	Timestamp time.Time
	Level     EventLevel
	Source    string
	Message   string
}

// EventLog is a concurrency-safe, bounded ring-like event buffer.
type EventLog struct {
	limit  int
	events []Event
	mu     sync.Mutex
}

// NewEventLog creates a bounded EventLog retaining at most limit events.
func NewEventLog(limit int) *EventLog {
	if limit < 1 {
		limit = 100
	}
	return &EventLog{
		limit:  limit,
		events: make([]Event, 0, min(limit, 32)),
	}
}

// Add appends an event, evicting the oldest entry when at capacity.
func (l *EventLog) Add(level EventLevel, source, message string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	ev := Event{
		Timestamp: time.Now().UTC(),
		Level:     level,
		Source:    SanitizeTerminalText(source),
		Message:   SanitizeTerminalText(message),
	}
	if len(l.events) >= l.limit {
		copy(l.events, l.events[1:])
		l.events[len(l.events)-1] = ev
		return
	}
	l.events = append(l.events, ev)
}

// Snapshot returns a copy of retained events ordered newest-first.
func (l *EventLog) Snapshot() []Event {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	out := make([]Event, len(l.events))
	for i := range l.events {
		out[i] = l.events[len(l.events)-1-i]
	}
	return out
}

// Limit returns the maximum number of retained events.
func (l *EventLog) Limit() int {
	if l == nil {
		return 0
	}
	return l.limit
}
