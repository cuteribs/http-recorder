package proxylog

import (
	"fmt"
	"log"
	"strings"
)

type Logger struct {
	base    *log.Logger
	verbose bool
}

func New(base *log.Logger, verbose bool) *Logger {
	return &Logger{base: base, verbose: verbose}
}

func (l *Logger) Printf(format string, v ...any) {
	message := strings.TrimRight(fmt.Sprintf(format, v...), "\n")
	if message == "" {
		return
	}

	if strings.Contains(message, "WARN: Cannot handshake client") && strings.HasSuffix(message, " EOF") {
		if l.verbose {
			l.base.Print(strings.Replace(message, "WARN:", "INFO:", 1))
		}
		return
	}

	l.base.Print(message)
}
