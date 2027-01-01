package main

import (
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/spf13/viper"
)

// debugLog logs debug messages only when debug mode is enabled
func debugLog(format string, v ...interface{}) {
	if viper.GetBool("debug") {
		log.Printf("[DEBUG] "+format, v...)
	}
}

// initLoggingDefaults sets default values for logging configuration
func initLoggingDefaults() {
	viper.SetDefault("debug", false)
}

// formatRequestLog formats Gin HTTP access logs while stripping query parameters
// from /auth/oidc/callback so authorization codes and state values are not written to logs.
func formatRequestLog(param gin.LogFormatterParams) string {
	path := param.Path
	if idx := strings.IndexByte(path, '?'); idx != -1 && path[:idx] == "/auth/oidc/callback" {
		path = path[:idx]
	}

	var statusColor, methodColor, resetColor string
	if param.IsOutputColor() {
		statusColor = param.StatusCodeColor()
		methodColor = param.MethodColor()
		resetColor = param.ResetColor()
	}

	if param.Latency > time.Minute {
		param.Latency = param.Latency.Truncate(time.Second)
	}
	return fmt.Sprintf("[GIN] %v |%s %3d %s| %13v | %15s |%s %-7s %s %#v\n%s",
		param.TimeStamp.Format("2006/01/02 - 15:04:05"),
		statusColor, param.StatusCode, resetColor,
		param.Latency,
		param.ClientIP,
		methodColor, param.Method, resetColor,
		path,
		param.ErrorMessage,
	)
}
