// Package config loads the runtime configuration from environment variables.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/daknoblo/CFTM/internal/foundry"
)

// minPollInterval guards the shared Cloudflare API budget: the global limit is
// 1200 requests per five minutes and is consumed cumulatively by the dashboard
// and every other token of the same user.
const minPollInterval = 10 * time.Second

// accountIDPattern catches a placeholder or a pasted account name early; the
// API would otherwise answer every call with an opaque 404.
var accountIDPattern = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)

// Config holds every runtime setting. Secrets are only ever read from the
// environment and must never be echoed back by the API or the UI.
type Config struct {
	Addr     string
	DataDir  string
	LogLevel string

	AccountID string
	APIToken  string

	PollInterval       time.Duration
	ConfigRefreshEvery int
	RetentionDays      int

	AccessAuditEnabled  bool
	AccessAuditInterval time.Duration

	ReleaseCheckEnabled  bool
	ReleaseCheckInterval time.Duration

	ProbeEnabled       bool
	ProbeInterval      time.Duration
	ProbeTimeout       time.Duration
	ProbeConcurrency   int
	AccessClientID     string
	AccessClientSecret string

	// ExpectedPublic lists hostnames that are published without an Access
	// application on purpose.
	ExpectedPublic []string

	NotifyEnabled     bool
	NotifyMinSeverity string
	NotifyCooldown    time.Duration

	AccessLoginsEnabled  bool
	AccessLoginsInterval time.Duration
	AccessLoginsWindow   time.Duration

	OriginsEnabled  bool
	OriginsInterval time.Duration
	OriginsWindow   time.Duration
	// ExpectedCountries lists the origins that are normal here, so only a
	// genuinely new one is worth an event.
	ExpectedCountries []string

	LogsEnabled bool
	// LogsAPIToken is an optional second token that is used for log streams only.
	LogsAPIToken      string
	LogsLevel         string
	LogsSession       time.Duration
	LogsPause         time.Duration
	LogsTunnels       []string
	LogsRetentionDays int
	LogsMaxPatterns   int

	AIEnabled         bool
	Azure             foundry.Identity
	AIEndpoint        string
	AIAPIKey          string
	AIModel           string
	AIInterval        time.Duration
	AIMonthlyBudget   float64
	AIPriceInput      float64
	AIPriceOutput     float64
	AIMaxOutputTokens int
	AISendHostnames   bool
}

// Load reads the configuration from the environment and validates it.
func Load() (Config, error) {
	var errs []error
	fail := func(format string, args ...any) {
		errs = append(errs, fmt.Errorf(format, args...))
	}

	c := Config{
		Addr:     envString("CFTM_ADDR", ":8080"),
		DataDir:  envString("CFTM_DATA_DIR", "/appdata"),
		LogLevel: envString("CFTM_LOG_LEVEL", "info"),

		AccountID: strings.TrimSpace(os.Getenv("CLOUDFLARE_ACCOUNT_ID")),
		APIToken:  strings.TrimSpace(os.Getenv("CLOUDFLARE_API_TOKEN")),

		AccessClientID:     strings.TrimSpace(os.Getenv("CFTM_ACCESS_CLIENT_ID")),
		AccessClientSecret: strings.TrimSpace(os.Getenv("CFTM_ACCESS_CLIENT_SECRET")),

		ExpectedPublic: envList("CFTM_EXPECTED_PUBLIC"),

		ExpectedCountries: envList("CFTM_EXPECTED_COUNTRIES"),

		NotifyMinSeverity: strings.ToLower(envString("CFTM_NOTIFY_MIN_SEVERITY", "warning")),
	}

	var err error
	if c.PollInterval, err = envDuration("CFTM_POLL_INTERVAL", 30*time.Second); err != nil {
		fail("%w", err)
	} else if c.PollInterval < minPollInterval {
		fail("CFTM_POLL_INTERVAL must be at least %s, got %s", minPollInterval, c.PollInterval)
	}
	if c.AccessAuditInterval, err = envDuration("CFTM_ACCESS_AUDIT_INTERVAL", time.Hour); err != nil {
		fail("%w", err)
	}
	if c.ReleaseCheckInterval, err = envDuration("CFTM_RELEASE_CHECK_INTERVAL", 12*time.Hour); err != nil {
		fail("%w", err)
	}
	if c.ProbeInterval, err = envDuration("CFTM_PROBE_INTERVAL", 5*time.Minute); err != nil {
		fail("%w", err)
	}
	if c.ProbeTimeout, err = envDuration("CFTM_PROBE_TIMEOUT", 10*time.Second); err != nil {
		fail("%w", err)
	}
	if c.OriginsInterval, err = envDuration("CFTM_ORIGINS_INTERVAL", time.Hour); err != nil {
		fail("%w", err)
	}
	if c.OriginsWindow, err = envDuration("CFTM_ORIGINS_WINDOW", 24*time.Hour); err != nil {
		fail("%w", err)
	}

	if c.ConfigRefreshEvery, err = envInt("CFTM_CONFIG_REFRESH_EVERY", 10, 1); err != nil {
		fail("%w", err)
	}
	if c.RetentionDays, err = envInt("CFTM_RETENTION_DAYS", 90, 1); err != nil {
		fail("%w", err)
	}
	if c.ProbeConcurrency, err = envInt("CFTM_PROBE_CONCURRENCY", 4, 1); err != nil {
		fail("%w", err)
	}

	if c.AccessAuditEnabled, err = envBool("CFTM_ACCESS_AUDIT_ENABLED", true); err != nil {
		fail("%w", err)
	}
	if c.ReleaseCheckEnabled, err = envBool("CFTM_RELEASE_CHECK_ENABLED", true); err != nil {
		fail("%w", err)
	}
	if c.ProbeEnabled, err = envBool("CFTM_PROBE_ENABLED", false); err != nil {
		fail("%w", err)
	}
	if c.OriginsEnabled, err = envBool("CFTM_ORIGINS_ENABLED", false); err != nil {
		fail("%w", err)
	}
	if c.NotifyEnabled, err = envBool("CFTM_NOTIFY_ENABLED", false); err != nil {
		fail("%w", err)
	}
	if c.NotifyCooldown, err = envDuration("CFTM_NOTIFY_COOLDOWN", time.Hour); err != nil {
		fail("%w", err)
	}
	if c.AccessLoginsEnabled, err = envBool("CFTM_ACCESS_LOGINS_ENABLED", false); err != nil {
		fail("%w", err)
	}
	if c.AccessLoginsInterval, err = envDuration("CFTM_ACCESS_LOGINS_INTERVAL", time.Hour); err != nil {
		fail("%w", err)
	}
	if c.AccessLoginsWindow, err = envDuration("CFTM_ACCESS_LOGINS_WINDOW", 24*time.Hour); err != nil {
		fail("%w", err)
	}
	c.loadInsights(fail)
	switch c.NotifyMinSeverity {
	case "info", "warning", "critical":
	default:
		fail("CFTM_NOTIFY_MIN_SEVERITY must be info, warning or critical, got %q", c.NotifyMinSeverity)
	}

	if c.AccountID == "" {
		fail("CLOUDFLARE_ACCOUNT_ID is required")
	} else if !accountIDPattern.MatchString(c.AccountID) {
		fail("CLOUDFLARE_ACCOUNT_ID must be 32 hex characters, see the dashboard URL")
	}
	if c.APIToken == "" {
		fail("CLOUDFLARE_API_TOKEN is required")
	}

	return c, errors.Join(errs...)
}

// loadInsights reads the settings of log recording and AI assessments.
func (c *Config) loadInsights(fail func(string, ...any)) {
	var err error
	c.LogsAPIToken = strings.TrimSpace(os.Getenv("CFTM_LOGS_API_TOKEN"))
	c.LogsLevel = strings.ToLower(envString("CFTM_LOGS_LEVEL", "warn"))
	c.LogsTunnels = envList("CFTM_LOGS_TUNNELS")
	c.Azure = foundry.IdentityFromEnv(os.Getenv)
	c.AIEndpoint = strings.TrimSpace(os.Getenv("CFTM_AI_ENDPOINT"))
	c.AIAPIKey = strings.TrimSpace(os.Getenv("CFTM_AI_API_KEY"))
	c.AIModel = strings.TrimSpace(os.Getenv("CFTM_AI_MODEL"))

	if c.LogsEnabled, err = envBool("CFTM_LOGS_ENABLED", false); err != nil {
		fail("%w", err)
	}
	switch c.LogsLevel {
	case "info", "warn", "error":
	case "debug":
		fail("CFTM_LOGS_LEVEL cannot be debug: at that level cloudflared logs the headers and cookies of every request")
	default:
		fail("CFTM_LOGS_LEVEL must be info, warn or error, got %q", c.LogsLevel)
	}
	if c.LogsSession, err = envDuration("CFTM_LOGS_SESSION", 5*time.Minute); err != nil {
		fail("%w", err)
	} else if c.LogsSession < time.Minute || c.LogsSession > 55*time.Minute {
		fail("CFTM_LOGS_SESSION must be between 1m and 55m, got %s", c.LogsSession)
	}
	if c.LogsPause, err = envOptionalDuration("CFTM_LOGS_PAUSE", 15*time.Minute); err != nil {
		fail("%w", err)
	}
	if c.LogsRetentionDays, err = envInt("CFTM_LOGS_RETENTION_DAYS", 14, 1); err != nil {
		fail("%w", err)
	}
	if c.LogsMaxPatterns, err = envInt("CFTM_LOGS_MAX_PATTERNS", 200, 10); err != nil {
		fail("%w", err)
	}

	if c.AIEnabled, err = envBool("CFTM_AI_ENABLED", false); err != nil {
		fail("%w", err)
	}
	if c.AISendHostnames, err = envBool("CFTM_AI_SEND_HOSTNAMES", true); err != nil {
		fail("%w", err)
	}
	if c.AIInterval, err = envOptionalDuration("CFTM_AI_INTERVAL", 0); err != nil {
		fail("%w", err)
	} else if c.AIInterval > 0 && c.AIInterval < time.Hour {
		fail("CFTM_AI_INTERVAL must be off or at least 1h, got %s", c.AIInterval)
	}
	if c.AIMaxOutputTokens, err = envInt("CFTM_AI_MAX_OUTPUT_TOKENS", 6000, 500); err != nil {
		fail("%w", err)
	}
	if c.AIMonthlyBudget, err = envAmount("CFTM_AI_MONTHLY_BUDGET", 5); err != nil {
		fail("%w", err)
	}
	if c.AIPriceInput, err = envAmount("CFTM_AI_PRICE_INPUT", 10); err != nil {
		fail("%w", err)
	}
	if c.AIPriceOutput, err = envAmount("CFTM_AI_PRICE_OUTPUT", 50); err != nil {
		fail("%w", err)
	}
}

// DBPath returns the location of the SQLite database file.
func (c Config) DBPath() string {
	return filepath.Join(c.DataDir, "cftm.db")
}

// SlogLevel maps the configured level name onto an slog.Level, defaulting to info.
func (c Config) SlogLevel() slog.Level {
	switch strings.ToLower(strings.TrimSpace(c.LogLevel)) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// HasAccessServiceToken reports whether end-to-end probing can authenticate
// against Cloudflare Access. Without it, probes only reach the Cloudflare edge.
func (c Config) HasAccessServiceToken() bool {
	return c.AccessClientID != "" && c.AccessClientSecret != ""
}

func envString(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

// envList reads a comma-separated list, lowercased so hostname comparisons are
// case insensitive.
func envList(key string) []string {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return nil
	}
	var out []string
	for _, item := range strings.Split(raw, ",") {
		if v := strings.ToLower(strings.TrimSpace(item)); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func envDuration(key string, def time.Duration) (time.Duration, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def, nil
	}
	v, err := time.ParseDuration(raw)
	if err != nil {
		return def, fmt.Errorf("%s: invalid duration %q", key, raw)
	}
	if v <= 0 {
		return def, fmt.Errorf("%s must be positive, got %s", key, v)
	}
	return v, nil
}

// envOptionalDuration is envDuration that also accepts 0 and off.
func envOptionalDuration(key string, def time.Duration) (time.Duration, error) {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "0", "0s", "off":
		return 0, nil
	}
	return envDuration(key, def)
}

// envAmount reads an amount of money.
func envAmount(key string, def float64) (float64, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def, nil
	}
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil || !(v >= 0 && v <= 1e6) {
		return def, fmt.Errorf("%s: invalid amount %q", key, raw)
	}
	return v, nil
}

func envInt(key string, def, minValue int) (int, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def, nil
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return def, fmt.Errorf("%s: invalid integer %q", key, raw)
	}
	if v < minValue {
		return def, fmt.Errorf("%s must be at least %d, got %d", key, minValue, v)
	}
	return v, nil
}

func envBool(key string, def bool) (bool, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def, nil
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		return def, fmt.Errorf("%s: invalid boolean %q", key, raw)
	}
	return v, nil
}
