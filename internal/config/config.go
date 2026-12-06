package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	defaultHTTPAddr          = "127.0.0.1:8080"
	defaultWorkerConcurrency = 2
	defaultShutdownTimeout   = 30 * time.Second
	defaultLogLevel          = "info"

	minWorkerConcurrency = 1
	maxWorkerConcurrency = 16
	kekSizeBytes         = 32
	maxKEKIDLen          = 255
)

// Config holds the validated runtime configuration loaded from environment variables.
type Config struct {
	HTTPAddr          string
	DatabaseURL       string
	OperatorsFile     string
	KEKs              map[string][]byte
	ActiveKEKID       string
	BlobDir           string
	WorkerConcurrency int
	ShutdownTimeout   time.Duration
	LogLevel          slog.Level
	WebDir            string
	Intake            Intake
	Sender            Sender
	Normalize         Normalize
	Static            StaticAnalysis
	Plan              Plan
	Verify            Verify
	SQLi              SQLi
	Report            Report
}

// Load reads and validates configuration from the process environment.
func Load() (Config, error) {
	return LoadFrom(os.LookupEnv)
}

// LoadFrom reads and validates configuration using the provided lookup function.
func LoadFrom(lookup func(string) (string, bool)) (Config, error) {
	var errs []error

	get := func(key string) string {
		v, _ := lookup(key)
		return strings.TrimSpace(v)
	}

	httpAddr := get("WK_HTTP_ADDR")
	if httpAddr == "" {
		httpAddr = defaultHTTPAddr
	}

	dbURL := get("WK_DATABASE_URL")
	if dbURL == "" {
		errs = append(errs, errors.New("WK_DATABASE_URL is required"))
	}

	operatorsFile := get("WK_OPERATORS_FILE")
	if operatorsFile == "" {
		errs = append(errs, errors.New("WK_OPERATORS_FILE is required"))
	}

	rawKEKs := get("WK_KEKS")
	var keks map[string][]byte
	if rawKEKs == "" {
		errs = append(errs, errors.New("WK_KEKS is required"))
	} else {
		parsed, err := parseKEKs(rawKEKs)
		if err != nil {
			errs = append(errs, err)
		} else {
			keks = parsed
		}
	}

	activeKEKID := get("WK_ACTIVE_KEK_ID")
	if activeKEKID == "" {
		errs = append(errs, errors.New("WK_ACTIVE_KEK_ID is required"))
	} else if len(keks) > 0 {
		if _, ok := keks[activeKEKID]; !ok {
			errs = append(errs, fmt.Errorf("WK_ACTIVE_KEK_ID %q is not present in WK_KEKS", activeKEKID))
		}
	}

	blobDir := get("WK_BLOB_DIR")
	if blobDir == "" {
		errs = append(errs, errors.New("WK_BLOB_DIR is required"))
	}

	workerConcurrency := defaultWorkerConcurrency
	if raw := get("WK_WORKER_CONCURRENCY"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < minWorkerConcurrency || n > maxWorkerConcurrency {
			errs = append(errs, fmt.Errorf("WK_WORKER_CONCURRENCY must be an integer between %d and %d", minWorkerConcurrency, maxWorkerConcurrency))
		} else {
			workerConcurrency = n
		}
	}

	shutdownTimeout := defaultShutdownTimeout
	if raw := get("WK_SHUTDOWN_TIMEOUT"); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 {
			errs = append(errs, errors.New("WK_SHUTDOWN_TIMEOUT must be a positive duration"))
		} else {
			shutdownTimeout = d
		}
	}

	logLevelStr := get("WK_LOG_LEVEL")
	if logLevelStr == "" {
		logLevelStr = defaultLogLevel
	}
	logLevel, err := ParseLogLevel(logLevelStr)
	if err != nil {
		errs = append(errs, err)
	}

	webDir := get("WK_WEB_DIR")
	intake, err := loadIntake(get)
	if err != nil {
		errs = append(errs, err)
	}
	sender, err := loadSender(get)
	if err != nil {
		errs = append(errs, err)
	}
	normalize, err := loadNormalize(get)
	if err != nil {
		errs = append(errs, err)
	}
	staticCfg, err := loadStaticAnalysis(get)
	if err != nil {
		errs = append(errs, err)
	}
	planCfg, err := loadPlan(get)
	if err != nil {
		errs = append(errs, err)
	}
	verifyCfg, err := loadVerify(get)
	if err != nil {
		errs = append(errs, err)
	}
	sqliCfg, err := LoadSQLiFrom(lookup)
	if err != nil {
		errs = append(errs, err)
	}
	reportCfg, err := loadReport(get)
	if err != nil {
		errs = append(errs, err)
	}

	if len(errs) > 0 {
		return Config{}, errors.Join(errs...)
	}

	return Config{
		HTTPAddr:          httpAddr,
		DatabaseURL:       dbURL,
		OperatorsFile:     operatorsFile,
		KEKs:              keks,
		ActiveKEKID:       activeKEKID,
		BlobDir:           blobDir,
		WorkerConcurrency: workerConcurrency,
		ShutdownTimeout:   shutdownTimeout,
		LogLevel:          logLevel,
		WebDir:            webDir,
		Intake:            intake,
		Sender:            sender,
		Normalize:         normalize,
		Static:            staticCfg,
		Plan:              planCfg,
		Verify:            verifyCfg,
		SQLi:              sqliCfg,
		Report:            reportCfg,
	}, nil
}

// ParseLogLevel converts a WK_LOG_LEVEL string into a slog.Level.
func ParseLogLevel(raw string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return slog.LevelInfo, fmt.Errorf("WK_LOG_LEVEL must be one of debug, info, warn, error")
	}
}

func parseKEKs(raw string) (map[string][]byte, error) {
	entries := strings.Split(raw, ",")
	keks := make(map[string][]byte, len(entries))
	for i, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			return nil, fmt.Errorf("WK_KEKS entry %d is empty", i)
		}
		keyID, b64Key, ok := strings.Cut(entry, ":")
		if !ok {
			return nil, fmt.Errorf("WK_KEKS entry %d must have format <keyID>:<base64>", i)
		}
		keyID = strings.TrimSpace(keyID)
		b64Key = strings.TrimSpace(b64Key)
		if keyID == "" || len(keyID) > maxKEKIDLen || strings.ContainsAny(keyID, " \t\r\n") {
			return nil, fmt.Errorf("WK_KEKS entry %d has invalid key ID", i)
		}
		if _, exists := keks[keyID]; exists {
			return nil, fmt.Errorf("WK_KEKS contains duplicate key ID %q", keyID)
		}
		decoded, err := base64.StdEncoding.DecodeString(b64Key)
		if err != nil {
			// Do not include b64Key or decode error details that might leak key bytes.
			return nil, fmt.Errorf("WK_KEKS key %q is not valid standard base64", keyID)
		}
		if len(decoded) != kekSizeBytes {
			return nil, fmt.Errorf("WK_KEKS key %q must decode to %d bytes (got %d)", keyID, kekSizeBytes, len(decoded))
		}
		keks[keyID] = decoded
	}
	if len(keks) == 0 {
		return nil, errors.New("WK_KEKS must contain at least one key")
	}
	return keks, nil
}

// String returns a redacted string representation of Config without exposing secrets.
func (c Config) String() string {
	keyIDs := make([]string, 0, len(c.KEKs))
	for id := range c.KEKs {
		keyIDs = append(keyIDs, id)
	}
	slices.Sort(keyIDs)

	dbURL := "[EMPTY]"
	if c.DatabaseURL != "" {
		dbURL = "[REDACTED]"
	}

	return fmt.Sprintf(
		"Config{HTTPAddr:%q DatabaseURL:%s OperatorsFile:%q KEKIDs:%v ActiveKEKID:%q BlobDir:%q WorkerConcurrency:%d ShutdownTimeout:%s LogLevel:%s WebDir:%q}",
		c.HTTPAddr,
		dbURL,
		c.OperatorsFile,
		keyIDs,
		c.ActiveKEKID,
		c.BlobDir,
		c.WorkerConcurrency,
		c.ShutdownTimeout,
		c.LogLevel,
		c.WebDir,
	)
}
