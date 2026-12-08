package config

import (
	"errors"
	"fmt"
	"strconv"
	"time"
)

// Intake configures upload and extraction limits for project creation.
type Intake struct {
	SourcesDir          string
	MaxZipBytes         int64
	MaxOpenAPIBytes     int64
	MaxEntries          int64
	MaxTotalBytes       int64
	MaxFileBytes        int64
	MaxCompressionRatio int64
	MaxPathBytes        int64
	MaxSegmentBytes     int64
	MaxDepth            int64
	Timeout             time.Duration
	MaxConcurrent       int
}

func loadIntake(get func(string) string) (Intake, error) {
	var errs []error
	positiveInt := func(name string, fallback int64, bits int) int64 {
		raw := get(name)
		if raw == "" {
			return fallback
		}
		value, err := strconv.ParseInt(raw, 10, bits)
		if err != nil || value <= 0 {
			errs = append(errs, fmt.Errorf("%s must be a positive integer", name))
			return fallback
		}
		return value
	}
	config := Intake{
		SourcesDir:          get("WK_INTAKE_SOURCES_DIR"),
		MaxZipBytes:         positiveInt("WK_INTAKE_MAX_ZIP_BYTES", 200<<20, 64),
		MaxOpenAPIBytes:     positiveInt("WK_INTAKE_MAX_OPENAPI_BYTES", 10<<20, 64),
		MaxEntries:          positiveInt("WK_INTAKE_MAX_ENTRIES", 100_000, 64),
		MaxTotalBytes:       positiveInt("WK_INTAKE_MAX_TOTAL_BYTES", 1<<30, 64),
		MaxFileBytes:        positiveInt("WK_INTAKE_MAX_FILE_BYTES", 100<<20, 64),
		MaxCompressionRatio: positiveInt("WK_INTAKE_MAX_COMPRESSION_RATIO", 100, 64),
		MaxPathBytes:        positiveInt("WK_INTAKE_MAX_PATH_BYTES", 1_024, 64),
		MaxSegmentBytes:     positiveInt("WK_INTAKE_MAX_SEGMENT_BYTES", 255, 64),
		MaxDepth:            positiveInt("WK_INTAKE_MAX_DEPTH", 64, 64),
		Timeout:             5 * time.Minute,
		MaxConcurrent:       int(positiveInt("WK_INTAKE_MAX_CONCURRENT", 2, strconv.IntSize)),
	}
	if raw := get("WK_INTAKE_TIMEOUT"); raw != "" {
		timeout, err := time.ParseDuration(raw)
		if err != nil || timeout <= 0 {
			errs = append(errs, errors.New("WK_INTAKE_TIMEOUT must be a positive duration"))
		} else {
			config.Timeout = timeout
		}
	}
	if config.SourcesDir == "" {
		errs = append(errs, errors.New("WK_INTAKE_SOURCES_DIR is required"))
	}
	if config.MaxFileBytes > config.MaxTotalBytes {
		errs = append(errs, errors.New("WK_INTAKE_MAX_FILE_BYTES must not exceed WK_INTAKE_MAX_TOTAL_BYTES"))
	}
	if config.MaxSegmentBytes > config.MaxPathBytes {
		errs = append(errs, errors.New("WK_INTAKE_MAX_SEGMENT_BYTES must not exceed WK_INTAKE_MAX_PATH_BYTES"))
	}
	return config, errors.Join(errs...)
}
