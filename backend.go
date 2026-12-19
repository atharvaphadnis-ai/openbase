// backend.go — OpenBase: self-hosted Backend-as-a-Service with first-class IoT.
//
// One file. One executable. One command. Your entire backend.
//
// OpenBase combines: SQLite database management, automatic REST API generation,
// authentication & authorization (Argon2id + JWT), file storage, realtime
// WebSockets, IoT device management, a built-in MQTT broker, telemetry
// ingestion with analytics, webhooks, scheduled jobs, backups, monitoring and
// an embedded admin dashboard — in a single static binary.
//
// The file is organized as a set of collaborating managers:
//
//	Application          global wiring, HTTP server, lifecycle
//	ConfigManager        openbase.json load/save, secrets
//	LoggingManager       structured JSON logs, ring buffer, retention
//	EventBus             internal async event fan-out (webhooks, activity)
//	DatabaseManager      SQLite open/init/migrate, query engine, stats
//	SchemaManager        introspection, record validation, table settings
//	AuthManager          Argon2id hashing, JWT, sessions, verification/reset
//	UserManager          user CRUD
//	PermissionManager     roles, API keys, RBAC + row-level policies
//	StorageManager       buckets, uploads/downloads, signed URLs, resumable
//	RealtimeManager      WebSocket hub, channels, broadcasts
//	IoTManager           devices, groups, heartbeats, commands, acks
//	TelemetryManager     batched ingestion, queries, aggregation, alerts
//	MQTTManager          built-in MQTT 3.1.1 broker + external broker client
//	APIManager           auto REST data API, rate limiting, OpenAPI
//	WebhookManager       event delivery with retries and history
//	JobManager           scheduled jobs (sql / http / backup)
//	BackupManager        VACUUM INTO backups, restore, retention
//	AdminStudio           all HTTP routes & handlers, embedded frontend
package main

import (
	"bufio"
	"bytes"
	"context"
	crand "crypto/rand"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"embed"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"mime"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/eclipse/paho.mqtt.golang"
	"golang.org/x/crypto/argon2"
	_ "modernc.org/sqlite"
)

//go:embed frontend
var frontendFS embed.FS

// Version is the OpenBase release version.
const Version = "1.0.0"

// Timestamp format used for all stored datetimes (UTC, ms precision,
// lexicographically sortable).
const tsFormat = "2006-01-02T15:04:05.000Z"

// Internal table prefix. Tables starting with "_" are OpenBase system tables:
// they are never exposed through the generated data API.
const internalPrefix = "_"

// Limits guarding memory usage across the server.
const (
	maxSQLBatchBytes   = 4 << 20  // 4 MiB max SQL editor payload
	maxBodyBytes       = 32 << 20  // 32 MiB default JSON body cap (uploads separate)
	maxWSMessageBytes  = 2 << 20   // 2 MiB max websocket message
	maxTelemetryQueue  = 10000     // bounded telemetry ingestion queue
	maxWebhookQueue    = 1000      // bounded webhook delivery queue
	maxResumableUploads = 64       // concurrent resumable upload sessions
	resumableUploadTTL = time.Hour
	defaultPageSize    = 50
	maxPageSize        = 1000
	rateLimitWindow    = time.Minute
)

// nowISO returns the canonical UTC timestamp used across the system.
func nowISO() string { return time.Now().UTC().Format(tsFormat) }

// ============================================================================
// SMALL UTILITIES
// ============================================================================

var identRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

// validIdent reports whether s is a safe SQL identifier (table/column name).
func validIdent(s string) bool { return identRe.MatchString(s) }

// isInternalTable reports whether a table belongs to OpenBase itself.
func isInternalTable(name string) bool { return strings.HasPrefix(name, internalPrefix) }

func inList(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// randomHex returns n bytes of crypto-random data as hex (2n chars).
func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := crand.Read(b); err != nil {
		panic("crypto/rand unavailable: " + err.Error())
	}
	return hex.EncodeToString(b)
}

// newID returns a prefixed random identifier, e.g. newID("usr") -> "usr_a1b2...".
func newID(prefix string) string { return prefix + "_" + randomHex(12) }

// newUUID returns a RFC 4122 v4 UUID.
func newUUID() string {
	b := make([]byte, 16)
	if _, err := crand.Read(b); err != nil {
		panic("crypto/rand unavailable: " + err.Error())
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func hmacSHA256Hex(secret, data string) string {
	return hex.EncodeToString(hmacSHA256(secret, []byte(data)))
}

func hmacSHA256(secret string, data []byte) []byte {
	h := hmac.New(sha256.New, []byte(secret))
	h.Write(data)
	return h.Sum(nil)
}

// tokensEqual does a constant-time comparison of two secret strings.
func tokensEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func ensureDir(path string) error { return os.MkdirAll(path, 0o755) }

func fileExists(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir()
}

func dirExists(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.IsDir()
}

// humanBytes renders a byte count for the dashboard.
func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGTPE"[exp])
}

func clamp(v, lo, hi int64) int64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func atoiDefault(s string, def int) int {
	if s == "" {
		return def
	}
	v, err := strconv.Atoi(s)
	if err != nil {
		return def
	}
	return v
}

// parseTime parses an ISO timestamp or unix epoch (seconds or millis).
func parseTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, errors.New("empty timestamp")
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		if n > 1e12 { // millis
			return time.UnixMilli(n).UTC(), nil
		}
		return time.Unix(n, 0).UTC(), nil
	}
	for _, f := range []string{tsFormat, time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05", "2006-01-02"} {
		if t, err := time.Parse(f, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("unrecognized timestamp %q", s)
}

// ============================================================================
// HTTP JSON HELPERS
// ============================================================================

// writeJSON writes v as a JSON response with status.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

// writeErr writes a structured API error.
func writeErr(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{"error": map[string]any{"code": code, "message": message}})
}

func errBadRequest(w http.ResponseWriter, msg string)  { writeErr(w, 400, "bad_request", msg) }
func errUnauthorized(w http.ResponseWriter, msg string) {
	if msg == "" {
		msg = "authentication required"
	}
	writeErr(w, 401, "unauthorized", msg)
}
func errForbidden(w http.ResponseWriter, msg string) {
	if msg == "" {
		msg = "insufficient permissions"
	}
	writeErr(w, 403, "forbidden", msg)
}
func errNotFound(w http.ResponseWriter, what string) {
	writeErr(w, 404, "not_found", what+" not found")
}
func errConflict(w http.ResponseWriter, msg string) { writeErr(w, 409, "conflict", msg) }
func errServer(w http.ResponseWriter, err error) {
	writeErr(w, 500, "server_error", err.Error())
}

// readJSON decodes a JSON body (UseNumber for numeric precision) into dst.
func readJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes))
	if err != nil {
		return err
	}
	if len(body) == 0 {
		return errors.New("empty request body")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	return nil
}

// ============================================================================
// SQL STATEMENT SPLITTER (for the SQL editor: multi-statement batches)
// ============================================================================

// splitSQLStatements splits a SQL script into individual statements, honoring
// string literals, quoted identifiers, line comments and block comments.
func splitSQLStatements(script string) []string {
	var stmts []string
	var cur strings.Builder
	runeSlice := []rune(script)
	n := len(runeSlice)
	i := 0
	for i < n {
		c := runeSlice[i]
		switch c {
		case '\'', '"', '`':
			quote := c
			cur.WriteRune(c)
			i++
			for i < n {
				cur.WriteRune(runeSlice[i])
				if runeSlice[i] == '\\' && quote != '`' && i+1 < n {
					i++
					cur.WriteRune(runeSlice[i])
				} else if runeSlice[i] == quote {
					// doubled quote inside literal = escaped
					if i+1 < n && runeSlice[i+1] == quote {
						i++
						cur.WriteRune(runeSlice[i])
					} else {
						i++
						break
					}
				}
				i++
			}
		case '-':
			if i+1 < n && runeSlice[i+1] == '-' {
				for i < n && runeSlice[i] != '\n' {
					cur.WriteRune(runeSlice[i])
					i++
				}
			} else {
				cur.WriteRune(c)
				i++
			}
		case '/':
			if i+1 < n && runeSlice[i+1] == '*' {
				cur.WriteString("/*")
				i += 2
				for i+1 < n && !(runeSlice[i] == '*' && runeSlice[i+1] == '/') {
					cur.WriteRune(runeSlice[i])
					i++
				}
				if i+1 < n {
					cur.WriteString("*/")
					i += 2
				}
			} else {
				cur.WriteRune(c)
				i++
			}
		case ';':
			stmt := strings.TrimSpace(cur.String())
			if stmt != "" {
				stmts = append(stmts, stmt)
			}
			cur.Reset()
			i++
		default:
			cur.WriteRune(c)
			i++
		}
	}
	stmt := strings.TrimSpace(cur.String())
	if stmt != "" {
		stmts = append(stmts, stmt)
	}
	return stmts
}

// tableFromStatement extracts the table name from INSERT/UPDATE/DELETE/ALTER/DROP
// statements so realtime change events can be emitted for SQL editor batches.
var writeTableRes = regexp.MustCompile("(?is)^\\s*(?:INSERT\\s+INTO|UPDATE\\s+(?:OR\\s+\\w+\\s+)?|DELETE\\s+FROM|ALTER\\s+TABLE|DROP\\s+TABLE(?:\\s+IF\\s+EXISTS)?)\\s+(?:IF\\s+EXISTS\\s+)?[\"'`\\[]?([A-Za-z_][A-Za-z0-9_]*)")

func tablesFromStatement(stmt string) []string {
	m := writeTableRes.FindStringSubmatch(stmt)
	if m == nil {
		return nil
	}
	return []string{m[1]}
}

// ============================================================================
// CONFIGURATION
// ============================================================================

// Config is the openbase.json document. Paths are relative to the working
// directory unless absolute.
type Config struct {
	Server struct {
		Host             string `json:"host"`
		Port             int    `json:"port"`
		ReadTimeoutSec   int    `json:"read_timeout_sec"`
		WriteTimeoutSec  int    `json:"write_timeout_sec"`
	} `json:"server"`
	Data struct {
		Dir string `json:"dir"`
	} `json:"data"`
	Database struct {
		Path string `json:"path"`
	} `json:"database"`
	Storage struct {
		Dir          string `json:"dir"`
		MaxUploadMB  int    `json:"max_upload_mb"`
	} `json:"storage"`
	JWT struct {
		Secret          string `json:"secret"`
		AccessTTLMin    int    `json:"access_ttl_min"`
		RefreshTTLHours int    `json:"refresh_ttl_hours"`
	} `json:"jwt"`
	API struct {
		RateLimitRPS    int      `json:"rate_limit_rps"`
		RateLimitBurst int      `json:"rate_limit_burst"`
		RequestLogDays  int      `json:"request_log_days"`
		CorsOrigins     []string `json:"cors_origins"`
	} `json:"api"`
	MQTT struct {
		Enabled       bool   `json:"enabled"`
		Mode          string `json:"mode"` // "builtin" | "external"
		Host          string `json:"host"`
		Port          int    `json:"port"`
		URL           string `json:"url"` // for external mode, e.g. tcp://user:pass@broker:1883
		Username      string `json:"username"`
		Password      string `json:"password"`
		ClientID      string `json:"client_id"`
		Prefix        string `json:"prefix"` // topic prefix, default "openbase"
		KeepAliveSec  int    `json:"keep_alive_sec"`
	} `json:"mqtt"`
	Logging struct {
		Level         string `json:"level"` // debug|info|warn|error
		File          string `json:"file"`
		MaxMB         int    `json:"max_mb"`
		KeepFiles     int    `json:"keep_files"`
		RetentionDays int    `json:"retention_days"`
	} `json:"logging"`
	Backup struct {
		Dir           string `json:"dir"`
		Auto          bool   `json:"auto"`
		IntervalHours int    `json:"interval_hours"`
		Keep          int    `json:"keep"`
	} `json:"backup"`
	IoT struct {
		HeartbeatTimeoutSec   int `json:"heartbeat_timeout_sec"`
		TelemetryRetentionDays int `json:"telemetry_retention_days"`
		CommandTimeoutSec      int `json:"command_timeout_sec"`
	} `json:"iot"`
	SMTP struct {
		Enabled  bool   `json:"enabled"`
		Host     string `json:"host"`
		Port     int    `json:"port"`
		Username string `json:"username"`
		Password string `json:"password"`
		From     string `json:"from"`
	} `json:"smtp"`
}

// ConfigManager loads, defaults and persists openbase.json.
type ConfigManager struct {
	mu   sync.Mutex
	path string
	cfg  *Config
}

func defaultConfig() *Config {
	c := &Config{}
	c.Server.Host = "0.0.0.0"
	c.Server.Port = 8080
	c.Server.ReadTimeoutSec = 75
	c.Server.WriteTimeoutSec = 120
	c.Data.Dir = "data"
	c.Database.Path = "data/openbase.db"
	c.Storage.Dir = "data/storage"
	c.Storage.MaxUploadMB = 100
	c.JWT.Secret = "" // generated on first run
	c.JWT.AccessTTLMin = 60
	c.JWT.RefreshTTLHours = 24 * 30
	c.API.RateLimitRPS = 200
	c.API.RateLimitBurst = 400
	c.API.RequestLogDays = 7
	c.API.CorsOrigins = []string{}
	c.MQTT.Enabled = false
	c.MQTT.Mode = "builtin"
	c.MQTT.Host = "0.0.0.0"
	c.MQTT.Port = 1883
	c.MQTT.Prefix = "openbase"
	c.MQTT.KeepAliveSec = 60
	c.Logging.Level = "info"
	c.Logging.File = "data/logs/openbase.log"
	c.Logging.MaxMB = 10
	c.Logging.KeepFiles = 3
	c.Logging.RetentionDays = 14
	c.Backup.Dir = "data/backups"
	c.Backup.Auto = false
	c.Backup.IntervalHours = 24
	c.Backup.Keep = 10
	c.IoT.HeartbeatTimeoutSec = 60
	c.IoT.TelemetryRetentionDays = 90
	c.IoT.CommandTimeoutSec = 60
	c.SMTP.Enabled = false
	c.SMTP.Port = 587
	return c
}

// LoadConfig reads the config file at path, applying defaults for anything
// missing and generating secrets when absent. If the file does not exist it is
// created with pure defaults (secrets are generated in-place).
func LoadConfig(path string) (*ConfigManager, error) {
	cm := &ConfigManager{path: path, cfg: defaultConfig()}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			// Fresh install: generate the JWT secret and persist.
			cm.cfg.JWT.Secret = randomHex(32)
			if err := cm.Save(); err != nil {
				return nil, err
			}
			return cm, nil
		}
		return nil, err
	}
	if err := json.Unmarshal(raw, cm.cfg); err != nil {
		return nil, fmt.Errorf("invalid config %s: %w", path, err)
	}
	cm.applyDefaults()
	if cm.cfg.JWT.Secret == "" {
		cm.cfg.JWT.Secret = randomHex(32)
	}
	if err := cm.Save(); err != nil {
		return nil, err
	}
	return cm, nil
}

func (cm *ConfigManager) applyDefaults() {
	d := defaultConfig()
	if cm.cfg.Server.Host == "" {
		cm.cfg.Server.Host = d.Server.Host
	}
	if cm.cfg.Server.Port == 0 {
		cm.cfg.Server.Port = d.Server.Port
	}
	if cm.cfg.Server.ReadTimeoutSec == 0 {
		cm.cfg.Server.ReadTimeoutSec = d.Server.ReadTimeoutSec
	}
	if cm.cfg.Server.WriteTimeoutSec == 0 {
		cm.cfg.Server.WriteTimeoutSec = d.Server.WriteTimeoutSec
	}
	if cm.cfg.Data.Dir == "" {
		cm.cfg.Data.Dir = d.Data.Dir
	}
	if cm.cfg.Database.Path == "" {
		cm.cfg.Database.Path = d.Database.Path
	}
	if cm.cfg.Storage.Dir == "" {
		cm.cfg.Storage.Dir = d.Storage.Dir
	}
	if cm.cfg.Storage.MaxUploadMB == 0 {
		cm.cfg.Storage.MaxUploadMB = d.Storage.MaxUploadMB
	}
	if cm.cfg.JWT.AccessTTLMin == 0 {
		cm.cfg.JWT.AccessTTLMin = d.JWT.AccessTTLMin
	}
	if cm.cfg.JWT.RefreshTTLHours == 0 {
		cm.cfg.JWT.RefreshTTLHours = d.JWT.RefreshTTLHours
	}
	if cm.cfg.API.RateLimitRPS == 0 {
		cm.cfg.API.RateLimitRPS = d.API.RateLimitRPS
	}
	if cm.cfg.API.RateLimitBurst == 0 {
		cm.cfg.API.RateLimitBurst = d.API.RateLimitBurst
	}
	if cm.cfg.API.RequestLogDays == 0 {
		cm.cfg.API.RequestLogDays = d.API.RequestLogDays
	}
	if cm.cfg.MQTT.Host == "" {
		cm.cfg.MQTT.Host = d.MQTT.Host
	}
	if cm.cfg.MQTT.Port == 0 {
		cm.cfg.MQTT.Port = d.MQTT.Port
	}
	if cm.cfg.MQTT.Mode == "" {
		cm.cfg.MQTT.Mode = "builtin"
	}
	if cm.cfg.MQTT.Prefix == "" {
		cm.cfg.MQTT.Prefix = d.MQTT.Prefix
	}
	if cm.cfg.MQTT.KeepAliveSec == 0 {
		cm.cfg.MQTT.KeepAliveSec = d.MQTT.KeepAliveSec
	}
	if cm.cfg.Logging.Level == "" {
		cm.cfg.Logging.Level = d.Logging.Level
	}
	if cm.cfg.Logging.File == "" {
		cm.cfg.Logging.File = d.Logging.File
	}
	if cm.cfg.Logging.MaxMB == 0 {
		cm.cfg.Logging.MaxMB = d.Logging.MaxMB
	}
	if cm.cfg.Logging.KeepFiles == 0 {
		cm.cfg.Logging.KeepFiles = d.Logging.KeepFiles
	}
	if cm.cfg.Logging.RetentionDays == 0 {
		cm.cfg.Logging.RetentionDays = d.Logging.RetentionDays
	}
	if cm.cfg.Backup.Dir == "" {
		cm.cfg.Backup.Dir = d.Backup.Dir
	}
	if cm.cfg.Backup.IntervalHours == 0 {
		cm.cfg.Backup.IntervalHours = d.Backup.IntervalHours
	}
	if cm.cfg.Backup.Keep == 0 {
		cm.cfg.Backup.Keep = d.Backup.Keep
	}
	if cm.cfg.IoT.HeartbeatTimeoutSec == 0 {
		cm.cfg.IoT.HeartbeatTimeoutSec = d.IoT.HeartbeatTimeoutSec
	}
	if cm.cfg.IoT.TelemetryRetentionDays == 0 {
		cm.cfg.IoT.TelemetryRetentionDays = d.IoT.TelemetryRetentionDays
	}
	if cm.cfg.IoT.CommandTimeoutSec == 0 {
		cm.cfg.IoT.CommandTimeoutSec = d.IoT.CommandTimeoutSec
	}
	if cm.cfg.SMTP.Port == 0 {
		cm.cfg.SMTP.Port = d.SMTP.Port
	}
}

// Save atomically persists the current config to disk.
func (cm *ConfigManager) Save() error {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	out, err := json.MarshalIndent(cm.cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := cm.path + ".tmp"
	if err := os.WriteFile(tmp, out, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, cm.path)
}

func (cm *ConfigManager) Get() *Config {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	return cm.cfg
}

func (cm *ConfigManager) Update(fn func(c *Config)) error {
	cm.mu.Lock()
	fn(cm.cfg)
	cm.mu.Unlock()
	return cm.Save()
}

// ============================================================================
// LOGGING MANAGER — structured JSON logs: stdout + rotating file + ring buffer
// + persisted system/security/activity logs.
// ============================================================================

var logLevels = map[string]int{"debug": 0, "info": 1, "warn": 2, "error": 3}

// LogEntry is one structured log record.
type LogEntry struct {
	TS      string         `json:"ts"`
	Level   string         `json:"level"`
	Source  string         `json:"source"`
	Message string         `json:"message"`
	Meta    map[string]any `json:"meta,omitempty"`
}

type LoggingManager struct {
	mu       sync.Mutex
	level    int
	file     *os.File
	path     string
	maxBytes int64
	keep     int
	ring     []LogEntry
	db       *sql.DB
}

func NewLoggingManager(path, level string, maxMB, keep int) *LoggingManager {
	lm := &LoggingManager{path: path, level: 1, maxBytes: int64(maxMB) << 20, keep: keep, ring: make([]LogEntry, 0, 512)}
	if lv, ok := logLevels[strings.ToLower(level)]; ok {
		lm.level = lv
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		_ = ensureDir(dir)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err == nil {
		lm.file = f
	}
	return lm
}

// SetDB attaches the database for persisted logs (called after DB init).
func (lm *LoggingManager) SetDB(db *sql.DB) { lm.db = db }

func (lm *LoggingManager) Log(level, source, message string, meta map[string]any) {
	lv, ok := logLevels[level]
	if !ok {
		lv = 1
	}
	if lv < lm.level {
		return
	}
	e := LogEntry{TS: nowISO(), Level: level, Source: source, Message: message, Meta: meta}
	lm.mu.Lock()
	defer lm.mu.Unlock()
	if lm.file != nil {
		if b, err := json.Marshal(e); err == nil {
			lm.file.Write(append(b, '\n'))
			lm.maybeRotate()
		}
	}
	lm.ring = append(lm.ring, e)
	if len(lm.ring) > 500 {
		lm.ring = lm.ring[len(lm.ring)-500:]
	}
}

func (lm *LoggingManager) maybeRotate() {
	if lm.file == nil || lm.maxBytes <= 0 {
		return
	}
	st, err := lm.file.Stat()
	if err != nil || st.Size() < lm.maxBytes {
		return
	}
	lm.file.Close()
	for i := lm.keep - 1; i >= 1; i-- {
		os.Rename(fmt.Sprintf("%s.%d", lm.path, i), fmt.Sprintf("%s.%d", lm.path, i+1))
	}
	os.Rename(lm.path, lm.path+".1")
	f, err := os.OpenFile(lm.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err == nil {
		lm.file = f
	} else {
		lm.file = nil
	}
}

// Debug/Info/Warn/Error log with source.
func (lm *LoggingManager) Debug(source, msg string, meta map[string]any) { lm.Log("debug", source, msg, meta) }
func (lm *LoggingManager) Info(source, msg string, meta map[string]any)  { lm.Log("info", source, msg, meta) }
func (lm *LoggingManager) Warn(source, msg string, meta map[string]any)  { lm.Log("warn", source, msg, meta) }
func (lm *LoggingManager) Error(source, msg string, meta map[string]any) {
	lm.Log("error", source, msg, meta)
	lm.persist("error", source, msg, meta)
}

// Security records a security-relevant event (always persisted).
func (lm *LoggingManager) Security(event string, meta map[string]any) {
	lm.Log("warn", "security", event, meta)
	lm.persist("warn", "security", event, meta)
}

// Activity records a dashboard/API activity event for the overview feed.
func (lm *LoggingManager) Activity(event string, meta map[string]any) {
	lm.Log("info", "activity", event, meta)
	lm.persist("info", "activity", event, meta)
}

func (lm *LoggingManager) persist(level, source, message string, meta map[string]any) {
	if lm.db == nil {
		return
	}
	var metaJSON any
	if meta != nil {
		if b, err := json.Marshal(meta); err == nil {
			metaJSON = string(b)
		}
	}
	_, err := lm.db.Exec(`INSERT INTO _logs (ts, level, source, message, meta) VALUES (?,?,?,?,?)`,
		nowISO(), level, source, message, metaJSON)
	if err != nil {
		lm.Log("warn", "logging", "failed to persist log", map[string]any{"error": err.Error()})
	}
}

// QueryLogs returns persisted logs matching filters.
func (lm *LoggingManager) QueryLogs(level, source, search string, limit, offset int) ([]LogEntry, int, error) {
	if lm.db == nil {
		return nil, 0, nil
	}
	where := []string{"1=1"}
	args := []any{}
	if level != "" {
		where = append(where, "level = ?")
		args = append(args, level)
	}
	if source != "" {
		where = append(where, "source = ?")
		args = append(args, source)
	}
	if search != "" {
		where = append(where, "(message LIKE ? OR meta LIKE ?)")
		args = append(args, "%"+search+"%", "%"+search+"%")
	}
	w := strings.Join(where, " AND ")
	var total int
	if err := lm.db.QueryRow("SELECT COUNT(*) FROM _logs WHERE "+w, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := lm.db.Query("SELECT ts, level, source, message, COALESCE(meta,'') FROM _logs WHERE "+w+" ORDER BY id DESC LIMIT ? OFFSET ?",
		append(args, limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []LogEntry{}
	for rows.Next() {
		var e LogEntry
		var meta string
		if err := rows.Scan(&e.TS, &e.Level, &e.Source, &e.Message, &meta); err != nil {
			return nil, 0, err
		}
		if meta != "" {
			_ = json.Unmarshal([]byte(meta), &e.Meta)
		}
		out = append(out, e)
	}
	return out, total, rows.Err()
}

// Ring returns the in-memory log tail.
func (lm *LoggingManager) Ring() []LogEntry {
	lm.mu.Lock()
	defer lm.mu.Unlock()
	out := make([]LogEntry, len(lm.ring))
	copy(out, lm.ring)
	return out
}

// Retain deletes persisted logs older than n days.
func (lm *LoggingManager) Retain(days int) (int64, error) {
	if lm.db == nil {
		return 0, nil
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -days).Format(tsFormat)
	res, err := lm.db.Exec("DELETE FROM _logs WHERE ts < ?", cutoff)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ============================================================================
// EVENT BUS — synchronous fan-out to internal subscribers; subscribers must
// be non-blocking (webhook delivery uses its own bounded queue).
// ============================================================================

type EventBus struct {
	mu   sync.RWMutex
	subs map[int64]func(event string, payload map[string]any)
	next atomic.Int64
}

func NewEventBus() *EventBus { return &EventBus{subs: map[int64]func(string, map[string]any){}} }

// Subscribe registers a handler and returns its unsubscribe function.
func (b *EventBus) Subscribe(fn func(event string, payload map[string]any)) func() {
	id := b.next.Add(1)
	b.mu.Lock()
	b.subs[id] = fn
	b.mu.Unlock()
	return func() {
		b.mu.Lock()
		delete(b.subs, id)
		b.mu.Unlock()
	}
}

// Publish dispatches an event to all subscribers. Never blocks: panics inside
// subscribers are recovered so eventing can never take down the server.
func (b *EventBus) Publish(event string, payload map[string]any) {
	b.mu.RLock()
	subs := make([]func(string, map[string]any), 0, len(b.subs))
	for _, fn := range b.subs {
		subs = append(subs, fn)
	}
	b.mu.RUnlock()
	for _, fn := range subs {
		func() {
			defer func() {
				if r := recover(); r != nil {
					fmt.Fprintf(os.Stderr, "event bus subscriber panic on %s: %v\n", event, r)
				}
			}()
			fn(event, payload)
		}()
	}
}

// ============================================================================
// DATABASE MANAGER — SQLite (modernc.org/sqlite, pure Go), WAL mode,
// foreign keys on, IMMEDIATE transactions, prepared statements via database/sql.
// ============================================================================

// StmtResult is the outcome of one statement in a batch.
type StmtResult struct {
	SQL          string           `json:"sql"`
	Columns      []string         `json:"columns,omitempty"`
	Rows         []map[string]any `json:"rows,omitempty"`
	RowsAffected int64            `json:"rows_affected"`
	DurationMs   float64          `json:"duration_ms"`
}

// ColumnInfo describes one table column (from PRAGMA table_info).
type ColumnInfo struct {
	CID       int    `json:"cid"`
	Name      string `json:"name"`
	Type      string `json:"type"`
	NotNull   bool   `json:"not_null"`
	DfltValue any    `json:"default"`
	PK        bool   `json:"pk"`
}

// IndexInfo describes one index.
type IndexInfo struct {
	Name   string   `json:"name"`
	Unique bool     `json:"unique"`
	Origin string   `json:"origin"`
	Column string   `json:"column"`
}

// ForeignKey describes one relationship.
type ForeignKey struct {
	Table     string `json:"table"`
	From      string `json:"from"`
	To        string `json:"to"`
	OnDelete  string `json:"on_delete"`
	OnUpdate  string `json:"on_update"`
}

// TableInfo is a full introspection of one table.
type TableInfo struct {
	Name        string       `json:"name"`
	Columns     []ColumnInfo `json:"columns"`
	Indexes     []IndexInfo  `json:"indexes"`
	ForeignKeys []ForeignKey `json:"foreign_keys"`
	RowCount   int64        `json:"row_count"`
	Internal   bool         `json:"internal"`
}

// DatabaseManager owns the sql.DB handle and every database operation.
type DatabaseManager struct {
	mu        sync.Mutex // serializes destructive operations (restore)
	db        *sql.DB
	path      string
	log       *LoggingManager
	queryTime atomic.Int64 // cumulative query microseconds
	queryN    atomic.Int64
	slowMs    float64
}

func sqliteDSN(path string) string {
	return "file:" + path +
		"?_pragma=journal_mode(WAL)" +
		"&_pragma=foreign_keys(1)" +
		"&_pragma=busy_timeout(10000)" +
		"&_pragma=synchronous(NORMAL)" +
		"&_txlock=immediate"
}

// OpenDatabase opens (creating if needed) the SQLite database.
func OpenDatabase(path string, log *LoggingManager) (*DatabaseManager, error) {
	if err := ensureDir(filepath.Dir(path)); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	db, err := sql.Open("sqlite", sqliteDSN(path))
	if err != nil {
		return nil, err
	}
	// SQLite allows a single writer; a modest pool keeps concurrent readers
	// snappy while busy_timeout serializes writers safely.
	db.SetMaxOpenConns(8)
	db.SetMaxIdleConns(8)
	db.SetConnMaxLifetime(0)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("open sqlite %s: %w", path, err)
	}
	return &DatabaseManager{db: db, path: path, log: log, slowMs: 100}, nil
}

func (d *DatabaseManager) DB() *sql.DB { return d.db }

func (d *DatabaseManager) Close() error { return d.db.Close() }

// Path returns the database file path.
func (d *DatabaseManager) Path() string { return d.path }

// internalSchema is migration 0001: every OpenBase system table.
const internalSchema = `
CREATE TABLE IF NOT EXISTS _settings (
  key TEXT PRIMARY KEY,
  value TEXT
);
CREATE TABLE IF NOT EXISTS _users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'authenticated',
  email_verified INTEGER NOT NULL DEFAULT 0,
  verification_token TEXT,
  reset_token TEXT,
  reset_expires TEXT,
  disabled INTEGER NOT NULL DEFAULT 0,
  metadata TEXT,
  created_at TEXT NOT NULL,
  last_login TEXT
);
CREATE TABLE IF NOT EXISTS _sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES _users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  user_agent TEXT,
  ip TEXT,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  last_used TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON _sessions(user_id);
CREATE TABLE IF NOT EXISTS _api_keys (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  key_hash TEXT NOT NULL UNIQUE,
  key_prefix TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'anonymous',
  user_id TEXT,
  scopes TEXT,
  created_at TEXT NOT NULL,
  last_used TEXT,
  disabled INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS _roles (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  description TEXT,
  permissions TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS _policies (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  table_name TEXT NOT NULL,
  action TEXT NOT NULL,
  allow_roles TEXT NOT NULL,
  condition TEXT,
  priority INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS _table_settings (
  table_name TEXT PRIMARY KEY,
  rest_enabled INTEGER NOT NULL DEFAULT 1,
  description TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS _buckets (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  public INTEGER NOT NULL DEFAULT 0,
  mime_types TEXT,
  max_size INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT
);
CREATE TABLE IF NOT EXISTS _files (
  id TEXT PRIMARY KEY,
  bucket_id TEXT NOT NULL REFERENCES _buckets(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  folder TEXT NOT NULL DEFAULT '',
  path TEXT NOT NULL,
  size INTEGER NOT NULL,
  mime TEXT NOT NULL,
  sha256 TEXT,
  uploaded_by TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_files_bucket_folder ON _files(bucket_id, folder);
CREATE TABLE IF NOT EXISTS _device_groups (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  description TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS _devices (
  id TEXT PRIMARY KEY,
  device_id TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  token_hash TEXT NOT NULL,
  group_id TEXT REFERENCES _device_groups(id) ON DELETE SET NULL,
  status TEXT NOT NULL DEFAULT 'offline',
  metadata TEXT,
  last_seen TEXT,
  created_at TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS _telemetry (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  device_id TEXT NOT NULL,
  ts TEXT NOT NULL,
  data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_telemetry_device_ts ON _telemetry(device_id, ts);
CREATE TABLE IF NOT EXISTS _commands (
  id TEXT PRIMARY KEY,
  device_id TEXT NOT NULL,
  command TEXT NOT NULL,
  payload TEXT,
  status TEXT NOT NULL DEFAULT 'pending',
  created_by TEXT,
  created_at TEXT NOT NULL,
  sent_at TEXT,
  ack_at TEXT,
  response TEXT,
  expires_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_commands_device ON _commands(device_id, status);
CREATE TABLE IF NOT EXISTS _alert_rules (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  device_id TEXT,
  metric TEXT NOT NULL,
  operator TEXT NOT NULL,
  threshold REAL NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS _alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  rule_id TEXT NOT NULL,
  device_id TEXT NOT NULL,
  metric TEXT NOT NULL,
  value REAL NOT NULL,
  message TEXT NOT NULL,
  ts TEXT NOT NULL,
  acknowledged INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON _alerts(ts);
CREATE TABLE IF NOT EXISTS _webhooks (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  url TEXT NOT NULL,
  events TEXT NOT NULL,
  secret TEXT NOT NULL,
  headers TEXT,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  last_delivery TEXT
);
CREATE TABLE IF NOT EXISTS _webhook_deliveries (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  webhook_id TEXT NOT NULL,
  event TEXT NOT NULL,
  status TEXT NOT NULL,
  response_code INTEGER,
  attempts INTEGER NOT NULL DEFAULT 0,
  error TEXT,
  payload TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_whdel_webhook ON _webhook_deliveries(webhook_id, id DESC);
CREATE TABLE IF NOT EXISTS _jobs (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  kind TEXT NOT NULL,
  interval_sec INTEGER NOT NULL DEFAULT 0,
  run_at TEXT,
  payload TEXT,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  last_run TEXT,
  next_run TEXT
);
CREATE TABLE IF NOT EXISTS _job_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  job_id TEXT NOT NULL,
  status TEXT NOT NULL,
  output TEXT,
  started_at TEXT NOT NULL,
  finished_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_job_runs_job ON _job_runs(job_id, id DESC);
CREATE TABLE IF NOT EXISTS _query_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sql TEXT NOT NULL,
  ok INTEGER NOT NULL,
  duration_ms REAL NOT NULL,
  rows INTEGER NOT NULL,
  error TEXT,
  user TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS _saved_queries (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  sql TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT
);
CREATE TABLE IF NOT EXISTS _migrations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL DEFAULT 'internal',
  sql TEXT,
  applied_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS _request_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  method TEXT NOT NULL,
  path TEXT NOT NULL,
  status INTEGER NOT NULL,
  duration_ms REAL NOT NULL,
  ip TEXT,
  user_agent TEXT,
  user TEXT
);
CREATE INDEX IF NOT EXISTS idx_reqlogs_ts ON _request_logs(ts);
CREATE TABLE IF NOT EXISTS _logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  level TEXT NOT NULL,
  source TEXT NOT NULL,
  message TEXT NOT NULL,
  meta TEXT
);
CREATE INDEX IF NOT EXISTS idx_logs_ts ON _logs(ts);
CREATE INDEX IF NOT EXISTS idx_logs_level ON _logs(level, ts);
`

// internalMigrations are idempotent, ordered, and recorded in _migrations.
var internalMigrations = []struct {
	Name string
	SQL  string
}{
	{"0001_core_system_tables", internalSchema},
}

// Init applies pending internal migrations. Safe to run on every start.
func (d *DatabaseManager) Init() error {
	if _, err := d.db.Exec(`CREATE TABLE IF NOT EXISTS _migrations (
		id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE,
		kind TEXT NOT NULL DEFAULT 'internal', sql TEXT, applied_at TEXT NOT NULL)`); err != nil {
		return fmt.Errorf("bootstrap migrations table: %w", err)
	}
	for _, m := range internalMigrations {
		var one int
		err := d.db.QueryRow(`SELECT COUNT(*) FROM _migrations WHERE name = ?`, m.Name).Scan(&one)
		if err != nil {
			return err
		}
		if one > 0 {
			continue
		}
		tx, err := d.db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(m.SQL); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %s: %w", m.Name, err)
		}
		if _, err := tx.Exec(`INSERT INTO _migrations (name, kind, sql, applied_at) VALUES (?, 'internal', ?, ?)`,
			m.Name, m.SQL, nowISO()); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
		d.log.Info("database", "applied migration", map[string]any{"migration": m.Name})
	}
	return nil
}

// Exec runs a single statement (prepared automatically by database/sql).
func (d *DatabaseManager) Exec(query string, args ...any) (sql.Result, error) {
	start := time.Now()
	res, err := d.db.Exec(query, args...)
	d.recordQueryTime(query, start, err)
	return res, err
}

func (d *DatabaseManager) recordQueryTime(query string, start time.Time, err error) {
	dur := time.Since(start)
	d.queryTime.Add(int64(dur))
	d.queryN.Add(1)
	if err == nil && d.slowMs > 0 && float64(dur.Microseconds())/1000 > d.slowMs {
		d.log.Warn("database", "slow query", map[string]any{
			"ms": float64(dur.Microseconds()) / 1000, "sql": truncate(query, 300)})
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// QueryMaps runs a SELECT and returns all rows as maps.
func (d *DatabaseManager) QueryMaps(query string, args ...any) ([]map[string]any, []string, error) {
	start := time.Now()
	rows, err := d.db.Query(query, args...)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	out, cols, err := scanRows(rows)
	d.recordQueryTime(query, start, err)
	return out, cols, err
}

// QueryMap runs a SELECT returning at most one row as a map.
func (d *DatabaseManager) QueryMap(query string, args ...any) (map[string]any, error) {
	ms, _, err := d.QueryMaps(query, args...)
	if err != nil {
		return nil, err
	}
	if len(ms) == 0 {
		return nil, sql.ErrNoRows
	}
	return ms[0], nil
}

// Rows is a convenience wrapper returning only rows and error.
func (d *DatabaseManager) Rows(query string, args ...any) ([]map[string]any, error) {
	ms, _, err := d.QueryMaps(query, args...)
	return ms, err
}

func scanRows(rows *sql.Rows) ([]map[string]any, []string, error) {
	cols, err := rows.Columns()
	if err != nil {
		return nil, nil, err
	}
	n := len(cols)
	out := make([]map[string]any, 0, 16)
	for rows.Next() {
		vals := make([]any, n)
		ptrs := make([]any, n)
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, nil, err
		}
		m := make(map[string]any, n)
		for i, c := range cols {
			m[c] = normalizeDBValue(vals[i])
		}
		out = append(out, m)
	}
	return out, cols, rows.Err()
}

// normalizeDBValue converts database driver values into JSON-friendly values.
func normalizeDBValue(v any) any {
	switch t := v.(type) {
	case []byte:
		return string(t)
	default:
		return v
	}
}

// ExecBatch runs a batch of statements inside one transaction: either every
// statement applies or none does. Returns per-statement results. SELECT rows
// within the transaction are captured and returned.
func (d *DatabaseManager) ExecBatch(statements []string) ([]StmtResult, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	tx, err := d.db.Begin()
	if err != nil {
		return nil, err
	}
	results := make([]StmtResult, 0, len(statements))
	rollback := func(e error) ([]StmtResult, error) {
		tx.Rollback()
		return results, e
	}
	for _, stmt := range statements {
		start := time.Now()
		trimmed := strings.TrimSpace(stmt)
		upper := strings.ToUpper(trimmed)
		isSelect := strings.HasPrefix(upper, "SELECT") || strings.HasPrefix(upper, "WITH") ||
			strings.HasPrefix(upper, "PRAGMA") || strings.HasPrefix(upper, "EXPLAIN")
		var res StmtResult
		res.SQL = stmt
		if isSelect {
			rows, err := tx.Query(trimmed)
			if err != nil {
				return rollback(fmt.Errorf("%w — in: %s", err, truncate(stmt, 120)))
			}
			ms, cols, err := scanRows(rows)
			rows.Close()
			if err != nil {
				return rollback(err)
			}
			res.Columns = cols
			res.Rows = ms
			res.RowsAffected = int64(len(ms))
		} else {
			sqlRes, err := tx.Exec(trimmed)
			if err != nil {
				return rollback(fmt.Errorf("%w — in: %s", err, truncate(stmt, 120)))
			}
			if sqlRes != nil {
				res.RowsAffected, _ = sqlRes.RowsAffected()
			}
		}
		res.DurationMs = float64(time.Since(start).Microseconds()) / 1000
		results = append(results, res)
	}
	if err := tx.Commit(); err != nil {
		return results, err
	}
	return results, nil
}

// UserMigrations returns recorded user migrations.
func (d *DatabaseManager) UserMigrations() ([]map[string]any, error) {
	return d.Rows(`SELECT id, name, kind, COALESCE(sql,'') AS sql, applied_at
		FROM _migrations WHERE kind = 'user' ORDER BY id`)
}

// ApplyMigration records and applies a named user migration atomically.
func (d *DatabaseManager) ApplyMigration(name, script string) ([]StmtResult, error) {
	stmts := splitSQLStatements(script)
	quotedName, _ := scalarSQLLiteral(name)
	quotedScript, _ := scalarSQLLiteral(script)
	quotedTime, _ := scalarSQLLiteral(nowISO())
	insertSQL := fmt.Sprintf(`INSERT INTO _migrations (name, kind, sql, applied_at) VALUES (%s, 'user', %s, %s)`,
		quotedName, quotedScript, quotedTime)
	results, err := d.ExecBatch(append([]string{insertSQL}, stmts...))
	if err != nil {
		return results, err
	}
	return results, nil
}

// Tables lists tables (optionally including internal ones), excluding
// sqlite's own shadow tables.
func (d *DatabaseManager) Tables(includeInternal bool) ([]string, error) {
	ms, _, err := d.QueryMaps(`SELECT name FROM sqlite_master
		WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, m := range ms {
		name, _ := m["name"].(string)
		if !includeInternal && isInternalTable(name) {
			continue
		}
		out = append(out, name)
	}
	return out, nil
}

// TableExists checks for a table.
func (d *DatabaseManager) TableExists(name string) bool {
	var one int
	err := d.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name = ?`, name).Scan(&one)
	return err == nil && one > 0
}

// TableIntrospect returns columns, indexes, foreign keys and row count.
func (d *DatabaseManager) TableIntrospect(name string) (*TableInfo, error) {
	if !d.TableExists(name) {
		return nil, fmt.Errorf("table %q does not exist", name)
	}
	info := &TableInfo{Name: name, Internal: isInternalTable(name), Columns: []ColumnInfo{},
		Indexes: []IndexInfo{}, ForeignKeys: []ForeignKey{}}
	rows, err := d.db.Query(`PRAGMA table_info("` + strings.ReplaceAll(name, `"`, ``) + `")`)
	if err != nil {
		return nil, err
	}
	raw, _, err := scanRows(rows)
	rows.Close()
	if err != nil {
		return nil, err
	}
	for _, r := range raw {
		c := ColumnInfo{}
		c.CID = int(asInt64(r["cid"]))
		c.Name, _ = r["name"].(string)
		c.Type, _ = r["type"].(string)
		c.NotNull = asInt64(r["notnull"]) == 1
		c.PK = asInt64(r["pk"]) > 0
		c.DfltValue = r["dflt_value"]
		info.Columns = append(info.Columns, c)
	}
	idxRows, err := d.db.Query(`PRAGMA index_list("` + strings.ReplaceAll(name, `"`, ``) + `")`)
	if err == nil {
		rawIdx, _, e := scanRows(idxRows)
		idxRows.Close()
		if e == nil {
			for _, r := range rawIdx {
				idxName, _ := r["name"].(string)
				// one entry per indexed column (multi-column indexes repeat with same name)
				colRows, err := d.db.Query(`PRAGMA index_info("` + strings.ReplaceAll(idxName, `"`, ``) + `")`)
				if err != nil {
					continue
				}
				cols, _, e2 := scanRows(colRows)
				colRows.Close()
				if e2 != nil {
					continue
				}
				for _, cr := range cols {
					info.Indexes = append(info.Indexes, IndexInfo{
						Name:   idxName,
						Unique: asInt64(r["unique"]) == 1,
						Origin: fmt.Sprintf("%v", r["origin"]),
						Column: fmt.Sprintf("%v", cr["name"]),
					})
				}
			}
		}
	}
	fkRows, err := d.db.Query(`PRAGMA foreign_key_list("` + strings.ReplaceAll(name, `"`, ``) + `")`)
	if err == nil {
		rawFk, _, e := scanRows(fkRows)
		fkRows.Close()
		if e == nil {
			seen := map[string]bool{}
			for _, r := range rawFk {
				key := fmt.Sprintf("%v.%v->%v", r["table"], r["from"], r["to"])
				if seen[key] {
					continue
				}
				seen[key] = true
				info.ForeignKeys = append(info.ForeignKeys, ForeignKey{
					Table:    fmt.Sprintf("%v", r["table"]),
					From:     fmt.Sprintf("%v", r["from"]),
					To:       fmt.Sprintf("%v", r["to"]),
					OnDelete: fmt.Sprintf("%v", r["on_delete"]),
					OnUpdate: fmt.Sprintf("%v", r["on_update"]),
				})
			}
		}
	}
	info.RowCount, _ = d.RowCount(name)
	return info, nil
}

func asInt64(v any) int64 {
	switch t := v.(type) {
	case int64:
		return t
	case int:
		return int64(t)
	case float64:
		return int64(t)
	case string:
		n, _ := strconv.ParseInt(t, 10, 64)
		return n
	case bool:
		if t {
			return 1
		}
		return 0
	default:
		return 0
	}
}

// RowCount counts rows of a validated table name.
func (d *DatabaseManager) RowCount(table string) (int64, error) {
	if !validIdent(table) {
		return 0, fmt.Errorf("invalid table name")
	}
	var n int64
	err := d.db.QueryRow(`SELECT COUNT(*) FROM "` + table + `"`).Scan(&n)
	return n, err
}

// DBStats reports size, page and activity statistics.
func (d *DatabaseManager) DBStats() map[string]any {
	pageCount, pageSize, freelist := int64(0), int64(0), int64(0)
	_ = d.db.QueryRow("PRAGMA page_count").Scan(&pageCount)
	_ = d.db.QueryRow("PRAGMA page_size").Scan(&pageSize)
	_ = d.db.QueryRow("PRAGMA freelist_count").Scan(&freelist)
	mainSize, walSize := int64(0), int64(0)
	if st, err := os.Stat(d.path); err == nil {
		mainSize = st.Size()
	}
	if st, err := os.Stat(d.path + "-wal"); err == nil {
		walSize = st.Size()
	}
	stats := d.db.Stats()
	qn := d.queryN.Load()
	qus := d.queryTime.Load()
	avg := 0.0
	if qn > 0 {
		avg = float64(qus) / float64(qn) / 1000
	}
	return map[string]any{
		"size_bytes":        mainSize,
		"wal_size_bytes":    walSize,
		"page_count":        pageCount,
		"page_size":         pageSize,
		"freelist_count":    freelist,
		"open_connections":  stats.OpenConnections,
		"in_use":            stats.InUse,
		"idle":              stats.Idle,
		"wait_count":        stats.WaitCount,
		"queries_total":     qn,
		"avg_query_ms":      math.Round(avg*1000) / 1000,
		"journal_mode":      "WAL",
		"foreign_keys":      true,
	}
}

// IntegrityCheck runs PRAGMA integrity_check (or quick_check).
func (d *DatabaseManager) IntegrityCheck(quick bool) (string, error) {
	q := "PRAGMA integrity_check"
	if quick {
		q = "PRAGMA quick_check"
	}
	rows, err := d.db.Query(q)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var sb strings.Builder
	first := true
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err == nil {
			if !first {
				sb.WriteString("; ")
			}
			sb.WriteString(s)
			first = false
		}
	}
	return sb.String(), nil
}

// Backup creates a consistent snapshot using VACUUM INTO.
func (d *DatabaseManager) Backup(dest string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := ensureDir(filepath.Dir(dest)); err != nil {
		return err
	}
	if fileExists(dest) {
		return fmt.Errorf("backup file already exists")
	}
	_, err := d.db.Exec("VACUUM INTO ?", dest)
	return err
}

// Restore closes the database, replaces it with src (after verifying it),
// reopens and re-initializes. In-flight requests may briefly fail; callers
// should serialize around this operation.
func (d *DatabaseManager) Restore(src string, log *LoggingManager) error {
	if !fileExists(src) {
		return fmt.Errorf("backup file not found")
	}
	// verify the backup is a usable sqlite database
	chk, err := sql.Open("sqlite", "file:"+src+"?_pragma=busy_timeout(5000)&mode=ro")
	if err != nil {
		return err
	}
	var ok string
	err = chk.QueryRow("PRAGMA quick_check").Scan(&ok)
	chk.Close()
	if err != nil || strings.TrimSpace(ok) != "ok" {
		return fmt.Errorf("backup failed integrity check: %v (%s)", err, ok)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.db.Close(); err != nil {
		return err
	}
	preRestore := d.path + ".pre-restore"
	os.Remove(preRestore)
	if err := os.Rename(d.path, preRestore); err != nil {
		return err
	}
	if err := copyFile(src, d.path); err != nil {
		// put the original back on failure
		os.Rename(preRestore, d.path)
		return err
	}
	os.Remove(d.path + "-wal")
	os.Remove(d.path + "-shm")
	db, err := sql.Open("sqlite", sqliteDSN(d.path))
	if err != nil {
		return err
	}
	db.SetMaxOpenConns(8)
	db.SetMaxIdleConns(8)
	d.db = db
	if err := d.Init(); err != nil {
		return err
	}
	if log != nil {
		log.Activity("database.restored", map[string]any{"source": filepath.Base(src)})
	}
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()
	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Sync()
}

// Setting helpers on the _settings table.
func (d *DatabaseManager) GetSetting(key string) (string, bool) {
	var v string
	err := d.db.QueryRow(`SELECT value FROM _settings WHERE key = ?`, key).Scan(&v)
	return v, err == nil
}

func (d *DatabaseManager) SetSetting(key, value string) error {
	_, err := d.db.Exec(`INSERT INTO _settings (key, value) VALUES (?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// RecordQueryHistory stores one SQL editor execution.
func (d *DatabaseManager) RecordQueryHistory(q, user string, ok bool, durMs float64, rows int, errMsg string) {
	var okInt int
	if ok {
		okInt = 1
	}
	_, _ = d.db.Exec(`INSERT INTO _query_history (sql, ok, duration_ms, rows, error, user, created_at)
		VALUES (?,?,?,?,?,?,?)`, q, okInt, durMs, rows, errMsg, user, nowISO())
}

// QueryHistory returns recent SQL editor executions.
func (d *DatabaseManager) QueryHistory(limit int) ([]map[string]any, error) {
	return d.Rows(`SELECT id, sql, ok, duration_ms, rows, COALESCE(error,'') AS error,
		COALESCE(user,'') AS user, created_at FROM _query_history ORDER BY id DESC LIMIT ?`, limit)
}

// ============================================================================
// SCHEMA MANAGER — introspection, table settings, record validation and the
// table-definition layer used by the dashboard's Table Editor.
// ============================================================================

// TableSummary is one entry in the schema explorer.
type TableSummary struct {
	Name         string `json:"name"`
	Columns      int    `json:"columns"`
	RowCount     int64  `json:"row_count"`
	Internal     bool   `json:"internal"`
	RESTEnabled  bool   `json:"rest_enabled"`
	Description  string `json:"description,omitempty"`
	PolicyCount  int    `json:"policy_count"`
	SizeBytes    int64  `json:"size_bytes"`
}

// ColumnSpec is a column definition from the dashboard create-table form.
type ColumnSpec struct {
	Name          string `json:"name"`
	Type          string `json:"type"`
	PrimaryKey    bool   `json:"primary_key"`
	AutoIncrement bool   `json:"auto_increment"`
	Nullable      bool   `json:"nullable"`
	Unique        bool   `json:"unique"`
	Default       any    `json:"default"`
	ForeignKey    string `json:"foreign_key"` // "table.column"
}

// CreateTableSpec creates a table from the Table Editor.
type CreateTableSpec struct {
	Name        string       `json:"name"`
	Columns     []ColumnSpec `json:"columns"`
	Description string       `json:"description"`
	PublicRead  bool         `json:"public_read"`
}

var validColumnTypes = map[string]bool{
	"INTEGER": true, "INT": true, "TEXT": true, "REAL": true, "FLOAT": true,
	"DOUBLE": true, "BLOB": true, "NUMERIC": true, "BOOLEAN": true,
	"DATETIME": true, "TIMESTAMP": true, "DATE": true, "JSON": true,
}

type SchemaManager struct {
	db *DatabaseManager
}

func NewSchemaManager(db *DatabaseManager) *SchemaManager { return &SchemaManager{db: db} }

// ListTables returns summaries for all tables.
func (s *SchemaManager) ListTables() ([]TableSummary, error) {
	names, err := s.db.Tables(true)
	if err != nil {
		return nil, err
	}
	out := []TableSummary{}
	for _, name := range names {
		internal := isInternalTable(name)
		if internal && name == "_migrations" {
			continue // bootstrap-only
		}
		sum := TableSummary{Name: name, Internal: internal, RESTEnabled: !internal}
		if m, err := s.db.QueryMap(`SELECT COUNT(*) AS n FROM _policies WHERE table_name = ?`, name); err == nil {
			sum.PolicyCount = int(asInt64(m["n"]))
		}
		if m, err := s.db.QueryMap(`SELECT rest_enabled, COALESCE(description,'') AS d FROM _table_settings WHERE table_name = ?`, name); err == nil {
			sum.RESTEnabled = asInt64(m["rest_enabled"]) == 1
			sum.Description, _ = m["d"].(string)
		}
		if info, err := s.db.TableIntrospect(name); err == nil {
			sum.Columns = len(info.Columns)
			sum.RowCount = info.RowCount
		}
		if m, err := s.db.QueryMap(`SELECT SUM(pgsize) AS sz FROM dbstat WHERE name = ?`, name); err == nil && m["sz"] != nil {
			sum.SizeBytes = asInt64(m["sz"])
		}
		out = append(out, sum)
	}
	return out, nil
}

// GetTable returns full info + settings + rest endpoint paths.
func (s *SchemaManager) GetTable(name string) (map[string]any, error) {
	if !validIdent(name) {
		return nil, errors.New("invalid table name")
	}
	info, err := s.db.TableIntrospect(name)
	if err != nil {
		return nil, err
	}
	restEnabled := !isInternalTable(name)
	description := ""
	if m, err := s.db.QueryMap(`SELECT rest_enabled, COALESCE(description,'') AS d FROM _table_settings WHERE table_name = ?`, name); err == nil {
		restEnabled = asInt64(m["rest_enabled"]) == 1
		description, _ = m["d"].(string)
	}
	policies := []map[string]any{}
	if ms, err := s.db.Rows(`SELECT id, name, table_name, action, allow_roles, condition, priority, created_at
		FROM _policies WHERE table_name = ? ORDER BY priority DESC, name`, name); err == nil {
		policies = ms
	}
	base := "/api/data/" + name
	endpoints := []map[string]string{}
	if restEnabled && !isInternalTable(name) {
		endpoints = []map[string]string{
			{"method": "GET", "path": base, "desc": "List rows (filter/sort/paginate)"},
			{"method": "GET", "path": base + "/{id}", "desc": "Fetch one row"},
			{"method": "POST", "path": base, "desc": "Insert a row"},
			{"method": "PATCH", "path": base + "/{id}", "desc": "Update a row"},
			{"method": "DELETE", "path": base + "/{id}", "desc": "Delete a row"},
		}
	}
	return map[string]any{
		"name": info.Name, "columns": info.Columns, "indexes": info.Indexes,
		"foreign_keys": info.ForeignKeys, "row_count": info.RowCount,
		"internal": info.Internal, "rest_enabled": restEnabled,
		"description": description, "policies": policies, "endpoints": endpoints,
	}, nil
}

// EnsureSettings inserts default table settings if missing (used after any
// DDL that creates a table).
func (s *SchemaManager) EnsureSettings(table string) {
	if !s.db.TableExists(table) {
		return
	}
	_, _ = s.db.Exec(`INSERT OR IGNORE INTO _table_settings (table_name, rest_enabled, description, created_at)
		VALUES (?, 1, '', ?)`, table, nowISO())
}

// SetRESTEnabled toggles data-API exposure for a table.
func (s *SchemaManager) SetRESTEnabled(table string, enabled bool) error {
	if !s.db.TableExists(table) {
		return fmt.Errorf("table %q does not exist", table)
	}
	s.EnsureSettings(table)
	_, err := s.db.Exec(`UPDATE _table_settings SET rest_enabled = ? WHERE table_name = ?`, boolInt(enabled), table)
	return err
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// SetDescription updates the table description.
func (s *SchemaManager) SetDescription(table, desc string) error {
	s.EnsureSettings(table)
	_, err := s.db.Exec(`UPDATE _table_settings SET description = ? WHERE table_name = ?`, desc, table)
	return err
}

// CreateTable builds and applies DDL from a structured spec.
func (s *SchemaManager) CreateTable(spec CreateTableSpec) (*TableInfo, error) {
	if !validIdent(spec.Name) {
		return nil, fmt.Errorf("invalid table name %q (letters, digits, underscores; must not start with a digit)", spec.Name)
	}
	if isInternalTable(spec.Name) {
		return nil, errors.New("table names starting with '_' are reserved")
	}
	if s.db.TableExists(spec.Name) {
		return nil, fmt.Errorf("table %q already exists", spec.Name)
	}
	if len(spec.Columns) == 0 {
		return nil, errors.New("at least one column is required")
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "CREATE TABLE %s (\n", quoteIdent(spec.Name))
	sawPK := false
	for i, c := range spec.Columns {
		if i > 0 {
			sb.WriteString(",\n")
		}
		if !validIdent(c.Name) {
			return nil, fmt.Errorf("invalid column name %q", c.Name)
		}
		upType := strings.ToUpper(strings.TrimSpace(c.Type))
		if !validColumnTypes[upType] {
			return nil, fmt.Errorf("unsupported column type %q for column %q", c.Type, c.Name)
		}
		fmt.Fprintf(&sb, "  %s %s", quoteIdent(c.Name), upType)
		if c.PrimaryKey {
			if sawPK {
				return nil, errors.New("only one primary key column is supported")
			}
			sawPK = true
			sb.WriteString(" PRIMARY KEY")
			if c.AutoIncrement {
				sb.WriteString(" AUTOINCREMENT")
			}
		} else {
			if !c.Nullable {
				sb.WriteString(" NOT NULL")
			}
			if c.Unique {
				sb.WriteString(" UNIQUE")
			}
		}
		if c.Default != nil {
			dv, ok := scalarSQLLiteral(c.Default)
			if !ok {
				return nil, fmt.Errorf("column %q default must be a scalar", c.Name)
			}
			fmt.Fprintf(&sb, " DEFAULT %s", dv)
		}
		if c.ForeignKey != "" {
			parts := strings.SplitN(c.ForeignKey, ".", 2)
			if len(parts) != 2 || !validIdent(parts[0]) || !validIdent(parts[1]) {
				return nil, fmt.Errorf("column %q foreign key must be 'table.column'", c.Name)
			}
			fmt.Fprintf(&sb, " REFERENCES %s(%s)", quoteIdent(parts[0]), quoteIdent(parts[1]))
		}
	}
	sb.WriteString("\n)")
	if _, err := s.db.Exec(sb.String()); err != nil {
		return nil, err
	}
	if _, err := s.db.Exec(`INSERT INTO _table_settings (table_name, rest_enabled, description, created_at) VALUES (?,?,?,?)`,
		spec.Name, 1, spec.Description, nowISO()); err != nil {
		return nil, err
	}
	if spec.PublicRead {
		if _, err := s.db.Exec(`INSERT INTO _policies (id, name, table_name, action, allow_roles, condition, priority, created_at)
			VALUES (?,?,?,?,?,?,0,?)`,
			newID("pol"), "Public read (auto)", spec.Name, "read",
			`["anonymous","authenticated"]`, nil, nowISO()); err != nil {
			return nil, err
		}
	}
	return s.db.TableIntrospect(spec.Name)
}

// AddColumn applies ALTER TABLE ADD COLUMN.
func (s *SchemaManager) AddColumn(table, name, typ string, nullable bool, defaultValue any) error {
	if !s.db.TableExists(table) {
		return fmt.Errorf("table %q does not exist", table)
	}
	if !validIdent(name) {
		return fmt.Errorf("invalid column name %q", name)
	}
	upType := strings.ToUpper(strings.TrimSpace(typ))
	if !validColumnTypes[upType] {
		return fmt.Errorf("unsupported column type %q", typ)
	}
	q := fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", quoteIdent(table), quoteIdent(name), upType)
	if !nullable {
		if defaultValue == nil {
			return errors.New("adding a NOT NULL column requires a default value")
		}
		dv, ok := scalarSQLLiteral(defaultValue)
		if !ok {
			return errors.New("default must be a scalar")
		}
		q += " NOT NULL DEFAULT " + dv
	} else if defaultValue != nil {
		dv, ok := scalarSQLLiteral(defaultValue)
		if !ok {
			return errors.New("default must be a scalar")
		}
		q += " DEFAULT " + dv
	}
	_, err := s.db.Exec(q)
	return err
}

// DropColumn applies ALTER TABLE DROP COLUMN (SQLite >= 3.35).
func (s *SchemaManager) DropColumn(table, name string) error {
	if !validIdent(table) || !validIdent(name) {
		return errors.New("invalid identifier")
	}
	_, err := s.db.Exec(fmt.Sprintf("ALTER TABLE %s DROP COLUMN %s", quoteIdent(table), quoteIdent(name)))
	return err
}

// RenameTable renames a table and updates internal references.
func (s *SchemaManager) RenameTable(oldName, newName string) error {
	if !validIdent(oldName) || !validIdent(newName) || isInternalTable(newName) {
		return errors.New("invalid table name")
	}
	if isInternalTable(oldName) {
		return errors.New("cannot rename internal tables")
	}
	if s.db.TableExists(newName) {
		return errors.New("target name already exists")
	}
	if _, err := s.db.Exec(fmt.Sprintf("ALTER TABLE %s RENAME TO %s", quoteIdent(oldName), quoteIdent(newName))); err != nil {
		return err
	}
	s.EnsureSettings(newName)
	_, _ = s.db.Exec(`UPDATE _table_settings SET table_name = ? WHERE table_name = ?`, newName, oldName)
	_, _ = s.db.Exec(`UPDATE _policies SET table_name = ? WHERE table_name = ?`, newName, oldName)
	return nil
}

// DropTable removes a table plus its settings and policies.
func (s *SchemaManager) DropTable(name string) error {
	if isInternalTable(name) {
		return errors.New("cannot drop internal tables")
	}
	if !s.db.TableExists(name) {
		return fmt.Errorf("table %q does not exist", name)
	}
	if _, err := s.db.Exec("DROP TABLE " + quoteIdent(name)); err != nil {
		return err
	}
	_, _ = s.db.Exec(`DELETE FROM _table_settings WHERE table_name = ?`, name)
	_, _ = s.db.Exec(`DELETE FROM _policies WHERE table_name = ?`, name)
	return nil
}

func quoteIdent(s string) string { return `"` + strings.ReplaceAll(s, `"`, ``) + `"` }

func scalarSQLLiteral(v any) (string, bool) {
	switch t := v.(type) {
	case nil:
		return "NULL", true
	case string:
		return "'" + strings.ReplaceAll(t, "'", "''") + "'", true
	case bool:
		if t {
			return "1", true
		}
		return "0", true
	case json.Number:
		return t.String(), true
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64), true
	case int, int64:
		return fmt.Sprintf("%d", t), true
	default:
		return "", false
	}
}

// RecordValidation is the outcome of validating an incoming record.
type RecordValidation struct {
	Columns []string
	Values  []any
	ColMap  map[string]ColumnInfo
}

// ValidateRecord checks a JSON body against the table schema: unknown columns,
// missing required values and type coercion by SQLite affinity.
func (s *SchemaManager) ValidateRecord(table string, body map[string]any, partial bool) (*RecordValidation, error) {
	info, err := s.db.TableIntrospect(table)
	if err != nil {
		return nil, err
	}
	colMap := map[string]ColumnInfo{}
	for _, c := range info.Columns {
		colMap[c.Name] = c
	}
	rv := &RecordValidation{ColMap: colMap, Columns: []string{}, Values: []any{}}
	// convenience: auto-uuid for a missing TEXT "id" primary key
	if c, ok := colMap["id"]; ok && c.PK && !partial && body["id"] == nil &&
		(strings.Contains(strings.ToUpper(c.Type), "TEXT") || c.Type == "") {
		body["id"] = newUUID()
	}
	for k, v := range body {
		col, ok := colMap[k]
		if !ok {
			valid := make([]string, 0, len(colMap))
			for n := range colMap {
				valid = append(valid, n)
			}
			sort.Strings(valid)
			return nil, fmt.Errorf("unknown column %q for table %q (valid: %s)", k, table, strings.Join(valid, ", "))
		}
		cv, err := coerceByAffinity(col, v)
		if err != nil {
			return nil, fmt.Errorf("column %q: %w", k, err)
		}
		rv.Columns = append(rv.Columns, k)
		rv.Values = append(rv.Values, cv)
	}
	if !partial {
		for _, c := range info.Columns {
			if _, provided := body[c.Name]; !provided && c.NotNull && c.DfltValue == nil && !c.PK {
				return nil, fmt.Errorf("column %q is required", c.Name)
			}
		}
	}
	return rv, nil
}

// coerceByAffinity converts a JSON value to a SQLite-storable value.
func coerceByAffinity(col ColumnInfo, v any) (any, error) {
	if v == nil {
		return nil, nil
	}
	affinity := affinityOf(col.Type)
	switch affinity {
	case "INTEGER":
		switch t := v.(type) {
		case json.Number:
			if i, err := t.Int64(); err == nil {
				return i, nil
			}
			if f, err := t.Float64(); err == nil {
				return int64(f), nil
			}
			return nil, fmt.Errorf("not a number (%s)", t.String())
		case float64:
			return int64(t), nil
		case int, int64:
			return t, nil
		case bool:
			if t {
				return int64(1), nil
			}
			return int64(0), nil
		case string:
			if t == "" {
				return nil, nil
			}
			if i, err := strconv.ParseInt(t, 10, 64); err == nil {
				return i, nil
			}
			if f, err := strconv.ParseFloat(t, 64); err == nil {
				return int64(f), nil
			}
			return nil, fmt.Errorf("cannot convert %q to %s", t, col.Type)
		default:
			return nil, fmt.Errorf("expected a number for %s", col.Type)
		}
	case "REAL":
		switch t := v.(type) {
		case json.Number:
			if f, err := t.Float64(); err == nil {
				return f, nil
			}
			return nil, fmt.Errorf("not a number (%s)", t.String())
		case float64:
			return t, nil
		case int, int64:
			return float64(asInt64(t)), nil
		case string:
			if f, err := strconv.ParseFloat(t, 64); err == nil {
				return f, nil
			}
			return nil, fmt.Errorf("cannot convert %q to %s", t, col.Type)
		default:
			return nil, fmt.Errorf("expected a number for %s", col.Type)
		}
	case "TEXT":
		switch t := v.(type) {
		case string:
			return t, nil
		case json.Number:
			return t.String(), nil
		case bool:
			if t {
				return "true", nil
			}
			return "false", nil
		case float64:
			return strconv.FormatFloat(t, 'f', -1, 64), nil
		case int, int64:
			return fmt.Sprintf("%d", t), nil
		default:
			return nil, errors.New("expected text; objects and arrays are not supported")
		}
	default: // BLOB / NUMERIC / other: store scalars as-is
		switch t := v.(type) {
		case map[string]any, []any:
			return nil, errors.New("objects and arrays are not supported for this column type")
		default:
			return t, nil
		}
	}
}

// affinityOf maps a declared type to a SQLite affinity (simplified rules).
func affinityOf(typ string) string {
	t := strings.ToUpper(typ)
	switch {
	case strings.Contains(t, "INT"):
		return "INTEGER"
	case strings.Contains(t, "CHAR"), strings.Contains(t, "CLOB"), strings.Contains(t, "TEXT"), t == "DATE", strings.Contains(t, "TIME"):
		return "TEXT"
	case strings.Contains(t, "BLOB"):
		return "BLOB"
	case strings.Contains(t, "REAL"), strings.Contains(t, "FLOA"), strings.Contains(t, "DOUB"):
		return "REAL"
	default:
		return "NUMERIC"
	}
}

// Relationships returns all foreign-key relationships in the schema.
func (s *SchemaManager) Relationships() ([]map[string]any, error) {
	tables, err := s.db.Tables(true)
	if err != nil {
		return nil, err
	}
	rels := []map[string]any{}
	for _, t := range tables {
		if isInternalTable(t) {
			continue
		}
		info, err := s.db.TableIntrospect(t)
		if err != nil {
			continue
		}
		for _, fk := range info.ForeignKeys {
			rels = append(rels, map[string]any{
				"table": t, "column": fk.From, "references_table": fk.Table,
				"references_column": fk.To, "on_delete": fk.OnDelete, "on_update": fk.OnUpdate,
			})
		}
	}
	return rels, nil
}

// PublicTables lists tables exposed through the generated data API.
func (s *SchemaManager) PublicTables() ([]string, error) {
	tables, err := s.db.Tables(false)
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, t := range tables {
		if m, err := s.db.QueryMap(`SELECT rest_enabled FROM _table_settings WHERE table_name = ?`, t); err == nil {
			if asInt64(m["rest_enabled"]) == 1 {
				out = append(out, t)
			}
		} else {
			out = append(out, t) // no settings row: default enabled
		}
	}
	return out, nil
}

// RESTEnabled reports whether a table is exposed via the data API.
func (s *SchemaManager) RESTEnabled(table string) bool {
	if isInternalTable(table) {
		return false
	}
	if m, err := s.db.QueryMap(`SELECT rest_enabled FROM _table_settings WHERE table_name = ?`, table); err == nil {
		return asInt64(m["rest_enabled"]) == 1
	}
	return true
}

// Import imports rows from CSV or JSON into a table inside a transaction.
func (s *SchemaManager) Import(table, format string, data []byte) (inserted int64, err error) {
	if !s.db.TableExists(table) {
		return 0, fmt.Errorf("table %q does not exist", table)
	}
	var records []map[string]any
	switch strings.ToLower(format) {
	case "csv":
		r := csv.NewReader(bytes.NewReader(data))
		r.TrimLeadingSpace = true
		r.FieldsPerRecord = -1
		rows, err := r.ReadAll()
		if err != nil {
			return 0, err
		}
		if len(rows) < 1 {
			return 0, errors.New("empty CSV")
		}
		header := rows[0]
		for _, row := range rows[1:] {
			m := map[string]any{}
			for i, h := range header {
				if i < len(row) {
					m[strings.TrimSpace(h)] = row[i]
				}
			}
			records = append(records, m)
		}
	case "json":
		var arr []map[string]any
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()
		if err := dec.Decode(&arr); err != nil {
			return 0, err
		}
		records = arr
	default:
		return 0, errors.New("format must be csv or json")
	}
	if len(records) == 0 {
		return 0, nil
	}
	if len(records) > 100000 {
		return 0, errors.New("import is limited to 100000 rows per call")
	}
	tx, err := s.db.DB().Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	for _, rec := range records {
		rv, err := s.ValidateRecord(table, rec, false)
		if err != nil {
			return 0, err
		}
		if len(rv.Columns) == 0 {
			continue
		}
		placeholders := strings.TrimSuffix(strings.Repeat("?,", len(rv.Columns)), ",")
		cols := make([]string, len(rv.Columns))
		for i, c := range rv.Columns {
			cols[i] = quoteIdent(c)
		}
		if _, err := tx.Exec(
			fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s)", quoteIdent(table), strings.Join(cols, ","), placeholders),
			rv.Values...); err != nil {
			return 0, err
		}
		inserted++
	}
	return inserted, tx.Commit()
}

// Export streams table rows as CSV or JSON.
func (s *SchemaManager) Export(table, format string, limit int) ([]byte, string, error) {
	if !s.db.TableExists(table) {
		return nil, "", fmt.Errorf("table %q does not exist", table)
	}
	if limit <= 0 || limit > 200000 {
		limit = 50000
	}
	rows, cols, err := s.db.QueryMaps(`SELECT * FROM ` + quoteIdent(table) + ` LIMIT ` + strconv.Itoa(limit))
	if err != nil {
		return nil, "", err
	}
	switch strings.ToLower(format) {
	case "csv":
		var buf bytes.Buffer
		w := csv.NewWriter(&buf)
		_ = w.Write(cols)
		for _, r := range rows {
			rec := make([]string, len(cols))
			for i, c := range cols {
				if r[c] == nil {
					rec[i] = ""
				} else {
					rec[i] = fmt.Sprintf("%v", r[c])
				}
			}
			_ = w.Write(rec)
		}
		w.Flush()
		return buf.Bytes(), "text/csv", nil
	case "json":
		out, err := json.MarshalIndent(rows, "", " ")
		if err != nil {
			return nil, "", err
		}
		return out, "application/json", nil
	default:
		return nil, "", errors.New("format must be csv or json")
	}
}

// ============================================================================
// PASSWORD HASHING (Argon2id) & JWT (HS256)
// ============================================================================

const (
	argonTime    = 2
	argonMemory  = 64 * 1024 // 64 MiB
	argonThreads = 4
	argonKeyLen  = 32
	argonSaltLen = 16
)

// argon2Hash produces the standard encoded Argon2id PHC string.
func argon2Hash(password string) (string, error) {
	if len(password) < 8 {
		return "", errors.New("password must be at least 8 characters")
	}
	salt := make([]byte, argonSaltLen)
	if _, err := crand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s",
		argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}

// argon2Verify checks a password against an encoded Argon2id hash.
func argon2Verify(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var memory uint32
	var time uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &time, &threads); err != nil {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false
	}
	got := argon2.IDKey([]byte(password), salt, time, memory, threads, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// JWTClaims is the payload of an OpenBase access token.
type JWTClaims struct {
	Sub  string `json:"sub"`  // user id
	Role string `json:"role"`
	Typ  string `json:"typ"`  // "access"
	Sid  string `json:"sid"`  // session id
	Iat  int64  `json:"iat"`
	Exp  int64  `json:"exp"`
	Iss  string `json:"iss"`
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// signJWT creates an HS256 JWT.
func signJWT(secret string, c JWTClaims) (string, error) {
	header := b64url([]byte(`{"alg":"HS256","typ":"JWT"}`))
	payload, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	signing := header + "." + b64url(payload)
	sig := hmacSHA256(secret, []byte(signing))
	return signing + "." + b64url(sig), nil
}

// verifyJWT validates and decodes an HS256 JWT.
func verifyJWT(secret, token string) (*JWTClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed token")
	}
	signing := parts[0] + "." + parts[1]
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("malformed signature")
	}
	if !hmac.Equal(sig, hmacSHA256(secret, []byte(signing))) {
		return nil, errors.New("invalid signature")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("malformed payload")
	}
	var c JWTClaims
	if err := json.Unmarshal(payload, &c); err != nil {
		return nil, errors.New("malformed payload")
	}
	if c.Exp < time.Now().Unix() {
		return nil, errors.New("token expired")
	}
	if c.Typ != "access" {
		return nil, errors.New("wrong token type")
	}
	return &c, nil
}

// ============================================================================
// AUTH MANAGER — registration, login, sessions, refresh tokens, verification
// and password reset architecture, API keys.
// ============================================================================

// AuthContext identifies the caller of every request.
type AuthContext struct {
	Kind     string `json:"kind"` // user | key | device | anon
	UserID   string `json:"user_id,omitempty"`
	Email    string `json:"email,omitempty"`
	Role     string `json:"role"`
	APIKeyID string `json:"api_key_id,omitempty"`
	KeyName  string `json:"key_name,omitempty"`
	SessionID string `json:"session_id,omitempty"`
	DeviceID string `json:"device_id,omitempty"` // IoT device identifier
}

func (c *AuthContext) IsSuperadmin() bool { return c != nil && c.Role == "superadmin" }
func (c *AuthContext) IsAdmin() bool {
	return c != nil && (c.Role == "superadmin" || c.Role == "admin")
}
// CanAccessDashboard: dashboard (AdminStudio) access requires elevated roles.
func (c *AuthContext) CanAccessDashboard() bool {
	return c != nil && (c.Role == "superadmin" || c.Role == "admin" || c.Role == "developer")
}
func (c *AuthContext) IsAuthenticated() bool {
	return c != nil && (c.Kind == "user" || (c.Kind == "key" && c.Role != "anonymous"))
}

var emailRe = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)

type AuthManager struct {
	db  *DatabaseManager
	cfg *ConfigManager
	log *LoggingManager
}

func NewAuthManager(db *DatabaseManager, cfg *ConfigManager, log *LoggingManager) *AuthManager {
	return &AuthManager{db: db, cfg: cfg, log: log}
}

// registerUser creates a user; used by public registration and the first-run
// setup (role forced to superadmin there). Returns the user map.
func (a *AuthManager) registerUser(email, password, role string, emailVerified bool, meta map[string]any) (map[string]any, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if !emailRe.MatchString(email) {
		return nil, errors.New("invalid email address")
	}
	hash, err := argon2Hash(password)
	if err != nil {
		return nil, err
	}
	id := newID("usr")
	verification := ""
	if !emailVerified {
		verification = randomHex(24)
	}
	var metaJSON any
	if meta != nil {
		b, _ := json.Marshal(meta)
		metaJSON = string(b)
	}
	_, err = a.db.Exec(`INSERT INTO _users (id, email, password_hash, role, email_verified,
		verification_token, created_at, metadata) VALUES (?,?,?,?,?,?,?,?)`,
		id, email, hash, role, boolInt(emailVerified), verification, nowISO(), metaJSON)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, fmt.Errorf("a user with email %s already exists", email)
		}
		return nil, err
	}
	return map[string]any{"id": id, "email": email, "role": role,
		"email_verified": emailVerified, "created_at": nowISO()}, nil
}

// Register handles public sign-up (rate limited at the route level).
func (a *AuthManager) Register(email, password string, meta map[string]any) (map[string]any, error) {
	if v, ok := a.db.GetSetting("public_registration"); ok && v == "false" {
		return nil, errors.New("public registration is disabled")
	}
	u, err := a.registerUser(email, password, "authenticated", false, meta)
	if err != nil {
		return nil, err
	}
	a.log.Activity("user.created", map[string]any{"user_id": u["id"], "email": email})
	return u, nil
}

// Login validates credentials and issues access + refresh tokens.
func (a *AuthManager) Login(email, password, userAgent, ip string) (map[string]any, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	m, err := a.db.QueryMap(`SELECT id, password_hash, role, disabled, email_verified FROM _users WHERE email = ?`, email)
	if err != nil || !argon2Verify(password, fmt.Sprintf("%v", m["password_hash"])) {
		a.log.Security("auth.login_failed", map[string]any{"email": email, "ip": ip})
		return nil, errors.New("invalid email or password")
	}
	if asInt64(m["disabled"]) == 1 {
		return nil, errors.New("account is disabled")
	}
	return a.issueSession(m, userAgent, ip, email)
}

func (a *AuthManager) issueSession(m map[string]any, userAgent, ip, email string) (map[string]any, error) {
	uid, _ := m["id"].(string)
	role, _ := m["role"].(string)
	sid := newID("ses")
	refresh := "obr_" + randomHex(24)
	exp := time.Now().UTC().Add(time.Duration(a.cfg.Get().JWT.RefreshTTLHours) * time.Hour)
	if _, err := a.db.Exec(`INSERT INTO _sessions (id, user_id, token_hash, user_agent, ip, created_at, expires_at, last_used)
		VALUES (?,?,?,?,?,?,?,?)`,
		sid, uid, sha256Hex(refresh), userAgent, ip, nowISO(), exp.Format(tsFormat), nowISO()); err != nil {
		return nil, err
	}
	access, err := signJWT(a.cfg.Get().JWT.Secret, JWTClaims{
		Sub: uid, Role: role, Typ: "access", Sid: sid,
		Iat: time.Now().Unix(),
		Exp: time.Now().Add(time.Duration(a.cfg.Get().JWT.AccessTTLMin) * time.Minute).Unix(),
		Iss: "openbase",
	})
	if err != nil {
		return nil, err
	}
	if _, err := a.db.Exec(`UPDATE _users SET last_login = ? WHERE id = ?`, nowISO(), uid); err != nil {
		return nil, err
	}
	a.log.Activity("user.login", map[string]any{"user_id": uid, "email": email, "ip": ip})
	return map[string]any{
		"access_token": access, "refresh_token": refresh, "token_type": "Bearer",
		"expires_in": a.cfg.Get().JWT.AccessTTLMin * 60,
		"user": map[string]any{"id": uid, "email": email, "role": role,
			"email_verified": asInt64(m["email_verified"]) == 1},
	}, nil
}

// Refresh rotates a refresh token and returns new tokens.
func (a *AuthManager) Refresh(refreshToken, userAgent, ip string) (map[string]any, error) {
	hash := sha256Hex(refreshToken)
	m, err := a.db.QueryMap(`SELECT s.id AS sid, s.expires_at, u.id AS uid, u.email, u.role, u.disabled, u.email_verified
		FROM _sessions s JOIN _users u ON u.id = s.user_id WHERE s.token_hash = ?`, hash)
	if err != nil {
		a.log.Security("auth.refresh_failed", map[string]any{"ip": ip})
		return nil, errors.New("invalid refresh token")
	}
	if exp, err := parseTime(fmt.Sprintf("%v", m["expires_at"])); err != nil || exp.Before(time.Now()) {
		return nil, errors.New("refresh token expired")
	}
	if asInt64(m["disabled"]) == 1 {
		return nil, errors.New("account is disabled")
	}
	// rotate
	newRefresh := "obr_" + randomHex(24)
	newExp := time.Now().UTC().Add(time.Duration(a.cfg.Get().JWT.RefreshTTLHours) * time.Hour)
	if _, err := a.db.Exec(`UPDATE _sessions SET token_hash = ?, expires_at = ?, last_used = ? WHERE id = ?`,
		sha256Hex(newRefresh), newExp.Format(tsFormat), nowISO(), m["sid"]); err != nil {
		return nil, err
	}
	access, err := signJWT(a.cfg.Get().JWT.Secret, JWTClaims{
		Sub: fmt.Sprintf("%v", m["uid"]), Role: fmt.Sprintf("%v", m["role"]), Typ: "access",
		Sid: fmt.Sprintf("%v", m["sid"]), Iat: time.Now().Unix(),
		Exp: time.Now().Add(time.Duration(a.cfg.Get().JWT.AccessTTLMin) * time.Minute).Unix(),
		Iss: "openbase",
	})
	if err != nil {
		return nil, err
	}
	_ = userAgent
	return map[string]any{
		"access_token": access, "refresh_token": newRefresh, "token_type": "Bearer",
		"expires_in": a.cfg.Get().JWT.AccessTTLMin * 60,
		"user": map[string]any{"id": m["uid"], "email": m["email"], "role": m["role"],
			"email_verified": asInt64(m["email_verified"]) == 1},
	}, nil
}

// Logout revokes the session behind a refresh token.
func (a *AuthManager) Logout(refreshToken string) error {
	_, err := a.db.Exec(`DELETE FROM _sessions WHERE token_hash = ?`, sha256Hex(refreshToken))
	return err
}

// ValidateAccessToken checks an access JWT, its session and the user state.
func (a *AuthManager) ValidateAccessToken(token string) (*AuthContext, error) {
	claims, err := verifyJWT(a.cfg.Get().JWT.Secret, token)
	if err != nil {
		return nil, err
	}
	// Session may have been revoked server-side.
	var one int
	if err := a.db.DB().QueryRow(`SELECT COUNT(*) FROM _sessions WHERE id = ?`, claims.Sid).Scan(&one); err != nil || one == 0 {
		return nil, errors.New("session revoked")
	}
	u, err := a.db.QueryMap(`SELECT id, email, role, disabled FROM _users WHERE id = ?`, claims.Sub)
	if err != nil {
		return nil, errors.New("user not found")
	}
	if asInt64(u["disabled"]) == 1 {
		return nil, errors.New("account is disabled")
	}
	return &AuthContext{
		Kind: "user", UserID: claims.Sub, Email: fmt.Sprintf("%v", u["email"]),
		Role: fmt.Sprintf("%v", u["role"]), SessionID: claims.Sid,
	}, nil
}

// VerifyEmail consumes a verification token.
func (a *AuthManager) VerifyEmail(token string) (string, error) {
	m, err := a.db.QueryMap(`SELECT email FROM _users WHERE verification_token = ? AND verification_token != ''`, token)
	if err != nil {
		return "", errors.New("invalid verification token")
	}
	email := fmt.Sprintf("%v", m["email"])
	if _, err := a.db.Exec(`UPDATE _users SET email_verified = 1, verification_token = NULL WHERE email = ?`, email); err != nil {
		return "", err
	}
	a.log.Activity("user.email_verified", map[string]any{"email": email})
	return email, nil
}

// RequestPasswordReset generates a reset token (1h) and emails it when SMTP
// is configured; otherwise the link is recorded in the activity log where an
// administrator can pass it on (documented architecture for offline installs).
func (a *AuthManager) RequestPasswordReset(email string) (string, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	m, err := a.db.QueryMap(`SELECT id FROM _users WHERE email = ?`, email)
	if err != nil {
		// Do not reveal whether the account exists.
		return "", nil
	}
	token := randomHex(24)
	exp := time.Now().UTC().Add(time.Hour).Format(tsFormat)
	if _, err := a.db.Exec(`UPDATE _users SET reset_token = ?, reset_expires = ? WHERE id = ?`, token, exp, m["id"]); err != nil {
		return "", err
	}
	link := fmt.Sprintf("/#/reset-password?token=%s", token)
	if a.cfg.Get().SMTP.Enabled {
		if err := a.sendMail(email, "OpenBase password reset",
			"Reset your password using this link:\n\n"+link+"\n\nIt expires in 1 hour."); err != nil {
			a.log.Error("auth", "failed to send reset mail", map[string]any{"error": err.Error()})
		}
	} else {
		a.log.Activity("auth.reset_requested", map[string]any{"email": email, "link": link})
	}
	return "", nil
}

// ResetPassword applies a password reset and revokes all sessions.
func (a *AuthManager) ResetPassword(token, newPassword string) error {
	m, err := a.db.QueryMap(`SELECT id FROM _users WHERE reset_token = ? AND reset_token != ''`, token)
	if err != nil {
		return errors.New("invalid reset token")
	}
	exp, err := parseTime(fmt.Sprintf("%v", m["reset_expires"]))
	if err == nil && m["reset_expires"] != nil {
		if exp, err = parseTime(fmt.Sprintf("%v", m["reset_expires"])); err == nil && exp.Before(time.Now()) {
			return errors.New("reset token expired")
		}
	}
	hash, err := argon2Hash(newPassword)
	if err != nil {
		return err
	}
	if _, err := a.db.Exec(`UPDATE _users SET password_hash = ?, reset_token = NULL, reset_expires = NULL WHERE id = ?`, hash, m["id"]); err != nil {
		return err
	}
	_, _ = a.db.Exec(`DELETE FROM _sessions WHERE user_id = ?`, m["id"])
	a.log.Security("auth.password_reset", map[string]any{"user_id": m["id"]})
	return nil
}

func (a *AuthManager) sendMail(to, subject, body string) error {
	c := a.cfg.Get()
	if !c.SMTP.Enabled || c.SMTP.Host == "" {
		return errors.New("SMTP not configured")
	}
	addr := fmt.Sprintf("%s:%d", c.SMTP.Host, c.SMTP.Port)
	msg := []byte("To: " + to + "\r\n" +
		"From: " + c.SMTP.From + "\r\n" +
		"Subject: " + subject + "\r\n\r\n" + body)
	var auth smtp.Auth
	if c.SMTP.Username != "" {
		auth = smtp.PlainAuth("", c.SMTP.Username, c.SMTP.Password, c.SMTP.Host)
	}
	return smtp.SendMail(addr, auth, c.SMTP.From, []string{to}, msg)
}

// ---- API keys ---------------------------------------------------------------

// CreateAPIKey generates a new key and returns it exactly once.
func (a *AuthManager) CreateAPIKey(name, role, userID string) (map[string]any, error) {
	if role == "" {
		role = "anonymous"
	}
	if !inList([]string{"superadmin", "admin", "developer", "authenticated", "anonymous", "service"}, role) &&
		!a.customRoleExists(role) {
		return nil, fmt.Errorf("unknown role %q", role)
	}
	key := "obk_" + randomHex(24)
	id := newID("key")
	if _, err := a.db.Exec(`INSERT INTO _api_keys (id, name, key_hash, key_prefix, role, user_id, created_at)
		VALUES (?,?,?,?,?,?,?)`,
		id, name, sha256Hex(key), key[:12], role, nullableString(userID), nowISO()); err != nil {
		return nil, err
	}
	a.log.Security("apikey.created", map[string]any{"id": id, "name": name, "role": role})
	return map[string]any{"id": id, "name": name, "role": role, "key": key, "created_at": nowISO()}, nil
}

func nullableString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func (a *AuthManager) customRoleExists(role string) bool {
	var one int
	if err := a.db.DB().QueryRow(`SELECT COUNT(*) FROM _roles WHERE name = ?`, role).Scan(&one); err != nil {
		return false
	}
	return one > 0
}

// ValidateAPIKey resolves an API key to an AuthContext.
func (a *AuthManager) ValidateAPIKey(key string) *AuthContext {
	m, err := a.db.QueryMap(`SELECT id, name, role, user_id, disabled FROM _api_keys WHERE key_hash = ? AND disabled = 0`, sha256Hex(key))
	if err != nil {
		return nil
	}
	_, _ = a.db.Exec(`UPDATE _api_keys SET last_used = ? WHERE id = ?`, nowISO(), m["id"])
	uid, _ := m["user_id"].(string)
	ctx := &AuthContext{Kind: "key", Role: fmt.Sprintf("%v", m["role"]), APIKeyID: fmt.Sprintf("%v", m["id"]),
		KeyName: fmt.Sprintf("%v", m["name"]), UserID: uid}
	if uid != "" {
		if u, err := a.db.QueryMap(`SELECT email, disabled FROM _users WHERE id = ?`, uid); err == nil && asInt64(u["disabled"]) == 0 {
			ctx.Email = fmt.Sprintf("%v", u["email"])
		}
	}
	return ctx
}

// ListAPIKeys returns key metadata (never the keys themselves).
func (a *AuthManager) ListAPIKeys() ([]map[string]any, error) {
	return a.db.Rows(`SELECT k.id, k.name, k.key_prefix, k.role, COALESCE(k.user_id,'') AS user_id,
		u.email AS user_email, k.created_at, k.last_used, k.disabled
		FROM _api_keys k LEFT JOIN _users u ON u.id = k.user_id ORDER BY k.created_at DESC`)
}

// ============================================================================
// USER MANAGER — dashboard user administration.
// ============================================================================

type UserManager struct {
	db  *DatabaseManager
	log *LoggingManager
}

func NewUserManager(db *DatabaseManager, log *LoggingManager) *UserManager {
	return &UserManager{db: db, log: log}
}

func (um *UserManager) List(search string, limit, offset int) ([]map[string]any, int, error) {
	where := "1=1"
	args := []any{}
	if search != "" {
		where = "(u.email LIKE ? OR u.role LIKE ?)"
		args = append(args, "%"+search+"%", "%"+search+"%")
	}
	var total int
	if err := um.db.DB().QueryRow("SELECT COUNT(*) FROM _users u WHERE "+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	ms, _, err := um.db.QueryMaps(`SELECT u.id, u.email, u.role, u.email_verified, u.disabled,
		u.created_at, u.last_login, COALESCE(u.metadata,'') AS metadata,
		(SELECT COUNT(*) FROM _sessions s WHERE s.user_id = u.id AND s.expires_at > ?) AS active_sessions
		FROM _users u WHERE `+where+` ORDER BY u.created_at DESC LIMIT ? OFFSET ?`,
		append(args, nowISO(), limit, offset)...)
	return ms, total, err
}

func (um *UserManager) Get(id string) (map[string]any, error) {
	m, err := um.db.QueryMap(`SELECT u.id, u.email, u.role, u.email_verified, u.disabled,
		u.created_at, u.last_login, COALESCE(u.metadata,'') AS metadata FROM _users u WHERE u.id = ?`, id)
	if err != nil {
		return nil, errors.New("user not found")
	}
	return m, nil
}

// Update changes role / disabled / email_verified / password.
func (um *UserManager) Update(id string, fields map[string]any) error {
	sets := []string{}
	args := []any{}
	if v, ok := fields["role"]; ok {
		role, _ := v.(string)
		if !inList([]string{"superadmin", "admin", "developer", "authenticated"}, role) {
			var one int
			if err := um.db.DB().QueryRow(`SELECT COUNT(*) FROM _roles WHERE name = ?`, role).Scan(&one); err != nil || one == 0 {
				return fmt.Errorf("unknown role %q", role)
			}
		}
		sets = append(sets, "role = ?")
		args = append(args, role)
	}
	if v, ok := fields["disabled"]; ok {
		sets = append(sets, "disabled = ?")
		args = append(args, boolInt(v == true || v == "true" || asInt64(v) == 1))
	}
	if v, ok := fields["email_verified"]; ok {
		sets = append(sets, "email_verified = ?")
		args = append(args, boolInt(v == true || v == "true" || asInt64(v) == 1))
	}
	if v, ok := fields["password"]; ok {
		pw, _ := v.(string)
		hash, err := argon2Hash(pw)
		if err != nil {
			return err
		}
		sets = append(sets, "password_hash = ?")
		args = append(args, hash)
		_, _ = um.db.Exec(`DELETE FROM _sessions WHERE user_id = ?`, id)
	}
	if v, ok := fields["metadata"]; ok {
		b, _ := json.Marshal(v)
		sets = append(sets, "metadata = ?")
		args = append(args, string(b))
	}
	if len(sets) == 0 {
		return errors.New("nothing to update")
	}
	args = append(args, id)
	_, err := um.db.Exec(`UPDATE _users SET `+strings.Join(sets, ", ")+` WHERE id = ?`, args...)
	if err == nil {
		um.log.Security("user.updated", map[string]any{"user_id": id, "fields": fields})
	}
	return err
}

// Delete removes a user and their sessions.
func (um *UserManager) Delete(id, byID string) error {
	if id == byID {
		return errors.New("you cannot delete your own account")
	}
	m, err := um.db.QueryMap(`SELECT role FROM _users WHERE id = ?`, id)
	if err != nil {
		return errors.New("user not found")
	}
	if fmt.Sprintf("%v", m["role"]) == "superadmin" {
		var count int
		if err := um.db.DB().QueryRow(`SELECT COUNT(*) FROM _users WHERE role = 'superadmin'`).Scan(&count); err == nil && count <= 1 {
			return errors.New("cannot delete the last superadmin")
		}
	}
	_, err = um.db.Exec(`DELETE FROM _users WHERE id = ?`, id)
	if err == nil {
		um.log.Security("user.deleted", map[string]any{"user_id": id, "by": byID})
	}
	return err
}

// ListSessions returns active sessions (admin view).
func (um *UserManager) ListSessions() ([]map[string]any, error) {
	return um.db.Rows(`SELECT s.id, s.user_id, u.email, s.user_agent, s.ip, s.created_at, s.expires_at, s.last_used
		FROM _sessions s JOIN _users u ON u.id = s.user_id
		WHERE s.expires_at > ? ORDER BY s.last_used DESC LIMIT 500`, nowISO())
}

// RevokeSession removes one session.
func (um *UserManager) RevokeSession(id string) error {
	_, err := um.db.Exec(`DELETE FROM _sessions WHERE id = ?`, id)
	return err
}

// RevokeUserSessions removes all sessions of a user.
func (um *UserManager) RevokeUserSessions(userID string) (int64, error) {
	res, err := um.db.Exec(`DELETE FROM _sessions WHERE user_id = ?`, userID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// CleanupExpired removes expired sessions; returns rows removed.
func (um *UserManager) CleanupExpired() (int64, error) {
	res, err := um.db.Exec(`DELETE FROM _sessions WHERE expires_at < ?`, nowISO())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// CountUsers returns total + verified user counts.
func (um *UserManager) CountUsers() (int64, int64, error) {
	var total, verified int64
	err := um.db.DB().QueryRow(`SELECT COUNT(*), SUM(email_verified) FROM _users`).Scan(&total, &verified)
	return total, verified, err
}

// ============================================================================
// PERMISSION MANAGER — fixed + custom roles, row-level policies, and the
// access decision used by the generated data API.
// ============================================================================

// Fixed roles. Custom roles can be created in the dashboard.
var fixedRoles = []map[string]any{
	{"name": "superadmin", "description": "Full access to everything, including project settings", "builtin": true},
	{"name": "admin", "description": "Full dashboard and data access, cannot manage superadmins", "builtin": true},
	{"name": "developer", "description": "Dashboard access: schema, SQL editor, data, IoT management", "builtin": true},
	{"name": "authenticated", "description": "Authenticated client access governed by policies", "builtin": true},
	{"name": "anonymous", "description": "Unauthenticated client access governed by policies", "builtin": true},
	{"name": "service", "description": "Server-side service key: bypasses data policies, no dashboard access", "builtin": true},
}

// Condition is a structured row condition, e.g. {"field":"owner_id","op":"eq","value":"$user.id"}.
type Condition struct {
	Field string `json:"field"`
	Op    string `json:"op"`
	Value any    `json:"value"`
}

// Policy is a persisted access policy.
type Policy struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Table      string     `json:"table"`
	Action     string     `json:"action"` // create | read | update | delete | *
	AllowRoles []string   `json:"allow_roles"`
	Condition  *Condition `json:"condition"`
	Priority   int        `json:"priority"`
}

// AccessDecision is the outcome of policy evaluation.
type AccessDecision struct {
	Allowed    bool
	Bypass     bool // superadmin/admin/service bypass
	Conditions []*Condition
}

type PermissionManager struct {
	db  *DatabaseManager
	log *LoggingManager
}

func NewPermissionManager(db *DatabaseManager, log *LoggingManager) *PermissionManager {
	return &PermissionManager{db: db, log: log}
}

// Roles returns fixed + custom roles.
func (pm *PermissionManager) Roles() ([]map[string]any, error) {
	out := []map[string]any{}
	for _, r := range fixedRoles {
		cp := map[string]any{"name": r["name"], "description": r["description"], "builtin": true}
		out = append(out, cp)
	}
	ms, err := pm.db.Rows(`SELECT id, name, description, permissions, created_at FROM _roles ORDER BY name`)
	if err != nil {
		return nil, err
	}
	for _, m := range ms {
		m["builtin"] = false
		out = append(out, m)
	}
	return out, nil
}

// CreateRole adds a custom role.
func (pm *PermissionManager) CreateRole(name, description string, permissions map[string]any) error {
	if !validIdent(name) {
		return errors.New("role names may contain letters, digits and underscores")
	}
	if inList([]string{"superadmin", "admin", "developer", "authenticated", "anonymous", "service"}, name) {
		return errors.New("role already exists")
	}
	b, _ := json.Marshal(permissions)
	_, err := pm.db.Exec(`INSERT INTO _roles (id, name, description, permissions, created_at) VALUES (?,?,?,?,?)`,
		newID("rol"), name, description, string(b), nowISO())
	return err
}

func (pm *PermissionManager) DeleteRole(name string) error {
	if inList([]string{"superadmin", "admin", "developer", "authenticated", "anonymous", "service"}, name) {
		return errors.New("cannot delete a built-in role")
	}
	_, err := pm.db.Exec(`DELETE FROM _roles WHERE name = ?`, name)
	return err
}

// ListPolicies returns policies (optionally for one table).
func (pm *PermissionManager) ListPolicies(table string) ([]map[string]any, error) {
	if table != "" {
		return pm.db.Rows(`SELECT id, name, table_name, action, allow_roles, condition, priority, created_at
			FROM _policies WHERE table_name = ? ORDER BY priority DESC, name`, table)
	}
	return pm.db.Rows(`SELECT id, name, table_name, action, allow_roles, condition, priority, created_at
		FROM _policies ORDER BY table_name, priority DESC, name`)
}

// CreatePolicy validates and stores a policy.
func (pm *PermissionManager) CreatePolicy(name, table, action string, allowRoles []string, cond *Condition, priority int) (map[string]any, error) {
	if !validIdent(table) || isInternalTable(table) {
		return nil, errors.New("invalid or internal table")
	}
	if !inList([]string{"create", "read", "update", "delete", "*"}, action) {
		return nil, errors.New("action must be one of create, read, update, delete, *")
	}
	if len(allowRoles) == 0 {
		return nil, errors.New("at least one allowed role is required")
	}
	if cond != nil {
		if !validIdent(cond.Field) {
			return nil, errors.New("condition field must be a column name")
		}
		if !inList([]string{"eq", "neq", "gt", "gte", "lt", "lte", "like", "in", "is"}, cond.Op) {
			return nil, errors.New("condition op must be one of eq, neq, gt, gte, lt, lte, like, in, is")
		}
	}
	id := newID("pol")
	var condJSON any
	if cond != nil {
		b, _ := json.Marshal(cond)
		condJSON = string(b)
	}
	rolesB, _ := json.Marshal(allowRoles)
	if _, err := pm.db.Exec(`INSERT INTO _policies (id, name, table_name, action, allow_roles, condition, priority, created_at)
		VALUES (?,?,?,?,?,?,?,?)`,
		id, name, table, action, string(rolesB), condJSON, priority, nowISO()); err != nil {
		return nil, err
	}
	return map[string]any{"id": id, "name": name, "table": table, "action": action,
		"allow_roles": allowRoles, "condition": cond, "priority": priority}, nil
}

func (pm *PermissionManager) DeletePolicy(id string) error {
	_, err := pm.db.Exec(`DELETE FROM _policies WHERE id = ?`, id)
	return err
}

// rolesMatch checks a policy's allow list against a caller.
func rolesMatch(allow []string, ctx *AuthContext) bool {
	for _, r := range allow {
		switch r {
		case "*", "anonymous":
			return true
		case "authenticated":
			if ctx.IsAuthenticated() {
				return true
			}
		default:
			if ctx.Role == r {
				return true
			}
		}
	}
	return false
}

// loadPolicies fetches policies applying to table+action.
func (pm *PermissionManager) loadPolicies(table, action string) []*Policy {
	ms, err := pm.db.Rows(`SELECT id, name, table_name, action, allow_roles, condition FROM _policies
		WHERE table_name IN (?, '*') AND action IN (?, '*')`, table, action)
	if err != nil {
		return nil
	}
	out := []*Policy{}
	for _, m := range ms {
		p := &Policy{ID: fmt.Sprintf("%v", m["id"]), Name: fmt.Sprintf("%v", m["name"]),
			Table: fmt.Sprintf("%v", m["table_name"]), Action: fmt.Sprintf("%v", m["action"])}
		var roles []string
		_ = json.Unmarshal([]byte(fmt.Sprintf("%v", m["allow_roles"])), &roles)
		p.AllowRoles = roles
		if c := fmt.Sprintf("%v", m["condition"]); c != "" && c != "<nil>" {
			var cond Condition
			if json.Unmarshal([]byte(c), &cond) == nil && cond.Field != "" {
				p.Condition = &cond
			}
		}
		out = append(out, p)
	}
	return out
}

// Evaluate decides table-level access for a caller and action.
func (pm *PermissionManager) Evaluate(ctx *AuthContext, table, action string) *AccessDecision {
	if ctx != nil && (ctx.IsAdmin() || ctx.Role == "service") {
		return &AccessDecision{Allowed: true, Bypass: true}
	}
	policies := pm.loadPolicies(table, action)
	if len(policies) == 0 {
		return &AccessDecision{Allowed: false}
	}
	conds := []*Condition{}
	for _, p := range policies {
		if rolesMatch(p.AllowRoles, ctx) {
			if p.Condition == nil {
				return &AccessDecision{Allowed: true}
			}
			conds = append(conds, p.Condition)
		}
	}
	if len(conds) == 0 {
		return &AccessDecision{Allowed: false}
	}
	return &AccessDecision{Allowed: true, Conditions: conds}
}

// resolveRef substitutes $user.* references in condition values.
func resolveRef(v any, ctx *AuthContext) any {
	s, ok := v.(string)
	if !ok || !strings.HasPrefix(s, "$") {
		return v
	}
	if ctx == nil {
		return nil
	}
	switch s {
	case "$user.id":
		return ctx.UserID
	case "$user.email":
		return ctx.Email
	case "$user.role":
		return ctx.Role
	default:
		return nil
	}
}

// ConditionsToSQL renders OR-ed conditions into a WHERE fragment.
func ConditionsToSQL(conds []*Condition, ctx *AuthContext) (string, []any) {
	parts := []string{}
	args := []any{}
	for _, c := range conds {
		if !validIdent(c.Field) {
			continue
		}
		val := resolveRef(c.Value, ctx)
		switch c.Op {
		case "eq":
			parts = append(parts, quoteIdent(c.Field)+" = ?")
			args = append(args, val)
		case "neq":
			parts = append(parts, quoteIdent(c.Field)+" <> ?")
			args = append(args, val)
		case "gt", "gte", "lt", "lte":
			sqlOp := map[string]string{"gt": ">", "gte": ">=", "lt": "<", "lte": "<="}[c.Op]
			parts = append(parts, fmt.Sprintf("%s %s ?", quoteIdent(c.Field), sqlOp))
			args = append(args, val)
		case "like":
			parts = append(parts, quoteIdent(c.Field)+" LIKE ?")
			args = append(args, val)
		case "in":
			list := []string{}
			switch t := c.Value.(type) {
			case []any:
				for _, e := range t {
					list = append(list, fmt.Sprintf("%v", e))
				}
			case string:
				for _, e := range strings.Split(t, ",") {
					list = append(list, strings.TrimSpace(e))
				}
			}
			if len(list) == 0 {
				continue
			}
			ph := strings.TrimSuffix(strings.Repeat("?,", len(list)), ",")
			parts = append(parts, quoteIdent(c.Field)+" IN ("+ph+")")
			for _, e := range list {
				args = append(args, e)
			}
		case "is":
			sv, _ := val.(string)
			if strings.EqualFold(sv, "null") || val == nil {
				parts = append(parts, quoteIdent(c.Field)+" IS NULL")
			} else {
				parts = append(parts, quoteIdent(c.Field)+" IS ?")
				args = append(args, val)
			}
		}
	}
	if len(parts) == 0 {
		return "1=1", nil
	}
	return "(" + strings.Join(parts, " OR ") + ")", args
}

// CheckRowCondition evaluates a condition against a record client-side
// (used for inserts/updates where no SQL filter applies).
func CheckRowCondition(c *Condition, ctx *AuthContext, record map[string]any) bool {
	if c == nil {
		return true
	}
	got, ok := record[c.Field]
	if !ok {
		return false
	}
	want := resolveRef(c.Value, ctx)
	switch c.Op {
	case "eq":
		return fmt.Sprintf("%v", got) == fmt.Sprintf("%v", want)
	case "neq":
		return fmt.Sprintf("%v", got) != fmt.Sprintf("%v", want)
	case "gt", "gte", "lt", "lte":
		gf, ok1 := asFloat(got)
		wf, ok2 := asFloat(want)
		if !ok1 || !ok2 {
			return false
		}
		switch c.Op {
		case "gt":
			return gf > wf
		case "gte":
			return gf >= wf
		case "lt":
			return gf < wf
		default:
			return gf <= wf
		}
	case "like":
		return strings.Contains(fmt.Sprintf("%v", got), fmt.Sprintf("%v", want))
	default:
		return false
	}
}

func asFloat(v any) (float64, bool) {
	switch t := v.(type) {
	case float64:
		return t, true
	case int64:
		return float64(t), true
	case int:
		return float64(t), true
	case json.Number:
		f, err := t.Float64()
		return f, err == nil
	case string:
		f, err := strconv.ParseFloat(t, 64)
		return f, err == nil
	default:
		return 0, false
	}
}

// CheckRowAccess verifies that a record satisfies at least one policy condition.
func CheckRowAccess(d *AccessDecision, ctx *AuthContext, record map[string]any) bool {
	if d.Bypass || len(d.Conditions) == 0 {
		return true
	}
	for _, c := range d.Conditions {
		if CheckRowCondition(c, ctx, record) {
			return true
		}
	}
	return false
}

// ============================================================================
// STORAGE MANAGER — buckets, files, path-safe filesystem storage, signed URLs,
// resumable uploads. Physical layout: <root>/<bucket>/<file-id>; user input
// never touches filesystem paths (prevents traversal).
// ============================================================================

var bucketNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
var fileIDRe = regexp.MustCompile(`^fil_[a-f0-9]{24}$`)

type StorageManager struct {
	db        *DatabaseManager
	root      string
	maxUpload int64
	log       *LoggingManager
	upMu      sync.Mutex
	uploads   map[string]*resumableUpload
}

// resumableUpload tracks one in-flight chunked upload session.
type resumableUpload struct {
	ID        string    `json:"id"`
	BucketID  string    `json:"bucket_id"`
	Name      string    `json:"name"`
	Mime      string    `json:"mime"`
	Expected  int64     `json:"expected"`
	Written   int64     `json:"written"`
	Expires   time.Time `json:"-"`
	TmpPath   string    `json:"-"`
	f         *os.File
	mu        sync.Mutex
	uploadCtx *AuthContext
}

func NewStorageManager(db *DatabaseManager, root string, maxUploadMB int, log *LoggingManager) (*StorageManager, error) {
	if err := ensureDir(root); err != nil {
		return nil, err
	}
	return &StorageManager{db: db, root: root, maxUpload: int64(maxUploadMB) << 20, log: log, uploads: map[string]*resumableUpload{}}, nil
}

// ---- buckets ---------------------------------------------------------------

func (sm *StorageManager) CreateBucket(name string, public bool, mimeTypes []string, maxSize int64) (map[string]any, error) {
	if !bucketNameRe.MatchString(name) {
		return nil, errors.New("bucket names are lowercase letters, digits and dashes (max 63 chars)")
	}
	var mimeJSON any
	if len(mimeTypes) > 0 {
		b, _ := json.Marshal(mimeTypes)
		mimeJSON = string(b)
	}
	id := newID("bkt")
	if _, err := sm.db.Exec(`INSERT INTO _buckets (id, name, public, mime_types, max_size, created_at) VALUES (?,?,?,?,?,?)`,
		id, name, boolInt(public), mimeJSON, maxSize, nowISO()); err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, fmt.Errorf("bucket %q already exists", name)
		}
		return nil, err
	}
	return sm.GetBucket(id)
}

func (sm *StorageManager) GetBucket(idOrName string) (map[string]any, error) {
	m, err := sm.db.QueryMap(`SELECT b.id, b.name, b.public, COALESCE(b.mime_types,'') AS mime_types,
		b.max_size, b.created_at,
		(SELECT COUNT(*) FROM _files f WHERE f.bucket_id = b.id) AS file_count,
		(SELECT COALESCE(SUM(f.size),0) FROM _files f WHERE f.bucket_id = b.id) AS size_bytes
		FROM _buckets b WHERE b.id = ? OR b.name = ?`, idOrName, idOrName)
	if err != nil {
		return nil, fmt.Errorf("bucket not found")
	}
	return m, nil
}

func (sm *StorageManager) ListBuckets() ([]map[string]any, error) {
	return sm.db.Rows(`SELECT b.id, b.name, b.public, COALESCE(b.mime_types,'') AS mime_types,
		b.max_size, b.created_at,
		(SELECT COUNT(*) FROM _files f WHERE f.bucket_id = b.id) AS file_count,
		(SELECT COALESCE(SUM(f.size),0) FROM _files f WHERE f.bucket_id = b.id) AS size_bytes
		FROM _buckets b ORDER BY b.name`)
}

func (sm *StorageManager) UpdateBucket(id string, fields map[string]any) error {
	b, err := sm.GetBucket(id)
	if err != nil {
		return err
	}
	sets, args := []string{"updated_at = ?"}, []any{nowISO()}
	if v, ok := fields["public"]; ok {
		sets = append(sets, "public = ?")
		args = append(args, boolInt(v == true || asInt64(v) == 1))
	}
	if v, ok := fields["max_size"]; ok {
		sets = append(sets, "max_size = ?")
		args = append(args, asInt64(v))
	}
	if v, ok := fields["mime_types"]; ok {
		var mimeJSON any
		if arr, ok := v.([]any); ok && len(arr) > 0 {
			bb, _ := json.Marshal(arr)
			mimeJSON = string(bb)
		}
		sets = append(sets, "mime_types = ?")
		args = append(args, mimeJSON)
	}
	_ = b
	args = append(args, id)
	_, err = sm.db.Exec(`UPDATE _buckets SET `+strings.Join(sets, ", ")+` WHERE id = ?`, args...)
	return err
}

func (sm *StorageManager) DeleteBucket(id string) error {
	b, err := sm.GetBucket(id)
	if err != nil {
		return err
	}
	files, _, _ := sm.db.QueryMaps(`SELECT id FROM _files WHERE bucket_id = ?`, id)
	tx, err := sm.db.DB().Begin()
	if err != nil {
		return err
	}
	for _, f := range files {
		fid, _ := f["id"].(string)
		_ = os.Remove(sm.physicalPath(fmt.Sprintf("%v", b["name"]), fid))
	}
	if _, err := tx.Exec(`DELETE FROM _files WHERE bucket_id = ?`, id); err != nil {
		tx.Rollback()
		return err
	}
	if _, err := tx.Exec(`DELETE FROM _buckets WHERE id = ?`, id); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

func (sm *StorageManager) physicalPath(bucket, fileID string) string {
	return filepath.Join(sm.root, bucket, fileID)
}

// ---- upload ----------------------------------------------------------------

// UploadOption carries upload metadata.
type uploadMeta struct {
	Bucket string
	Name   string
	Folder string
	Mime   string
	Ctx    *AuthContext
	// multipart file (preferred) or raw reader
	Reader io.Reader
	Size   int64 // known size (raw uploads)
}

// Upload reads from r (already limited by the HTTP layer), streams to disk,
// validates size/MIME and records metadata.
func (sm *StorageManager) Upload(meta uploadMeta) (map[string]any, error) {
	bucket, err := sm.GetBucket(meta.Bucket)
	if err != nil {
		return nil, err
	}
	bucketName, _ := bucket["name"].(string)
	limit := sm.maxUpload
	if bmax := asInt64(bucket["max_size"]); bmax > 0 && bmax < limit {
		limit = bmax
	}
	if meta.Size > 0 && meta.Size > limit {
		return nil, fmt.Errorf("file exceeds the %s limit", humanBytes(limit))
	}
	if err := ensureDir(filepath.Join(sm.root, bucketName)); err != nil {
		return nil, err
	}
	fileID := newID("fil")
	tmp := sm.physicalPath(bucketName, fileID+".part")
	f, err := os.Create(tmp)
	if err != nil {
		return nil, err
	}
	limited := io.LimitReader(meta.Reader, limit+1)
	h := sha256.New()
	tee := io.TeeReader(limited, h)
	var head []byte
	written, err := f.ReadFrom(tee)
	if err != nil {
		f.Close()
		os.Remove(tmp)
		return nil, err
	}
	if written > limit {
		f.Close()
		os.Remove(tmp)
		return nil, fmt.Errorf("file exceeds the %s limit", humanBytes(limit))
	}
	f.Close()
	// sniff the first bytes for real content type & stored-XSS protection
	head = make([]byte, 512)
	hf, _ := os.Open(tmp)
	n, _ := hf.Read(head)
	hf.Close()
	head = head[:n]
	sniffed := http.DetectContentType(head)
	mime := meta.Mime
	if mime == "" {
		mime = sniffed
	}
	if strings.HasPrefix(sniffed, "text/html") || strings.HasPrefix(sniffed, "application/xhtml+xml") {
		os.Remove(tmp)
		return nil, errors.New("HTML uploads are not allowed (stored XSS protection)")
	}
	// per-bucket MIME allowlist
	var allow []string
	if s, _ := bucket["mime_types"].(string); s != "" {
		_ = json.Unmarshal([]byte(s), &allow)
	}
	if len(allow) > 0 && !inList(allow, mime) && !inList(allow, sniffed) {
		os.Remove(tmp)
		return nil, fmt.Errorf("content type %q is not allowed in this bucket (allowed: %s)", mime, strings.Join(allow, ", "))
	}
	if err := os.Rename(tmp, sm.physicalPath(bucketName, fileID)); err != nil {
		os.Remove(tmp)
		return nil, err
	}
	name := meta.Name
	if name == "" {
		name = fileID
	}
	uploadedBy := ""
	if meta.Ctx != nil {
		uploadedBy = meta.Ctx.UserID
	}
	if _, err := sm.db.Exec(`INSERT INTO _files (id, bucket_id, name, folder, path, size, mime, sha256, uploaded_by, created_at)
		VALUES (?,?,?,?,?,?,?,?,?,?)`,
		fileID, bucket["id"], sanitizeName(name), sanitizeFolder(meta.Folder), bucketName+"/"+fileID,
		written, mime, hex.EncodeToString(h.Sum(nil)), nullableString(uploadedBy), nowISO()); err != nil {
		os.Remove(sm.physicalPath(bucketName, fileID))
		return nil, err
	}
	sm.log.Activity("storage.file_uploaded", map[string]any{"file_id": fileID, "name": name, "bucket": bucketName, "size": written})
	return sm.GetFile(fileID)
}

var nameSanRe = regexp.MustCompile(`[^\w\-. ()\[\]]`)

func sanitizeName(n string) string {
	n = strings.TrimLeft(strings.TrimSpace(strings.ReplaceAll(n, "\\", "/")), "/")
	parts := strings.Split(n, "/")
	n = parts[len(parts)-1]
	n = nameSanRe.ReplaceAllString(n, "_")
	if len(n) > 180 {
		n = n[len(n)-180:]
	}
	return n
}

func sanitizeFolder(f string) string {
	f = strings.TrimSpace(strings.ReplaceAll(f, "\\", "/"))
	f = strings.Trim(f, "/")
	segs := []string{}
	for _, s := range strings.Split(f, "/") {
		s = strings.TrimSpace(s)
		if s == "" || s == "." || s == ".." {
			continue
		}
		segs = append(segs, nameSanRe.ReplaceAllString(s, "_"))
	}
	return strings.Join(segs, "/")
}

func (sm *StorageManager) GetFile(id string) (map[string]any, error) {
	if !fileIDRe.MatchString(id) {
		return nil, errors.New("invalid file id")
	}
	m, err := sm.db.QueryMap(`SELECT f.id, f.bucket_id, b.name AS bucket, f.name, f.folder, f.path, f.size, f.mime,
		f.sha256, COALESCE(f.uploaded_by,'') AS uploaded_by, f.created_at, b.public
		FROM _files f JOIN _buckets b ON b.id = f.bucket_id WHERE f.id = ?`, id)
	if err != nil {
		return nil, errors.New("file not found")
	}
	return m, nil
}

// ListFiles filters files by bucket/folder/search.
func (sm *StorageManager) ListFiles(bucket, folder, search string, limit, offset int) ([]map[string]any, int, error) {
	where := []string{"1=1"}
	args := []any{}
	if bucket != "" {
		where = append(where, "b.name = ?")
		args = append(args, bucket)
	}
	if folder != "" {
		where = append(where, "f.folder = ?")
		args = append(args, folder)
	}
	if search != "" {
		where = append(where, "f.name LIKE ?")
		args = append(args, "%"+search+"%")
	}
	w := strings.Join(where, " AND ")
	var total int
	if err := sm.db.DB().QueryRow(`SELECT COUNT(*) FROM _files f JOIN _buckets b ON b.id = f.bucket_id WHERE `+w, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	ms, _, err := sm.db.QueryMaps(`SELECT f.id, f.bucket_id, b.name AS bucket, f.name, f.folder, f.size, f.mime,
		f.sha256, COALESCE(f.uploaded_by,'') AS uploaded_by, f.created_at
		FROM _files f JOIN _buckets b ON b.id = f.bucket_id WHERE `+w+`
		ORDER BY f.created_at DESC LIMIT ? OFFSET ?`,
		append(args, limit, offset)...)
	return ms, total, err
}

// Folders lists distinct folders within a bucket.
func (sm *StorageManager) Folders(bucket string) ([]string, error) {
	ms, _, err := sm.db.QueryMaps(`SELECT DISTINCT f.folder FROM _files f JOIN _buckets b ON b.id = f.bucket_id
		WHERE b.name = ? AND f.folder != '' ORDER BY f.folder`, bucket)
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, m := range ms {
		out = append(out, fmt.Sprintf("%v", m["folder"]))
	}
	return out, nil
}

// CanDownload decides access: public bucket, owner, elevated roles, or signed token.
func (sm *StorageManager) CanDownload(file map[string]any, ctx *AuthContext) bool {
	if asInt64(file["public"]) == 1 {
		return true
	}
	if ctx == nil {
		return false
	}
	if ctx.IsAdmin() || ctx.Role == "developer" {
		return true
	}
	if ctx.Kind == "key" && ctx.Role == "service" {
		return true
	}
	if ctx.UserID != "" && ctx.UserID == fmt.Sprintf("%v", file["uploaded_by"]) {
		return true
	}
	return false
}

// SignedURL builds a time-limited HMAC token URL for a file.
func (sm *StorageManager) SignedURL(secret, fileID string, ttl time.Duration) (string, error) {
	if _, err := sm.GetFile(fileID); err != nil {
		return "", err
	}
	exp := time.Now().UTC().Add(ttl).Unix()
	msg := fileID + "|" + strconv.FormatInt(exp, 10)
	sig := hex.EncodeToString(hmacSHA256(secret, []byte(msg)))
	return fmt.Sprintf("/api/storage/download/%s?token=%s-%d", fileID, sig, exp), nil
}

// VerifySigned checks a signed URL token.
func (sm *StorageManager) VerifySigned(secret, fileID, token string) bool {
	parts := strings.SplitN(token, "-", 2)
	if len(parts) != 2 {
		return false
	}
	exp, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return false
	}
	msg := fileID + "|" + parts[1]
	want := hex.EncodeToString(hmacSHA256(secret, []byte(msg)))
	return tokensEqual(want, parts[0])
}

// OpenFile returns the physical file for serving.
func (sm *StorageManager) OpenFile(file map[string]any) (*os.File, error) {
	path := fmt.Sprintf("%v", file["path"])
	// path is composed of validated bucket name + generated file id
	if !strings.Contains(path, "..") && len(strings.Split(path, "/")) == 2 {
		p := filepath.Join(sm.root, path)
		if p == filepath.Clean(p) && strings.HasPrefix(p, filepath.Clean(sm.root)) {
			return os.Open(p)
		}
	}
	return nil, errors.New("invalid file path")
}

// DeleteFile removes the object and its metadata.
func (sm *StorageManager) DeleteFile(id string) error {
	f, err := sm.GetFile(id)
	if err != nil {
		return err
	}
	if err := os.Remove(sm.physicalPath(fmt.Sprintf("%v", f["bucket"]), id)); err != nil && !os.IsNotExist(err) {
		return err
	}
	_, err = sm.db.Exec(`DELETE FROM _files WHERE id = ?`, id)
	if err == nil {
		sm.log.Activity("storage.file_deleted", map[string]any{"file_id": id})
	}
	return err
}

// RenameFile renames or moves a file (metadata only; physical id is stable).
func (sm *StorageManager) RenameFile(id, name, folder string) error {
	f, err := sm.GetFile(id)
	if err != nil {
		return err
	}
	if name == "" {
		name = fmt.Sprintf("%v", f["name"])
	}
	if folder == "" {
		folder = fmt.Sprintf("%v", f["folder"])
	}
	_, err = sm.db.Exec(`UPDATE _files SET name = ?, folder = ?, updated_at = ? WHERE id = ?`,
		sanitizeName(name), sanitizeFolder(folder), nowISO(), id)
	return err
}

// Stats returns usage statistics.
func (sm *StorageManager) Stats() (map[string]any, error) {
	buckets, err := sm.ListBuckets()
	if err != nil {
		return nil, err
	}
	var totalFiles, totalBytes int64
	for _, b := range buckets {
		totalFiles += asInt64(b["file_count"])
		totalBytes += asInt64(b["size_bytes"])
	}
	return map[string]any{
		"buckets": len(buckets), "files": totalFiles, "bytes": totalBytes,
		"per_bucket": buckets,
	}, nil
}

// ---- resumable uploads ------------------------------------------------------

// StartResumable creates a chunked upload session.
func (sm *StorageManager) StartResumable(bucket, name, mime string, expected int64, ctx *AuthContext) (map[string]any, error) {
	b, err := sm.GetBucket(bucket)
	if err != nil {
		return nil, err
	}
	if expected > sm.maxUpload {
		return nil, fmt.Errorf("file exceeds the %s limit", humanBytes(sm.maxUpload))
	}
	sm.upMu.Lock()
	defer sm.upMu.Unlock()
	if len(sm.uploads) >= maxResumableUploads {
		// prune expired sessions first
		for id, up := range sm.uploads {
			if time.Now().After(up.Expires) {
				up.f.Close()
				os.Remove(up.TmpPath)
				delete(sm.uploads, id)
			}
		}
		if len(sm.uploads) >= maxResumableUploads {
			return nil, errors.New("too many concurrent resumable uploads; try again later")
		}
	}
	id := newID("upl")
	tmp := filepath.Join(sm.root, "uploads", id+".part")
	if err := ensureDir(filepath.Dir(tmp)); err != nil {
		return nil, err
	}
	f, err := os.Create(tmp)
	if err != nil {
		return nil, err
	}
	up := &resumableUpload{ID: id, BucketID: fmt.Sprintf("%v", b["id"]), Name: name, Mime: mime,
		Expected: expected, Expires: time.Now().Add(resumableUploadTTL), TmpPath: tmp, f: f, uploadCtx: ctx}
	sm.uploads[id] = up
	return map[string]any{"upload_id": id, "received": 0, "expected": expected}, nil
}

// AppendResumable appends one chunk; offset is validated sequentially.
func (sm *StorageManager) AppendResumable(id string, offset int64, r io.Reader) (map[string]any, error) {
	sm.upMu.Lock()
	up, ok := sm.uploads[id]
	sm.upMu.Unlock()
	if !ok || time.Now().After(up.Expires) {
		return nil, errors.New("upload session not found or expired")
	}
	if offset != up.Written {
		return nil, fmt.Errorf("offset mismatch: expected %d", up.Written)
	}
	if up.Written > up.Expected {
		return nil, errors.New("upload exceeds declared size")
	}
	up.mu.Lock()
	n, err := up.f.ReadFrom(io.LimitReader(r, maxBodyBytes))
	up.mu.Unlock()
	if err != nil {
		return nil, err
	}
	up.Written += n
	return map[string]any{"upload_id": id, "received": up.Written, "expected": up.Expected}, nil
}

// CompleteResumable finalizes an upload into a stored file.
func (sm *StorageManager) CompleteResumable(id, folder string, secret string) (map[string]any, error) {
	sm.upMu.Lock()
	up, ok := sm.uploads[id]
	if ok {
		delete(sm.uploads, id)
	}
	sm.upMu.Unlock()
	if !ok {
		return nil, errors.New("upload session not found")
	}
	defer os.Remove(up.TmpPath)
	up.f.Close()
	bucket, err := sm.GetBucket(up.BucketID)
	if err != nil {
		return nil, err
	}
	if up.Expected > 0 && up.Written != up.Expected {
		return nil, fmt.Errorf("upload incomplete: %d of %d bytes", up.Written, up.Expected)
	}
	f, err := os.Open(up.TmpPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	_, err = sm.Upload(uploadMeta{
		Bucket: fmt.Sprintf("%v", bucket["name"]), Name: up.Name, Folder: folder, Mime: up.Mime,
		Ctx: up.uploadCtx, Reader: f, Size: up.Written,
	})
	if err != nil {
		return nil, err
	}
	// Upload() generated its own file; find it by newest for this name.
	file, err := sm.db.QueryMap(`SELECT id FROM _files WHERE bucket_id = ? AND name = ? ORDER BY created_at DESC LIMIT 1`,
		bucket["id"], sanitizeName(up.Name))
	if err != nil {
		return nil, err
	}
	_ = secret
	return sm.GetFile(fmt.Sprintf("%v", file["id"]))
}

// CleanupResumable prunes expired sessions.
func (sm *StorageManager) CleanupResumable() {
	sm.upMu.Lock()
	defer sm.upMu.Unlock()
	for id, up := range sm.uploads {
		if time.Now().After(up.Expires) {
			up.f.Close()
			os.Remove(up.TmpPath)
			delete(sm.uploads, id)
		}
	}
}

// ============================================================================
// WEBSOCKETS — a minimal RFC 6455 implementation (server + client) on top of
// net/http hijacking. Text/binary frames, fragmentation, ping/pong, close.
// ============================================================================

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

var wsOpcodeNames = map[int]string{0: "continuation", 1: "text", 2: "binary", 8: "close", 9: "ping", 10: "pong"}

type wsConn struct {
	conn   net.Conn
	br     *bufio.Reader
	wmu    sync.Mutex
	closed atomic.Bool
	client bool // client connections mask outgoing frames
}

// wsUpgrade performs the server-side handshake. The handler must not have
// written anything to w before calling.
func wsUpgrade(w http.ResponseWriter, r *http.Request) (*wsConn, error) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") ||
		!strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") {
		return nil, errors.New("not a websocket handshake")
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" {
		return nil, errors.New("missing Sec-WebSocket-Key")
	}
	hij, ok := w.(http.Hijacker)
	if !ok {
		return nil, errors.New("connection cannot be hijacked")
	}
	conn, rw, err := hij.Hijack()
	if err != nil {
		return nil, err
	}
	sum := sha1.Sum([]byte(key + wsGUID))
	accept := base64.StdEncoding.EncodeToString(sum[:])
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
	if _, err := conn.Write([]byte(resp)); err != nil {
		conn.Close()
		return nil, err
	}
	return &wsConn{conn: conn, br: rw.Reader}, nil
}

// wsDial is a minimal client used by the automated tests.
func wsDial(rawurl string, header map[string]string) (*wsConn, error) {
	u, err := url.Parse(rawurl)
	if err != nil {
		return nil, err
	}
	host := u.Host
	if !strings.Contains(host, ":") {
		if u.Scheme == "wss" {
			host += ":443"
		} else {
			host += ":80"
		}
	}
	conn, err := net.DialTimeout("tcp", host, 5*time.Second)
	if err != nil {
		return nil, err
	}
	key := base64.StdEncoding.EncodeToString([]byte(randomHex(16)))
	req := "GET " + u.RequestURI() + " HTTP/1.1\r\n" +
		"Host: " + u.Host + "\r\n" +
		"Upgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + key + "\r\n" +
		"Sec-WebSocket-Version: 13\r\n"
	for k, v := range header {
		req += k + ": " + v + "\r\n"
	}
	req += "\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		conn.Close()
		return nil, err
	}
	if !strings.Contains(statusLine, "101") {
		conn.Close()
		return nil, fmt.Errorf("websocket handshake failed: %s", strings.TrimSpace(statusLine))
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			conn.Close()
			return nil, err
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	return &wsConn{conn: conn, br: br, client: true}, nil
}

// readFrame reads one wire frame.
func (c *wsConn) readFrame() (fin bool, opcode int, payload []byte, err error) {
	var hdr [2]byte
	if _, err = io.ReadFull(c.br, hdr[:]); err != nil {
		return
	}
	fin = hdr[0]&0x80 != 0
	opcode = int(hdr[0] & 0x0f)
	masked := hdr[1]&0x80 != 0
	length := uint64(hdr[1] & 0x7f)
	switch length {
	case 126:
		var ext [2]byte
		if _, err = io.ReadFull(c.br, ext[:]); err != nil {
			return
		}
		length = uint64(ext[0])<<8 | uint64(ext[1])
	case 127:
		var ext [8]byte
		if _, err = io.ReadFull(c.br, ext[:]); err != nil {
			return
		}
		length = uint64(ext[0])<<56 | uint64(ext[1])<<48 | uint64(ext[2])<<40 | uint64(ext[3])<<32 |
			uint64(ext[4])<<24 | uint64(ext[5])<<16 | uint64(ext[6])<<8 | uint64(ext[7])
	}
	if length > maxWSMessageBytes {
		err = errors.New("websocket frame too large")
		return
	}
	var mask [4]byte
	if masked {
		if _, err = io.ReadFull(c.br, mask[:]); err != nil {
			return
		}
	}
	payload = make([]byte, length)
	if _, err = io.ReadFull(c.br, payload); err != nil {
		return
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	return
}

// ReadMessage returns the next complete (defragmented) message.
func (c *wsConn) ReadMessage() (int, []byte, error) {
	var msgType = -1
	var buf []byte
	for {
		fin, opcode, payload, err := c.readFrame()
		if err != nil {
			return 0, nil, err
		}
		switch opcode {
		case 8: // close
			code := 1000
			reason := "closed"
			if len(payload) >= 2 {
				code = int(payload[0])<<8 | int(payload[1])
				if len(payload) > 2 {
					reason = string(payload[2:])
				}
			}
			_ = c.writeFrame(8, payload[:min(2, len(payload))])
			return 0, nil, fmt.Errorf("websocket closed by peer (%d %s)", code, reason)
		case 9: // ping
			if err := c.writeFrame(10, payload); err != nil {
				return 0, nil, err
			}
		case 10: // pong
			continue
		case 0: // continuation
			if msgType == -1 {
				return 0, nil, errors.New("unexpected continuation frame")
			}
			buf = append(buf, payload...)
			if len(buf) > maxWSMessageBytes {
				return 0, nil, errors.New("websocket message too large")
			}
			if fin {
				return msgType, buf, nil
			}
		case 1, 2:
			msgType = opcode
			buf = append(buf[:0], payload...)
			if fin {
				return msgType, buf, nil
			}
		default:
			return 0, nil, fmt.Errorf("unsupported websocket opcode %d", opcode)
		}
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func (c *wsConn) writeFrame(opcode int, data []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.closed.Load() {
		return errors.New("websocket closed")
	}
	var hdr []byte
	hdr = append(hdr, byte(0x80|opcode))
	length := len(data)
	switch {
	case length < 126:
		hdr = append(hdr, byte(length))
	case length < 65536:
		hdr = append(hdr, 126, byte(length>>8), byte(length))
	default:
		l := uint64(length)
		hdr = append(hdr, 127, byte(l>>56), byte(l>>48), byte(l>>40), byte(l>>32),
			byte(l>>24), byte(l>>16), byte(l>>8), byte(l))
	}
	if c.client {
		hdr[1] |= 0x80
		var mask [4]byte
		copy(mask[:], randomHex(2))
		hdr = append(hdr, mask[:]...)
		masked := make([]byte, len(data))
		for i := range data {
			masked[i] = data[i] ^ mask[i%4]
		}
		data = masked
	}
	c.conn.SetWriteDeadline(time.Now().Add(20 * time.Second))
	if _, err := c.conn.Write(append(hdr, data...)); err != nil {
		return err
	}
	return nil
}

// WriteText sends a text message.
func (c *wsConn) WriteText(data []byte) error { return c.writeFrame(1, data) }

// WritePing sends a ping control frame.
func (c *wsConn) WritePing() error { return c.writeFrame(9, []byte("hb")) }

// WriteClose sends a close frame and marks the connection closed.
func (c *wsConn) WriteClose() {
	_ = c.writeFrame(8, []byte{0x03, 0xe8})
	c.closed.Store(true)
	c.conn.Close()
}

func (c *wsConn) SetReadDeadline(t time.Time) error { return c.conn.SetReadDeadline(t) }

func (c *wsConn) Close() {
	c.closed.Store(true)
	c.conn.Close()
}

// ============================================================================
// REALTIME MANAGER — WebSocket hub with channel subscriptions, permission
// enforcement on subscribe, bounded per-client buffers and slow-client drops.
// ============================================================================

// RealtimeMessage is the JSON protocol spoken on /api/realtime.
type RealtimeMessage struct {
	Type    string         `json:"type"`             // subscribed | unsubscribed | event | pong | error
	Channel string         `json:"channel,omitempty"`
	Event   string         `json:"event,omitempty"`
	Data    map[string]any `json:"data,omitempty"`
	Message string         `json:"message,omitempty"`
}

type rtClient struct {
	id          string
	conn        *wsConn
	ctx         *AuthContext
	mu          sync.Mutex
	channels    map[string]bool
	out         chan RealtimeMessage
	closed      atomic.Bool
	connectedAt time.Time
	remote      string
}

type RealtimeManager struct {
	mu        sync.RWMutex
	clients   map[*rtClient]struct{}
	channels  map[string]map[*rtClient]struct{}
	perms     *PermissionManager
	schema    *SchemaManager
	log       *LoggingManager
	events    atomic.Int64
}

func NewRealtimeManager(perms *PermissionManager, schema *SchemaManager, log *LoggingManager) *RealtimeManager {
	return &RealtimeManager{
		clients:  map[*rtClient]struct{}{},
		channels: map[string]map[*rtClient]struct{}{},
		perms:    perms, schema: schema, log: log,
	}
}

// ChannelPermission decides whether ctx may subscribe to a channel.
func (rm *RealtimeManager) channelAllowed(channel string, ctx *AuthContext) (bool, string) {
	switch {
	case strings.HasPrefix(channel, "table:"):
		table := strings.TrimPrefix(channel, "table:")
		if isInternalTable(table) {
			return false, "internal tables cannot be subscribed to"
		}
		d := rm.perms.Evaluate(ctx, table, "read")
		if !d.Allowed {
			return false, "no read policy for table " + table
		}
		return true, ""
	case strings.HasPrefix(channel, "telemetry:"):
		if ctx == nil {
			return false, "authentication required"
		}
		if ctx.Kind == "device" {
			return strings.TrimPrefix(channel, "telemetry:") == ctx.DeviceID, "devices may only stream their own telemetry"
		}
		if ctx.IsAdmin() || ctx.Role == "developer" || ctx.IsAuthenticated() {
			return true, ""
		}
		return false, "authentication required"
	case channel == "devices":
		return ctx != nil && ctx.CanAccessDashboard(), "dashboard access required"
	case strings.HasPrefix(channel, "commands:"):
		if ctx == nil {
			return false, "authentication required"
		}
		dev := strings.TrimPrefix(channel, "commands:")
		if ctx.Kind == "device" {
			return ctx.DeviceID == dev, "devices may only receive their own commands"
		}
		return ctx.CanAccessDashboard() || ctx.IsAuthenticated(), ""
	case strings.HasPrefix(channel, "broadcast:"):
		return ctx != nil && (ctx.IsAuthenticated() || ctx.Kind == "device"), "authentication required"
	default:
		return false, "unknown channel type"
	}
}

// ServeWS upgrades and runs the realtime connection for its lifetime.
func (rm *RealtimeManager) ServeWS(w http.ResponseWriter, r *http.Request, ctx *AuthContext) {
	conn, err := wsUpgrade(w, r)
	if err != nil {
		return
	}
	c := &rtClient{
		id: newID("rtc"), conn: conn, ctx: ctx, channels: map[string]bool{},
		out: make(chan RealtimeMessage, 256), connectedAt: time.Now(), remote: r.RemoteAddr,
	}
	rm.mu.Lock()
	rm.clients[c] = struct{}{}
	rm.mu.Unlock()
	defer func() {
		c.closed.Store(true)
		rm.mu.Lock()
		for ch := range c.channels {
			if subs, ok := rm.channels[ch]; ok {
				delete(subs, c)
				if len(subs) == 0 {
					delete(rm.channels, ch)
				}
			}
		}
		delete(rm.clients, c)
		rm.mu.Unlock()
		c.conn.Close()
	}()
	// writer pump
	go func() {
		ticker := time.NewTicker(25 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case msg, ok := <-c.out:
				if !ok || c.closed.Load() {
					return
				}
				b, _ := json.Marshal(msg)
				if err := conn.WriteText(b); err != nil {
					c.closed.Store(true)
					conn.Close()
					return
				}
			case <-ticker.C:
				if c.closed.Load() {
					return
				}
				if err := conn.WritePing(); err != nil {
					c.closed.Store(true)
					conn.Close()
					return
				}
			}
		}
	}()
	// reader pump
	for {
		conn.SetReadDeadline(time.Now().Add(90 * time.Second))
		_, data, err := conn.ReadMessage()
		if err != nil {
			return
		}
		var in RealtimeMessage
		if err := json.Unmarshal(data, &in); err != nil {
			c.trySend(RealtimeMessage{Type: "error", Message: "invalid JSON message"})
			continue
		}
		switch in.Type {
		case "subscribe":
			if ok, reason := rm.channelAllowed(in.Channel, ctx); !ok {
				c.trySend(RealtimeMessage{Type: "error", Message: "cannot subscribe to " + in.Channel + ": " + reason})
				continue
			}
			rm.mu.Lock()
			c.channels[in.Channel] = true
			if rm.channels[in.Channel] == nil {
				rm.channels[in.Channel] = map[*rtClient]struct{}{}
			}
			rm.channels[in.Channel][c] = struct{}{}
			rm.mu.Unlock()
			c.trySend(RealtimeMessage{Type: "subscribed", Channel: in.Channel})
		case "unsubscribe":
			rm.mu.Lock()
			delete(c.channels, in.Channel)
			if subs, ok := rm.channels[in.Channel]; ok {
				delete(subs, c)
				if len(subs) == 0 {
					delete(rm.channels, in.Channel)
				}
			}
			rm.mu.Unlock()
			c.trySend(RealtimeMessage{Type: "unsubscribed", Channel: in.Channel})
		case "broadcast":
			if !strings.HasPrefix(in.Channel, "broadcast:") {
				c.trySend(RealtimeMessage{Type: "error", Message: "only broadcast:* channels can be published by clients"})
				continue
			}
			if ok, _ := rm.channelAllowed(in.Channel, ctx); !ok {
				c.trySend(RealtimeMessage{Type: "error", Message: "not allowed"})
				continue
			}
			rm.publish(in.Channel, "broadcast", in.Data)
		case "ping":
			c.trySend(RealtimeMessage{Type: "pong"})
		default:
			c.trySend(RealtimeMessage{Type: "error", Message: "unknown message type"})
		}
	}
}

func (c *rtClient) trySend(msg RealtimeMessage) {
	if c.closed.Load() {
		return
	}
	select {
	case c.out <- msg:
	default:
		// slow client: drop it rather than blocking the hub
		c.closed.Store(true)
		c.conn.Close()
	}
}

// publish delivers an event to every subscriber of a channel.
func (rm *RealtimeManager) publish(channel, event string, data map[string]any) {
	rm.mu.RLock()
	subs := make([]*rtClient, 0, len(rm.channels[channel]))
	for c := range rm.channels[channel] {
		subs = append(subs, c)
	}
	rm.mu.RUnlock()
	if len(subs) == 0 {
		return
	}
	msg := RealtimeMessage{Type: "event", Channel: channel, Event: event, Data: data}
	rm.events.Add(int64(len(subs)))
	for _, c := range subs {
		c.trySend(msg)
	}
}

// PublishTable broadcasts a database change event on table:<name>.
func (rm *RealtimeManager) PublishTable(table, action string, record map[string]any) {
	rm.publish("table:"+table, action, record)
}

// PublishTelemetry broadcasts on telemetry:<device>.
func (rm *RealtimeManager) PublishTelemetry(deviceID string, data map[string]any) {
	rm.publish("telemetry:"+deviceID, "telemetry", data)
}

// PublishDevice broadcasts a device lifecycle event on "devices".
func (rm *RealtimeManager) PublishDevice(deviceID, event string, data map[string]any) {
	if data == nil {
		data = map[string]any{}
	}
	data["device_id"] = deviceID
	rm.publish("devices", event, data)
}

// PublishCommand broadcasts on commands:<device>.
func (rm *RealtimeManager) PublishCommand(deviceID, event string, data map[string]any) {
	rm.publish("commands:"+deviceID, event, data)
}

// Stats returns connection and channel statistics.
func (rm *RealtimeManager) Stats() map[string]any {
	rm.mu.RLock()
	defer rm.mu.RUnlock()
	channels := []map[string]any{}
	for name, subs := range rm.channels {
		channels = append(channels, map[string]any{"name": name, "subscribers": len(subs)})
	}
	sort.Slice(channels, func(i, j int) bool {
		return channels[i]["name"].(string) < channels[j]["name"].(string)
	})
	clients := []map[string]any{}
	for c := range rm.clients {
		chans := make([]string, 0, len(c.channels))
		for ch := range c.channels {
			chans = append(chans, ch)
		}
		sort.Strings(chans)
		who := c.ctx.Display()
		clients = append(clients, map[string]any{
			"id": c.id, "remote": c.remote, "connected_at": c.connectedAt.Format(tsFormat),
			"channels": chans, "identity": who,
		})
	}
	sort.Slice(clients, func(i, j int) bool {
		return clients[i]["connected_at"].(string) < clients[j]["connected_at"].(string)
	})
	return map[string]any{
		"connections": len(rm.clients),
		"channels":    channels,
		"events_sent": rm.events.Load(),
		"clients":     clients,
	}
}

// Display renders the identity for admin views.
func (c *AuthContext) Display() string {
	if c == nil {
		return "anonymous"
	}
	switch c.Kind {
	case "user":
		return c.Email
	case "key":
		return "key:" + c.KeyName
	case "device":
		return "device:" + c.DeviceID
	default:
		return "anonymous"
	}
}

// CloseAll terminates every connection (graceful shutdown).
func (rm *RealtimeManager) CloseAll() {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	for c := range rm.clients {
		c.closed.Store(true)
		c.conn.Close()
	}
	rm.clients = map[*rtClient]struct{}{}
	rm.channels = map[string]map[*rtClient]struct{}{}
}

// ============================================================================
// IOT MANAGER — devices, groups, heartbeats, online/offline detection,
// remote commands with acknowledgements, and the device WebSocket gateway.
// ============================================================================

var deviceIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

// mqttPublisher is satisfied by MQTTManager (late-wired to avoid a cycle).
type mqttPublisher interface {
	PublishCommand(deviceID string, payload []byte) bool
}

type iotClient struct {
	id   string
	conn *wsConn
	ctx  *AuthContext
	out  chan []byte
	closed atomic.Bool
}

type IoTManager struct {
	db       *DatabaseManager
	cfg      *ConfigManager
	log      *LoggingManager
	realtime *RealtimeManager
	events   *EventBus
	telemetry *TelemetryManager

	mu      sync.Mutex
	wsConns map[string]*iotClient // device_id -> live WS client

	mqttMu   sync.Mutex
	mqtt     mqttPublisher

	cmdMu     sync.Mutex
	sweepStop chan struct{}
	sweepWG   sync.WaitGroup
	started   bool
}

func NewIoTManager(db *DatabaseManager, cfg *ConfigManager, log *LoggingManager,
	rt *RealtimeManager, events *EventBus) *IoTManager {
	return &IoTManager{
		db: db, cfg: cfg, log: log, realtime: rt, events: events,
		wsConns: map[string]*iotClient{}, sweepStop: make(chan struct{}),
	}
}

func (iot *IoTManager) SetTelemetry(t *TelemetryManager) { iot.telemetry = t }
func (iot *IoTManager) SetMQTT(p mqttPublisher) {
	iot.mqttMu.Lock()
	iot.mqtt = p
	iot.mqttMu.Unlock()
}

// ---- devices ---------------------------------------------------------------

// Register creates a device and returns its token exactly once.
func (iot *IoTManager) Register(deviceID, name, groupID string, meta map[string]any, actor string) (map[string]any, error) {
	if !deviceIDRe.MatchString(deviceID) {
		return nil, errors.New("device_id must be letters, digits, dashes or underscores (max 64)")
	}
	if name == "" {
		name = deviceID
	}
	token := "obd_" + randomHex(24)
	var metaJSON any
	if meta != nil {
		b, _ := json.Marshal(meta)
		metaJSON = string(b)
	}
	var gid any
	if groupID != "" {
		if m, err := iot.db.QueryMap(`SELECT id FROM _device_groups WHERE id = ? OR name = ?`, groupID, groupID); err == nil {
			gid = m["id"]
		} else {
			return nil, errors.New("device group not found")
		}
	}
	id := newID("dev")
	if _, err := iot.db.Exec(`INSERT INTO _devices (id, device_id, name, token_hash, group_id, status, metadata, last_seen, created_at, enabled)
		VALUES (?,?,?,?,?, 'online', ?,?,?,1)`,
		id, deviceID, name, sha256Hex(token), gid, metaJSON, nowISO(), nowISO()); err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, fmt.Errorf("device_id %q already exists", deviceID)
		}
		return nil, err
	}
	iot.realtime.PublishDevice(deviceID, "device.registered", map[string]any{"name": name})
	iot.events.Publish("iot.device_registered", map[string]any{"device_id": deviceID, "name": name, "by": actor})
	iot.log.Activity("iot.device_registered", map[string]any{"device_id": deviceID, "by": actor})
	return map[string]any{"id": id, "device_id": deviceID, "name": name, "token": token}, nil
}

// ValidateToken resolves a device token to an AuthContext.
func (iot *IoTManager) ValidateToken(token string) *AuthContext {
	m, err := iot.db.QueryMap(`SELECT device_id, enabled FROM _devices WHERE token_hash = ?`, sha256Hex(token))
	if err != nil || asInt64(m["enabled"]) != 1 {
		return nil
	}
	return &AuthContext{Kind: "device", Role: "device", DeviceID: fmt.Sprintf("%v", m["device_id"])}
}

// ListDevices filters devices (status/group/search) with group names.
func (iot *IoTManager) ListDevices(status, group, search string, limit, offset int) ([]map[string]any, int, error) {
	where := []string{"1=1"}
	args := []any{}
	if status != "" {
		where = append(where, "d.status = ?")
		args = append(args, status)
	}
	if group != "" {
		where = append(where, "g.name = ?")
		args = append(args, group)
	}
	if search != "" {
		where = append(where, "(d.device_id LIKE ? OR d.name LIKE ?)")
		args = append(args, "%"+search+"%", "%"+search+"%")
	}
	w := strings.Join(where, " AND ")
	var total int
	if err := iot.db.DB().QueryRow(`SELECT COUNT(*) FROM _devices d LEFT JOIN _device_groups g ON g.id = d.group_id WHERE `+w, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	ms, _, err := iot.db.QueryMaps(`SELECT d.id, d.device_id, d.name, d.status, d.last_seen, d.created_at,
		d.enabled, COALESCE(d.group_id,'') AS group_id, COALESCE(g.name,'') AS group_name,
		COALESCE(d.metadata,'') AS metadata,
		(SELECT COUNT(*) FROM _telemetry t WHERE t.device_id = d.device_id AND t.ts >= ?) AS readings_24h
		FROM _devices d LEFT JOIN _device_groups g ON g.id = d.group_id
		WHERE `+w+` ORDER BY d.created_at DESC LIMIT ? OFFSET ?`,
		append(args, time.Now().UTC().Add(-24*time.Hour).Format(tsFormat), limit, offset)...)
	return ms, total, err
}

// GetDevice returns one device by id or device_id.
func (iot *IoTManager) GetDevice(idOrDeviceID string) (map[string]any, error) {
	m, err := iot.db.QueryMap(`SELECT d.id, d.device_id, d.name, d.status, d.last_seen, d.created_at, d.enabled,
		COALESCE(d.group_id,'') AS group_id, COALESCE(g.name,'') AS group_name, COALESCE(d.metadata,'') AS metadata
		FROM _devices d LEFT JOIN _device_groups g ON g.id = d.group_id
		WHERE d.id = ? OR d.device_id = ?`, idOrDeviceID, idOrDeviceID)
	if err != nil {
		return nil, errors.New("device not found")
	}
	return m, nil
}

// UpdateDevice changes name/group/metadata/enabled.
func (iot *IoTManager) UpdateDevice(id string, fields map[string]any) error {
	d, err := iot.GetDevice(id)
	if err != nil {
		return err
	}
	sets, args := []string{}, []any{}
	if v, ok := fields["name"]; ok {
		sets = append(sets, "name = ?")
		args = append(args, fmt.Sprintf("%v", v))
	}
	if v, ok := fields["group_id"]; ok {
		gid := fmt.Sprintf("%v", v)
		if gid == "" || gid == "<nil>" {
			sets = append(sets, "group_id = NULL")
		} else {
			if m, err := iot.db.QueryMap(`SELECT id FROM _device_groups WHERE id = ? OR name = ?`, gid, gid); err != nil {
				return errors.New("device group not found")
			} else {
				sets = append(sets, "group_id = ?")
				args = append(args, m["id"])
			}
		}
	}
	if v, ok := fields["metadata"]; ok {
		b, _ := json.Marshal(v)
		sets = append(sets, "metadata = ?")
		args = append(args, string(b))
	}
	if v, ok := fields["enabled"]; ok {
		sets = append(sets, "enabled = ?")
		args = append(args, boolInt(v == true || asInt64(v) == 1))
	}
	if len(sets) == 0 {
		return errors.New("nothing to update")
	}
	args = append(args, d["id"])
	if _, err := iot.db.Exec(`UPDATE _devices SET `+strings.Join(sets, ", ")+` WHERE id = ?`, args...); err != nil {
		return err
	}
	iot.log.Activity("iot.device_updated", map[string]any{"device_id": d["device_id"], "fields": keysOf(fields)})
	return nil
}

func keysOf(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// DeleteDevice removes a device and its telemetry.
func (iot *IoTManager) DeleteDevice(id string) error {
	d, err := iot.GetDevice(id)
	if err != nil {
		return err
	}
	iot.mu.Lock()
	if c, ok := iot.wsConns[fmt.Sprintf("%v", d["device_id"])]; ok {
		c.closed.Store(true)
		c.conn.Close()
		delete(iot.wsConns, fmt.Sprintf("%v", d["device_id"]))
	}
	iot.mu.Unlock()
	tx, err := iot.db.DB().Begin()
	if err != nil {
		return err
	}
	for _, q := range []string{
		`DELETE FROM _telemetry WHERE device_id = ?`,
		`DELETE FROM _commands WHERE device_id = ?`,
		`DELETE FROM _alert_rules WHERE device_id = ?`,
		`DELETE FROM _devices WHERE id = ?`,
	} {
		if _, err := tx.Exec(q, d["device_id"], d["id"]); err != nil {
			tx.Rollback()
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	iot.realtime.PublishDevice(fmt.Sprintf("%v", d["device_id"]), "device.deleted", nil)
	iot.log.Security("iot.device_deleted", map[string]any{"device_id": d["device_id"]})
	return nil
}

// RegenerateToken issues a new device token (old one is revoked).
func (iot *IoTManager) RegenerateToken(id string) (string, error) {
	d, err := iot.GetDevice(id)
	if err != nil {
		return "", err
	}
	token := "obd_" + randomHex(24)
	if _, err := iot.db.Exec(`UPDATE _devices SET token_hash = ? WHERE id = ?`, sha256Hex(token), d["id"]); err != nil {
		return "", err
	}
	iot.log.Security("iot.device_token_regenerated", map[string]any{"device_id": d["device_id"]})
	return token, nil
}

// Heartbeat marks a device alive.
func (iot *IoTManager) Heartbeat(deviceID string) {
	iot.markOnline(deviceID)
}

func (iot *IoTManager) markOnline(deviceID string) {
	res, err := iot.db.Exec(`UPDATE _devices SET last_seen = ?, status = 'online' WHERE device_id = ? AND status != 'online'`, nowISO(), deviceID)
	if err == nil {
		if n, _ := res.RowsAffected(); n > 0 {
			iot.realtime.PublishDevice(deviceID, "device.connected", nil)
			iot.events.Publish("iot.device_connected", map[string]any{"device_id": deviceID})
		}
	}
	_, _ = iot.db.Exec(`UPDATE _devices SET last_seen = ? WHERE device_id = ?`, nowISO(), deviceID)
}

// ---- groups -----------------------------------------------------------------

func (iot *IoTManager) ListGroups() ([]map[string]any, error) {
	return iot.db.Rows(`SELECT g.id, g.name, g.description, g.created_at,
		(SELECT COUNT(*) FROM _devices d WHERE d.group_id = g.id) AS device_count
		FROM _device_groups g ORDER BY g.name`)
}

func (iot *IoTManager) CreateGroup(name, description string) (map[string]any, error) {
	if !deviceIDRe.MatchString(name) {
		return nil, errors.New("group names are letters, digits, dashes or underscores")
	}
	id := newID("grp")
	if _, err := iot.db.Exec(`INSERT INTO _device_groups (id, name, description, created_at) VALUES (?,?,?,?)`,
		id, name, description, nowISO()); err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, errors.New("group already exists")
		}
		return nil, err
	}
	return map[string]any{"id": id, "name": name, "description": description, "created_at": nowISO()}, nil
}

func (iot *IoTManager) UpdateGroup(id, description string) error {
	_, err := iot.db.Exec(`UPDATE _device_groups SET description = ? WHERE id = ? OR name = ?`, description, id, id)
	return err
}

func (iot *IoTManager) DeleteGroup(id string) error {
	_, err := iot.db.Exec(`DELETE FROM _device_groups WHERE id = ? OR name = ?`, id, id)
	return err
}

// ---- commands ---------------------------------------------------------------

// CreateCommand stores and routes a command to the device.
func (iot *IoTManager) CreateCommand(deviceID, command string, payload any, createdBy string, timeoutSec int) (map[string]any, error) {
	d, err := iot.GetDevice(deviceID)
	if err != nil {
		return nil, err
	}
	if asInt64(d["enabled"]) != 1 {
		return nil, errors.New("device is disabled")
	}
	if timeoutSec <= 0 {
		timeoutSec = iot.cfg.Get().IoT.CommandTimeoutSec
	}
	id := newID("cmd")
	var payloadJSON any
	if payload != nil {
		b, _ := json.Marshal(payload)
		payloadJSON = string(b)
	}
	expires := time.Now().UTC().Add(time.Duration(timeoutSec) * time.Second).Format(tsFormat)
	if _, err := iot.db.Exec(`INSERT INTO _commands (id, device_id, command, payload, status, created_by, created_at, expires_at)
		VALUES (?,?,?,?, 'pending', ?, ?, ?)`,
		id, fmt.Sprintf("%v", d["device_id"]), command, payloadJSON, createdBy, nowISO(), expires); err != nil {
		return nil, err
	}
	iot.deliverCommand(id, fmt.Sprintf("%v", d["device_id"]), command, payload)
	iot.log.Activity("iot.command_created", map[string]any{"device_id": d["device_id"], "command": command, "by": createdBy})
	return iot.getCommand(id)
}

// deliverCommand attempts WS push then MQTT, marking the command "sent".
func (iot *IoTManager) deliverCommand(id, deviceID, command string, payload any) {
	msg := map[string]any{"type": "command", "id": id, "device_id": deviceID, "command": command, "payload": payload}
	b, _ := json.Marshal(msg)
	delivered := iot.pushToWS(deviceID, b)
	if !delivered {
		iot.mqttMu.Lock()
		mp := iot.mqtt
		iot.mqttMu.Unlock()
		if mp != nil {
			delivered = mp.PublishCommand(deviceID, b)
		}
	}
	if delivered {
		_, _ = iot.db.Exec(`UPDATE _commands SET status = 'sent', sent_at = ? WHERE id = ?`, nowISO(), id)
	}
	iot.realtime.PublishCommand(deviceID, "command.created", map[string]any{"id": id, "command": command})
}

func (iot *IoTManager) pushToWS(deviceID string, b []byte) bool {
	iot.mu.Lock()
	c, ok := iot.wsConns[deviceID]
	iot.mu.Unlock()
	if !ok {
		return false
	}
	select {
	case c.out <- b:
		return true
	default:
		return false
	}
}

func (iot *IoTManager) getCommand(id string) (map[string]any, error) {
	m, err := iot.db.QueryMap(`SELECT id, device_id, command, COALESCE(payload,'') AS payload, status,
		COALESCE(created_by,'') AS created_by, created_at, sent_at, ack_at, COALESCE(response,'') AS response, expires_at
		FROM _commands WHERE id = ?`, id)
	if err != nil {
		return nil, errors.New("command not found")
	}
	return m, nil
}

func (iot *IoTManager) ListCommands(deviceID, status string, limit, offset int) ([]map[string]any, int, error) {
	where := []string{"1=1"}
	args := []any{}
	if deviceID != "" {
		where = append(where, "device_id = ?")
		args = append(args, deviceID)
	}
	if status != "" {
		where = append(where, "status = ?")
		args = append(args, status)
	}
	w := strings.Join(where, " AND ")
	var total int
	if err := iot.db.DB().QueryRow(`SELECT COUNT(*) FROM _commands WHERE `+w, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	ms, _, err := iot.db.QueryMaps(`SELECT id, device_id, command, COALESCE(payload,'') AS payload, status,
		COALESCE(created_by,'') AS created_by, created_at, sent_at, ack_at, COALESCE(response,'') AS response, expires_at
		FROM _commands WHERE `+w+` ORDER BY created_at DESC LIMIT ? OFFSET ?`,
		append(args, limit, offset)...)
	return ms, total, err
}

// AckCommand records a device acknowledgement.
func (iot *IoTManager) AckCommand(id string, ctx *AuthContext, status string, response any, message string) (map[string]any, error) {
	m, err := iot.db.QueryMap(`SELECT device_id, status, expires_at FROM _commands WHERE id = ?`, id)
	if err != nil {
		return nil, errors.New("command not found")
	}
	if ctx != nil && ctx.Kind == "device" && fmt.Sprintf("%v", m["device_id"]) != ctx.DeviceID {
		return nil, errors.New("command belongs to a different device")
	}
	if exp, err := parseTime(fmt.Sprintf("%v", m["expires_at"])); err == nil && exp.Before(time.Now()) && fmt.Sprintf("%v", m["status"]) == "timeout" {
		return nil, errors.New("command already timed out")
	}
	if !inList([]string{"success", "failed"}, status) {
		return nil, errors.New("status must be success or failed")
	}
	var respJSON any
	if response != nil {
		b, _ := json.Marshal(map[string]any{"response": response, "message": message})
		respJSON = string(b)
	} else if message != "" {
		b, _ := json.Marshal(map[string]any{"message": message})
		respJSON = string(b)
	}
	if _, err := iot.db.Exec(`UPDATE _commands SET status = ?, ack_at = ?, response = ? WHERE id = ?`,
		status, nowISO(), respJSON, id); err != nil {
		return nil, err
	}
	cmd, _ := iot.getCommand(id)
	iot.realtime.PublishCommand(fmt.Sprintf("%v", m["device_id"]), "command.acked", cmd)
	iot.events.Publish("iot.command_acked", map[string]any{"command_id": id, "device_id": m["device_id"], "status": status})
	return cmd, nil
}

// Sweep marks stale devices offline and times out stale commands.
func (iot *IoTManager) Sweep() {
	cutoff := time.Now().UTC().Add(-time.Duration(iot.cfg.Get().IoT.HeartbeatTimeoutSec) * time.Second).Format(tsFormat)
	stale, _, _ := iot.db.QueryMaps(`SELECT device_id FROM _devices WHERE status = 'online' AND (last_seen IS NULL OR last_seen < ?)`, cutoff)
	for _, d := range stale {
		if _, err := iot.db.Exec(`UPDATE _devices SET status = 'offline' WHERE device_id = ?`, d["device_id"]); err == nil {
			iot.realtime.PublishDevice(fmt.Sprintf("%v", d["device_id"]), "device.disconnected", nil)
			iot.events.Publish("iot.device_disconnected", map[string]any{"device_id": d["device_id"]})
		}
	}
	// command timeouts
	expired, _, _ := iot.db.QueryMaps(`SELECT id, device_id FROM _commands WHERE status IN ('pending','sent') AND expires_at < ?`, nowISO())
	for _, c := range expired {
		if _, err := iot.db.Exec(`UPDATE _commands SET status = 'timeout', ack_at = ? WHERE id = ?`, nowISO(), c["id"]); err == nil {
			iot.realtime.PublishCommand(fmt.Sprintf("%v", c["device_id"]), "command.timeout", map[string]any{"id": c["id"]})
		}
	}
}

// StartSweeper launches the periodic sweep (every 15s).
func (iot *IoTManager) StartSweeper() {
	iot.cmdMu.Lock()
	if iot.started {
		iot.cmdMu.Unlock()
		return
	}
	iot.started = true
	iot.cmdMu.Unlock()
	iot.sweepWG.Add(1)
	go func() {
		defer iot.sweepWG.Done()
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-iot.sweepStop:
				return
			case <-ticker.C:
				iot.Sweep()
			}
		}
	}()
}

func (iot *IoTManager) StopSweeper() {
	close(iot.sweepStop)
	iot.sweepWG.Wait()
}

// ---- device WebSocket gateway (/api/iot/ws) ----------------------------------

// ServeDeviceWS upgrades a device connection, pushes pending commands and
// processes telemetry / heartbeat / ack messages.
func (iot *IoTManager) ServeDeviceWS(w http.ResponseWriter, r *http.Request, ctx *AuthContext) {
	conn, err := wsUpgrade(w, r)
	if err != nil {
		return
	}
	deviceID := ctx.DeviceID
	c := &iotClient{id: newID("iotc"), conn: conn, ctx: ctx, out: make(chan []byte, 64)}
	iot.mu.Lock()
	if old, ok := iot.wsConns[deviceID]; ok {
		old.closed.Store(true)
		old.conn.Close()
	}
	iot.wsConns[deviceID] = c
	iot.mu.Unlock()
	iot.markOnline(deviceID)
	defer func() {
		iot.mu.Lock()
		if cur, ok := iot.wsConns[deviceID]; ok && cur == c {
			delete(iot.wsConns, deviceID)
		}
		iot.mu.Unlock()
		c.conn.Close()
	}()
	// writer pump
	go func() {
		ticker := time.NewTicker(25 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case b, ok := <-c.out:
				if !ok || c.closed.Load() {
					return
				}
				if conn.WriteText(b) != nil {
					c.closed.Store(true)
					conn.Close()
					return
				}
			case <-ticker.C:
				if c.closed.Load() {
					return
				}
				if conn.WritePing() != nil {
					c.closed.Store(true)
					conn.Close()
					return
				}
			}
		}
	}()
	// hello: resend pending commands so devices recover after reconnect
	pending, _, _ := iot.db.QueryMaps(`SELECT id, command, payload FROM _commands WHERE device_id = ? AND status = 'pending' ORDER BY created_at`, deviceID)
	for _, p := range pending {
		b, _ := json.Marshal(map[string]any{"type": "command", "id": p["id"], "command": p["command"], "payload": p["payload"]})
		select {
		case c.out <- b:
		default:
		}
		_, _ = iot.db.Exec(`UPDATE _commands SET status = 'sent', sent_at = ? WHERE id = ?`, nowISO(), p["id"])
	}
	for {
		conn.SetReadDeadline(time.Now().Add(90 * time.Second))
		_, data, err := conn.ReadMessage()
		if err != nil {
			return
		}
		var in map[string]any
		if json.Unmarshal(data, &in) != nil {
			continue
		}
		switch in["type"] {
		case "telemetry":
			if m, ok := in["data"].(map[string]any); ok {
				if iot.telemetry != nil {
					_ = iot.telemetry.Ingest(deviceID, m, "ws")
				}
			}
		case "heartbeat":
			iot.Heartbeat(deviceID)
			hb, _ := json.Marshal(map[string]any{"type": "heartbeat_ack", "ts": nowISO()})
			select {
			case c.out <- hb:
			default:
			}
		case "ack":
			id, _ := in["command_id"].(string)
			status, _ := in["status"].(string)
			if id != "" {
				_, _ = iot.AckCommand(id, ctx, status, in["response"], fmt.Sprintf("%v", in["message"]))
			}
		case "hello":
			hi, _ := json.Marshal(map[string]any{"type": "welcome", "device_id": deviceID, "server_time": nowISO()})
			select {
			case c.out <- hi:
			default:
			}
		}
	}
}

// Stats returns dashboard IoT metrics.
func (iot *IoTManager) Stats() map[string]any {
	total, online := int64(0), int64(0)
	_ = iot.db.DB().QueryRow(`SELECT COUNT(*), SUM(status = 'online') FROM _devices`).Scan(&total, &online)
	var readings24h int64
	_ = iot.db.DB().QueryRow(`SELECT COUNT(*) FROM _telemetry WHERE ts >= ?`,
		time.Now().UTC().Add(-24*time.Hour).Format(tsFormat)).Scan(&readings24h)
	var pendingCmds int64
	_ = iot.db.DB().QueryRow(`SELECT COUNT(*) FROM _commands WHERE status IN ('pending','sent')`).Scan(&pendingCmds)
	var alertsOpen int64
	_ = iot.db.DB().QueryRow(`SELECT COUNT(*) FROM _alerts WHERE acknowledged = 0`).Scan(&alertsOpen)
	iot.mu.Lock()
	liveWS := len(iot.wsConns)
	iot.mu.Unlock()
	return map[string]any{
		"devices": total, "online": online, "readings_24h": readings24h,
		"pending_commands": pendingCmds, "open_alerts": alertsOpen, "live_ws": liveWS,
	}
}

// ============================================================================
// TELEMETRY MANAGER — batched ingestion pipeline with a bounded queue,
// time-range queries, bucketed aggregation, retention and threshold alerts.
// ============================================================================

type telemRow struct {
	DeviceID string
	TS       string
	Data     string
	DataMap  map[string]any
}

type alertRule struct {
	ID        string
	DeviceID  string // "" = all devices
	Metric    string
	Operator  string
	Threshold float64
}

type TelemetryManager struct {
	db        *DatabaseManager
	cfg       *ConfigManager
	log       *LoggingManager
	realtime  *RealtimeManager
	events    *EventBus
	queue     chan telemRow
	stop      chan struct{}
	wg        sync.WaitGroup
	ingested  atomic.Int64
	dropped   atomic.Int64
	ruleCache atomic.Value // []alertRule + expiry
}

func NewTelemetryManager(db *DatabaseManager, cfg *ConfigManager, log *LoggingManager,
	rt *RealtimeManager, events *EventBus) *TelemetryManager {
	tm := &TelemetryManager{
		db: db, cfg: cfg, log: log, realtime: rt, events: events,
		queue: make(chan telemRow, maxTelemetryQueue),
		stop:  make(chan struct{}),
	}
	tm.Start()
	return tm
}

// Start launches the batch collector goroutine.
func (tm *TelemetryManager) Start() {
	tm.wg.Add(1)
	go tm.collectLoop()
}

func (tm *TelemetryManager) collectLoop() {
	defer tm.wg.Done()
	batch := make([]telemRow, 0, 256)
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	flush := func() {
		if len(batch) == 0 {
			return
		}
		tx, err := tm.db.DB().Begin()
		if err != nil {
			tm.dropped.Add(int64(len(batch)))
			batch = batch[:0]
			return
		}
		ok := true
		for _, r := range batch {
			if _, err := tx.Exec(`INSERT INTO _telemetry (device_id, ts, data) VALUES (?,?,?)`, r.DeviceID, r.TS, r.Data); err != nil {
				tx.Rollback()
				tm.log.Error("telemetry", "batch insert failed", map[string]any{"error": err.Error()})
				tm.dropped.Add(int64(len(batch)))
				ok = false
				break
			}
		}
		if ok {
			if err := tx.Commit(); err != nil {
				tm.dropped.Add(int64(len(batch)))
				ok = false
			} else {
				tm.ingested.Add(int64(len(batch)))
			}
		}
		// per-device status updates from this batch
		seen := map[string]bool{}
		for _, r := range batch {
			if !seen[r.DeviceID] {
				seen[r.DeviceID] = true
				if _, err := tm.db.Exec(`UPDATE _devices SET last_seen = ?, status = 'online' WHERE device_id = ?`, r.TS, r.DeviceID); err == nil {
					// rows-affected 0 if device was deleted; ignore
				}
			}
		}
		batch = batch[:0]
	}
	for {
		select {
		case r := <-tm.queue:
			batch = append(batch, r)
			if len(batch) >= 200 {
				flush()
			}
		case <-ticker.C:
			flush()
		case <-tm.stop:
			// drain remaining
			for {
				select {
				case r := <-tm.queue:
					batch = append(batch, r)
					if len(batch) >= 200 {
						flush()
					}
				default:
					flush()
					return
				}
			}
		}
	}
}

// Stop flushes and terminates the collector.
func (tm *TelemetryManager) Stop() {
	close(tm.stop)
	tm.wg.Wait()
}

// Ingest validates and queues a telemetry reading. Payload may contain any
// custom metrics; device_id/ts are injected server-side.
func (tm *TelemetryManager) Ingest(deviceID string, data map[string]any, source string) error {
	if len(data) == 0 {
		return errors.New("empty telemetry payload")
	}
	if len(data) > 128 {
		return errors.New("telemetry payloads are limited to 128 metrics")
	}
	row := telemRow{DeviceID: deviceID, TS: nowISO(), DataMap: map[string]any{}}
	for k, v := range data {
		if k == "device_id" || k == "ts" {
			continue
		}
		row.DataMap[k] = v
	}
	b, err := json.Marshal(row.DataMap)
	if err != nil {
		return err
	}
	row.Data = string(b)
	select {
	case tm.queue <- row:
	default:
		tm.dropped.Add(1)
		return errors.New("telemetry queue is full; reading dropped")
	}
	// realtime + alert evaluation happen immediately (DB write is batched)
	row.DataMap["device_id"] = deviceID
	row.DataMap["ts"] = row.TS
	tm.realtime.PublishTelemetry(deviceID, row.DataMap)
	tm.evaluateAlerts(deviceID, row.DataMap)
	return nil
}

// Query returns raw readings for a device within a time range.
func (tm *TelemetryManager) Query(deviceID, from, to string, limit, offset int, order string) ([]map[string]any, error) {
	where := "device_id = ?"
	args := []any{deviceID}
	if from != "" {
		where += " AND ts >= ?"
		args = append(args, from)
	}
	if to != "" {
		where += " AND ts <= ?"
		args = append(args, to)
	}
	dir := "DESC"
	if strings.EqualFold(order, "asc") {
		dir = "ASC"
	}
	ms, _, err := tm.db.QueryMaps(`SELECT id, device_id, ts, data FROM _telemetry WHERE `+where+`
		ORDER BY ts `+dir+` LIMIT ? OFFSET ?`, append(args, limit, offset)...)
	if err != nil {
		return nil, err
	}
	for _, m := range ms {
		var d map[string]any
		_ = json.Unmarshal([]byte(fmt.Sprintf("%v", m["data"])), &d)
		m["data"] = d
	}
	return ms, nil
}

var metricNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

// QueryAggregated returns bucketed aggregates (AVG) for the given metrics.
func (tm *TelemetryManager) QueryAggregated(deviceID, from, to string, interval string, metrics []string) ([]map[string]any, error) {
	secs := map[string]int64{"1m": 60, "5m": 300, "15m": 900, "1h": 3600, "6h": 21600, "1d": 86400}[interval]
	if secs == 0 {
		return nil, errors.New("interval must be one of 1m, 5m, 15m, 1h, 6h, 1d")
	}
	if len(metrics) == 0 || len(metrics) > 10 {
		return nil, errors.New("aggregation requires 1-10 metrics")
	}
	for _, m := range metrics {
		if !metricNameRe.MatchString(m) {
			return nil, fmt.Errorf("invalid metric name %q", m)
		}
	}
	where := "device_id = ?"
	args := []any{deviceID}
	if from != "" {
		where += " AND ts >= ?"
		args = append(args, from)
	}
	if to != "" {
		where += " AND ts <= ?"
		args = append(args, to)
	}
	selects := []string{fmt.Sprintf(`(CAST(strftime('%%s', ts) AS INTEGER) / %d) * %d AS bucket`, secs, secs)}
	for _, m := range metrics {
		selects = append(selects, fmt.Sprintf(`AVG(CAST(json_extract(data, '$.%s') AS REAL)) AS "%s"`, m, m))
	}
	ms, _, err := tm.db.QueryMaps(`SELECT `+strings.Join(selects, ", ")+` FROM _telemetry WHERE `+where+`
		GROUP BY bucket ORDER BY bucket ASC LIMIT 2000`, args...)
	if err != nil {
		return nil, err
	}
	for _, m := range ms {
		bucket := asInt64(m["bucket"])
		m["ts"] = time.Unix(bucket, 0).UTC().Format(tsFormat)
		delete(m, "bucket")
	}
	return ms, nil
}

// MetricKeys returns the metric names seen recently for a device.
func (tm *TelemetryManager) MetricKeys(deviceID string) ([]string, error) {
	ms, _, err := tm.db.QueryMaps(`SELECT data FROM _telemetry WHERE device_id = ? ORDER BY id DESC LIMIT 100`, deviceID)
	if err != nil {
		return nil, err
	}
	set := map[string]bool{}
	for _, m := range ms {
		var d map[string]any
		if json.Unmarshal([]byte(fmt.Sprintf("%v", m["data"])), &d) == nil {
			for k := range d {
				set[k] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out, nil
}

// ExportCSV streams readings (with flattened metrics) as CSV.
func (tm *TelemetryManager) ExportCSV(deviceID, from, to string, limit int) ([]byte, error) {
	if limit <= 0 || limit > 50000 {
		limit = 10000
	}
	rows, err := tm.Query(deviceID, from, to, limit, 0, "asc")
	if err != nil {
		return nil, err
	}
	cols := []string{"ts"}
	seen := map[string]bool{"ts": true, "device_id": true}
	var records []map[string]string
	for _, r := range rows {
		rec := map[string]string{"ts": fmt.Sprintf("%v", r["ts"])}
		if d, ok := r["data"].(map[string]any); ok {
			for k, v := range d {
				if !seen[k] {
					seen[k] = true
					cols = append(cols, k)
				}
				rec[k] = fmt.Sprintf("%v", v)
			}
		}
		records = append(records, rec)
	}
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.Write(cols)
	for _, rec := range records {
		row := make([]string, len(cols))
		for i, c := range cols {
			row[i] = rec[c]
		}
		_ = w.Write(row)
	}
	w.Flush()
	return buf.Bytes(), nil
}

// Retain deletes telemetry older than the configured retention days.
func (tm *TelemetryManager) Retain() (int64, error) {
	days := tm.cfg.Get().IoT.TelemetryRetentionDays
	if days <= 0 {
		return 0, nil
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -days).Format(tsFormat)
	res, err := tm.db.Exec(`DELETE FROM _telemetry WHERE ts < ?`, cutoff)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// loadRules fetches alert rules with a short cache.
func (tm *TelemetryManager) loadRules() []alertRule {
	if v := tm.ruleCache.Load(); v != nil {
		c := v.(struct {
			rules   []alertRule
			expires time.Time
		})
		if time.Now().Before(c.expires) {
			return c.rules
		}
	}
	ms, err := tm.db.Rows(`SELECT id, COALESCE(device_id,'') AS device_id, metric, operator, threshold
		FROM _alert_rules WHERE enabled = 1`)
	rules := []alertRule{}
	if err == nil {
		for _, m := range ms {
			rules = append(rules, alertRule{
				ID: fmt.Sprintf("%v", m["id"]), DeviceID: fmt.Sprintf("%v", m["device_id"]),
				Metric: fmt.Sprintf("%v", m["metric"]), Operator: fmt.Sprintf("%v", m["operator"]),
				Threshold: float64(asInt64(m["threshold"])),
			})
			// threshold stored REAL; asInt64 truncates — read properly:
			if f, ok := asFloat(m["threshold"]); ok {
				rules[len(rules)-1].Threshold = f
			}
		}
	}
	tm.ruleCache.Store(struct {
		rules   []alertRule
		expires time.Time
	}{rules, time.Now().Add(15 * time.Second)})
	return rules
}

func compareNumeric(v float64, op string, threshold float64) bool {
	switch op {
	case "gt":
		return v > threshold
	case "gte":
		return v >= threshold
	case "lt":
		return v < threshold
	case "lte":
		return v <= threshold
	case "eq":
		return v == threshold
	default:
		return false
	}
}

// evaluateAlerts checks a reading against all matching rules.
func (tm *TelemetryManager) evaluateAlerts(deviceID string, data map[string]any) {
	rules := tm.loadRules()
	for _, r := range rules {
		if r.DeviceID != "" && r.DeviceID != deviceID {
			continue
		}
		v, ok := asFloat(data[r.Metric])
		if !ok || !compareNumeric(v, r.Operator, r.Threshold) {
			continue
		}
		// de-duplicate: same rule+device within 5 minutes
		since := time.Now().UTC().Add(-5 * time.Minute).Format(tsFormat)
		var dup int
		_ = tm.db.DB().QueryRow(`SELECT COUNT(*) FROM _alerts WHERE rule_id = ? AND device_id = ? AND ts > ?`,
			r.ID, deviceID, since).Scan(&dup)
		if dup > 0 {
			continue
		}
		msg := fmt.Sprintf("%s %s %s %s %.2f (device %s)", r.Metric, r.Operator, fmt.Sprintf("%.2f", r.Threshold), "threshold", v, deviceID)
		_, _ = tm.db.Exec(`INSERT INTO _alerts (rule_id, device_id, metric, value, message, ts, acknowledged)
			VALUES (?,?,?,?,?,?,0)`, r.ID, deviceID, r.Metric, v, msg, nowISO())
		payload := map[string]any{"device_id": deviceID, "metric": r.Metric, "value": v,
			"operator": r.Operator, "threshold": r.Threshold, "rule_id": r.ID}
		tm.realtime.publish("telemetry:"+deviceID, "alert", payload)
		tm.events.Publish("iot.threshold_exceeded", payload)
		tm.log.Warn("telemetry", "threshold exceeded", payload)
	}
}

// Alerts list + ack, and rule CRUD (thin wrappers used by AdminStudio).
func (tm *TelemetryManager) ListAlerts(acknowledged string, limit, offset int) ([]map[string]any, int, error) {
	where := "1=1"
	args := []any{}
	if acknowledged == "true" || acknowledged == "false" {
		where = "acknowledged = ?"
		args = append(args, boolInt(acknowledged == "true"))
	}
	var total int
	if err := tm.db.DB().QueryRow(`SELECT COUNT(*) FROM _alerts WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	ms, _, err := tm.db.QueryMaps(`SELECT id, rule_id, device_id, metric, value, message, ts, acknowledged
		FROM _alerts WHERE `+where+` ORDER BY id DESC LIMIT ? OFFSET ?`, append(args, limit, offset)...)
	return ms, total, err
}

func (tm *TelemetryManager) AckAlert(id int64) error {
	_, err := tm.db.Exec(`UPDATE _alerts SET acknowledged = 1 WHERE id = ?`, id)
	return err
}

func (tm *TelemetryManager) ListRules() ([]map[string]any, error) {
	return tm.db.Rows(`SELECT id, name, COALESCE(device_id,'') AS device_id, metric, operator, threshold, enabled, created_at
		FROM _alert_rules ORDER BY name`)
}

func (tm *TelemetryManager) CreateRule(name, deviceID, metric, operator string, threshold float64, enabled bool) (map[string]any, error) {
	if !metricNameRe.MatchString(metric) {
		return nil, errors.New("invalid metric name")
	}
	if !inList([]string{"gt", "gte", "lt", "lte", "eq"}, operator) {
		return nil, errors.New("operator must be gt, gte, lt, lte or eq")
	}
	if deviceID != "" && !deviceIDRe.MatchString(deviceID) {
		return nil, errors.New("invalid device id")
	}
	id := newID("alr")
	var dev any
	if deviceID != "" {
		dev = deviceID
	}
	if _, err := tm.db.Exec(`INSERT INTO _alert_rules (id, name, device_id, metric, operator, threshold, enabled, created_at)
		VALUES (?,?,?,?,?,?,?,?)`, id, name, dev, metric, operator, threshold, boolInt(enabled), nowISO()); err != nil {
		return nil, err
	}
	tm.ruleCache.Store(struct {
		rules   []alertRule
		expires time.Time
	}{[]alertRule{}, time.Now()})
	return map[string]any{"id": id, "name": name, "device_id": deviceID, "metric": metric,
		"operator": operator, "threshold": threshold, "enabled": enabled}, nil
}

func (tm *TelemetryManager) DeleteRule(id string) error {
	_, err := tm.db.Exec(`DELETE FROM _alert_rules WHERE id = ?`, id)
	return err
}

// Stats returns ingestion counters.
func (tm *TelemetryManager) Stats() map[string]any {
	return map[string]any{
		"ingested": tm.ingested.Load(), "dropped": tm.dropped.Load(),
		"queue_depth": len(tm.queue),
	}
}

// ============================================================================
// MQTT — a built-in MQTT 3.1.1 broker (so OpenBase works without any external
// service) plus an external-broker client (Eclipse Paho) for integrating with
// existing infrastructure.
//
// Topic layout (prefix configurable, default "openbase"):
//
//	<prefix>/devices/{device_id}/telemetry   device → server (ingested)
//	<prefix>/devices/{device_id}/commands    server → device (remote commands)
//
// Broker authentication: MQTT username = device_id, password = device token.
// ============================================================================

// ---- minimal MQTT 3.1.1 wire protocol --------------------------------------

func mqttWriteVarint(buf *bytes.Buffer, n int) {
	for {
		b := byte(n % 128)
		n /= 128
		if n > 0 {
			b |= 0x80
		}
		buf.WriteByte(b)
		if n == 0 {
			return
		}
	}
}

func mqttReadVarint(r *bufio.Reader) (int, error) {
	multiplier, value := 1, 0
	for i := 0; i < 4; i++ {
		b, err := r.ReadByte()
		if err != nil {
			return 0, err
		}
		value += int(b&0x7f) * multiplier
		if b&0x80 == 0 {
			return value, nil
		}
		multiplier *= 128
	}
	return 0, errors.New("malformed MQTT remaining length")
}

func mqttReadString(r *bufio.Reader) (string, error) {
	var lh [2]byte
	if _, err := io.ReadFull(r, lh[:]); err != nil {
		return "", err
	}
	l := int(lh[0])<<8 | int(lh[1])
	b := make([]byte, l)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", err
	}
	return string(b), nil
}

func mqttAppendString(buf *bytes.Buffer, s string) {
	buf.WriteByte(byte(len(s) >> 8))
	buf.WriteByte(byte(len(s)))
	buf.WriteString(s)
}

// mqttConn is one connected broker client.
type mqttConn struct {
	conn     net.Conn
	br       *bufio.Reader
	wmu      sync.Mutex
	clientID string
	deviceID string // set when authenticated as a device
	subs     map[string]int
	closed   atomic.Bool
}

func (c *mqttConn) writePacket(b0 byte, body []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.closed.Load() {
		return errors.New("closed")
	}
	var out bytes.Buffer
	out.WriteByte(b0)
	mqttWriteVarint(&out, len(body))
	out.Write(body)
	c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err := c.conn.Write(out.Bytes())
	return err
}

// topicNode is one node of the subscription trie (supports + and # wildcards).
type topicNode struct {
	children   map[string]*topicNode
	subscribers map[*mqttConn]int
}

func newTopicNode() *topicNode { return &topicNode{children: map[string]*topicNode{}, subscribers: map[*mqttConn]int{}} }

func (n *topicNode) subscribe(filter string, c *mqttConn, qos int) {
	node := n
	for _, seg := range strings.Split(filter, "/") {
		if node.children[seg] == nil {
			node.children[seg] = newTopicNode()
		}
		node = node.children[seg]
	}
	node.subscribers[c] = qos
}

func (n *topicNode) unsubscribe(filter string, c *mqttConn) {
	node := n
	for _, seg := range strings.Split(filter, "/") {
		if node.children[seg] == nil {
			return
		}
		node = node.children[seg]
	}
	delete(node.subscribers, c)
}

func (n *topicNode) removeAll(c *mqttConn) {
	var walk func(node *topicNode)
	walk = func(node *topicNode) {
		delete(node.subscribers, c)
		for _, ch := range node.children {
			walk(ch)
		}
	}
	walk(n)
}

func (n *topicNode) match(segs []string, out map[*mqttConn]int) {
	if child, ok := n.children["#"]; ok {
		for c, qos := range child.subscribers {
			if qos > out[c] {
				out[c] = qos
			}
		}
	}
	if len(segs) == 0 {
		for c, qos := range n.subscribers {
			if qos > out[c] {
				out[c] = qos
			}
		}
		return
	}
	if child, ok := n.children[segs[0]]; ok {
		child.match(segs[1:], out)
	}
	if child, ok := n.children["+"]; ok {
		child.match(segs[1:], out)
	}
}

// MQTTBroker is the built-in broker.
type MQTTBroker struct {
	prefix     string
	ln         net.Listener
	auth       func(username, password string) (deviceID string, ok bool)
	onTelemetry func(deviceID string, payload []byte)

	mu         sync.Mutex
	conns      map[*mqttConn]struct{}
	trie       *topicNode
	pktID      atomic.Int32

	messagesIn   atomic.Int64
	messagesOut  atomic.Int64
	connections  atomic.Int64
	totalConns   atomic.Int64
	closed       atomic.Bool
}

func NewMQTTBroker(prefix string, auth func(string, string) (string, bool),
	onTelemetry func(string, []byte)) *MQTTBroker {
	return &MQTTBroker{
		prefix: prefix, auth: auth, onTelemetry: onTelemetry,
		conns: map[*mqttConn]struct{}{}, trie: newTopicNode(),
	}
}

// Listen starts accepting connections on addr.
func (b *MQTTBroker) Listen(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	b.ln = ln
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				if b.closed.Load() {
					return
				}
				continue
			}
			go b.serve(conn)
		}
	}()
	return nil
}

func (b *MQTTBroker) Addr() string {
	if b.ln == nil {
		return ""
	}
	return b.ln.Addr().String()
}

func (b *MQTTBroker) Close() {
	b.closed.Store(true)
	if b.ln != nil {
		b.ln.Close()
	}
	b.mu.Lock()
	for c := range b.conns {
		c.closed.Store(true)
		c.conn.Close()
	}
	b.conns = map[*mqttConn]struct{}{}
	b.mu.Unlock()
}

func (b *MQTTBroker) serve(conn net.Conn) {
	c := &mqttConn{conn: conn, br: bufio.NewReader(conn), subs: map[string]int{}}
	defer func() {
		c.closed.Store(true)
		conn.Close()
		b.mu.Lock()
		delete(b.conns, c)
		b.trie.removeAll(c)
		b.mu.Unlock()
	}()
	authenticated := false
	keepalive := 90 * time.Second
	for {
		conn.SetReadDeadline(time.Now().Add(keepalive*3 + time.Second))
		b0, err := c.br.ReadByte()
		if err != nil {
			return
		}
		pktType := int(b0 >> 4)
		flags := b0 & 0x0f
		length, err := mqttReadVarint(c.br)
		if err != nil {
			return
		}
		if length > 8<<20 {
			return
		}
		body := make([]byte, length)
		if _, err := io.ReadFull(c.br, body); err != nil {
			return
		}
		switch pktType {
		case 1: // CONNECT
			if authenticated {
				return
			}
			br := bufio.NewReader(bytes.NewReader(body))
			protoName, err := mqttReadString(br)
			if err != nil {
				return
			}
			level, err := br.ReadByte()
			if err != nil {
				return
			}
			connectFlags, err := br.ReadByte()
			if err != nil {
				return
			}
			var ka [2]byte
			if _, err := io.ReadFull(br, ka[:]); err != nil {
				return
			}
			keepalive = time.Duration(int(ka[0])<<8|int(ka[1])) * time.Second
			if keepalive == 0 {
				keepalive = 90 * time.Second
			}
			clientID, err := mqttReadString(br)
			if err != nil || clientID == "" {
				clientID = "anon-" + randomHex(6)
			}
			if connectFlags&0x04 != 0 { // will flag
				if _, err := mqttReadString(br); err != nil { // will topic
					return
				}
				var wl [2]byte
				if _, err := io.ReadFull(br, wl[:]); err != nil {
					return
				}
				willLen := int(wl[0])<<8 | int(wl[1])
				if willLen > 0 {
					if _, err := br.Discard(willLen); err != nil {
						return
					}
				}
			}
			username, password := "", ""
			if connectFlags&0x80 != 0 {
				username, _ = mqttReadString(br)
			}
			if connectFlags&0x40 != 0 {
				password, _ = mqttReadString(br)
			}
			_ = protoName
			rc := byte(0)
			if b.auth != nil {
				deviceID, ok := b.auth(username, password)
				if !ok {
					rc = 5 // not authorized
				} else {
					c.deviceID = deviceID
				}
			}
			if rc != 0 || (level != 4 && level != 3) {
				var resp bytes.Buffer
				resp.WriteByte(0) // session present
				resp.WriteByte(rc)
				_ = c.writePacket(0x20, resp.Bytes())
				return
			}
			authenticated = true
			c.clientID = clientID
			var resp bytes.Buffer
			resp.WriteByte(0)
			resp.WriteByte(0)
			if err := c.writePacket(0x20, resp.Bytes()); err != nil {
				return
			}
			// duplicate client id: kick the old connection
			b.mu.Lock()
			for other := range b.conns {
				if other != c && other.clientID == clientID {
					other.closed.Store(true)
					other.conn.Close()
					delete(b.conns, other)
					b.trie.removeAll(other)
				}
			}
			b.conns[c] = struct{}{}
			b.mu.Unlock()
			b.connections.Add(1)
			b.totalConns.Add(1)
		case 8: // SUBSCRIBE
			if !authenticated || flags != 0x2 {
				return
			}
			br := bufio.NewReader(bytes.NewReader(body))
			var pktID [2]byte
			if _, err := io.ReadFull(br, pktID[:]); err != nil {
				return
			}
			granted := []byte{}
			for {
				filter, err := mqttReadString(br)
				if err != nil {
					break
				}
				qos, err := br.ReadByte()
				if err != nil {
					break
				}
				gq := int(qos)
				if gq > 1 {
					gq = 1
				}
				b.mu.Lock()
				b.trie.subscribe(filter, c, gq)
				c.subs[filter] = gq
				b.mu.Unlock()
				granted = append(granted, byte(gq))
			}
			var resp bytes.Buffer
			resp.Write(pktID[:])
			resp.Write(granted)
			if err := c.writePacket(0x90, resp.Bytes()); err != nil {
				return
			}
		case 10: // UNSUBSCRIBE
			if !authenticated || flags != 0x2 {
				return
			}
			br := bufio.NewReader(bytes.NewReader(body))
			var pktID [2]byte
			if _, err := io.ReadFull(br, pktID[:]); err != nil {
				return
			}
			for {
				filter, err := mqttReadString(br)
				if err != nil {
					break
				}
				b.mu.Lock()
				b.trie.unsubscribe(filter, c)
				delete(c.subs, filter)
				b.mu.Unlock()
			}
			if err := c.writePacket(0xb0, pktID[:]); err != nil {
				return
			}
		case 3: // PUBLISH
			if !authenticated {
				return
			}
			qos := int(flags>>1) & 0x3
			br := bufio.NewReader(bytes.NewReader(body))
			topic, err := mqttReadString(br)
			if err != nil {
				return
			}
			var pktID [2]byte
			if qos > 0 {
				if _, err := io.ReadFull(br, pktID[:]); err != nil {
					return
				}
			}
			payload := make([]byte, 0)
			rest, _ := io.ReadAll(br)
			payload = append(payload, rest...)
			b.messagesIn.Add(1)
			if qos > 0 {
				_ = c.writePacket(0x40, pktID[:]) // PUBACK
			}
			// bridge telemetry topics into the ingestion pipeline
			if strings.HasPrefix(topic, b.prefix+"/devices/") && strings.HasSuffix(topic, "/telemetry") {
				dev := strings.TrimSuffix(strings.TrimPrefix(topic, b.prefix+"/devices/"), "/telemetry")
				if deviceIDRe.MatchString(dev) && c.deviceID == dev && b.onTelemetry != nil {
					b.onTelemetry(dev, payload)
				}
			}
			// route to subscribers
			b.route(topic, payload, qos)
		case 4: // PUBACK (for QoS1 we sent) — nothing tracked
		case 12: // PINGREQ
			if err := c.writePacket(0xd0, nil); err != nil {
				return
			}
		case 14: // DISCONNECT
			return
		default:
			return
		}
	}
}

// route delivers a publish to every matching subscriber.
func (b *MQTTBroker) route(topic string, payload []byte, qos int) {
	b.mu.Lock()
	matches := map[*mqttConn]int{}
	b.trie.match(strings.Split(topic, "/"), matches)
	b.mu.Unlock()
	if len(matches) == 0 {
		return
	}
	for sub, subQos := range matches {
		effective := qos
		if subQos < effective {
			effective = subQos
		}
		var body bytes.Buffer
		mqttAppendString(&body, topic)
		var pktID [2]byte
		if effective > 0 {
			id := uint16(b.pktID.Add(1))
			pktID[0] = byte(id >> 8)
			pktID[1] = byte(id)
			body.Write(pktID[:])
		}
		body.Write(payload)
		if err := sub.writePacket(byte(0x30|effective<<1), body.Bytes()); err == nil {
			b.messagesOut.Add(1)
		} else {
			sub.closed.Store(true)
			sub.conn.Close()
		}
	}
}

// Publish sends a message from the server to subscribers of topic.
func (b *MQTTBroker) Publish(topic string, payload []byte, qos int) {
	b.messagesIn.Add(1)
	b.route(topic, payload, qos)
}

func (b *MQTTBroker) Stats() map[string]any {
	b.mu.Lock()
	conns := len(b.conns)
	b.mu.Unlock()
	return map[string]any{
		"running": !b.closed.Load() && b.ln != nil,
		"addr":    b.Addr(),
		"live_connections": conns,
		"total_connections": b.totalConns.Load(),
		"messages_in":  b.messagesIn.Load(),
		"messages_out": b.messagesOut.Load(),
	}
}

// ---- MQTT manager ------------------------------------------------------------

type MQTTManager struct {
	cfg       *ConfigManager
	iot       *IoTManager
	telemetry *TelemetryManager
	log       *LoggingManager

	mu      sync.Mutex
	running bool
	mode    string
	broker  *MQTTBroker
	client  mqtt.Client
	clientID string
}

func NewMQTTManager(cfg *ConfigManager, iot *IoTManager, tm *TelemetryManager, log *LoggingManager) *MQTTManager {
	return &MQTTManager{cfg: cfg, iot: iot, telemetry: tm, log: log, clientID: "openbase-" + randomHex(4)}
}

// deviceAuth authenticates MQTT credentials against registered devices.
func (m *MQTTManager) deviceAuth(username, password string) (string, bool) {
	ctx := m.iot.ValidateToken(password)
	if ctx == nil || ctx.DeviceID != username {
		return "", false
	}
	return ctx.DeviceID, true
}

func (m *MQTTManager) onTelemetry(deviceID string, payload []byte) {
	var data map[string]any
	if err := json.Unmarshal(payload, &data); err != nil {
		m.log.Warn("mqtt", "invalid telemetry payload", map[string]any{"device_id": deviceID})
		return
	}
	if err := m.telemetry.Ingest(deviceID, data, "mqtt"); err != nil {
		m.log.Warn("mqtt", "telemetry rejected", map[string]any{"device_id": deviceID, "error": err.Error()})
	}
}

// Start brings MQTT up according to configuration. Safe to call twice.
func (m *MQTTManager) Start() error {
	c := m.cfg.Get()
	m.mu.Lock()
	if m.running {
		m.mu.Unlock()
		return nil
	}
	m.mu.Unlock()
	if !c.MQTT.Enabled {
		m.mode = "disabled"
		return nil
	}
	m.mode = c.MQTT.Mode
	switch c.MQTT.Mode {
	case "builtin":
		broker := NewMQTTBroker(c.MQTT.Prefix, m.deviceAuth, m.onTelemetry)
		if err := broker.Listen(fmt.Sprintf("%s:%d", c.MQTT.Host, c.MQTT.Port)); err != nil {
			return fmt.Errorf("built-in MQTT broker: %w", err)
		}
		m.mu.Lock()
		m.broker = broker
		m.running = true
		m.mu.Unlock()
		m.log.Info("mqtt", "built-in broker listening", map[string]any{"addr": broker.Addr(), "prefix": c.MQTT.Prefix})
	case "external":
		if c.MQTT.URL == "" {
			return errors.New("mqtt.mode=external requires mqtt.url")
		}
		opts := mqtt.NewClientOptions().
			AddBroker(c.MQTT.URL).
			SetClientID(m.clientID).
			SetKeepAlive(time.Duration(c.MQTT.KeepAliveSec) * time.Second).
			SetAutoReconnect(true).
			SetConnectRetry(true).
			SetConnectTimeout(5 * time.Second)
		if c.MQTT.Username != "" {
			opts.SetUsername(c.MQTT.Username)
			opts.SetPassword(c.MQTT.Password)
		}
		prefix := c.MQTT.Prefix
		opts.OnConnect = func(cl mqtt.Client) {
			topic := prefix + "/devices/+/telemetry"
			if token := cl.Subscribe(topic, 1, func(_ mqtt.Client, msg mqtt.Message) {
				dev := strings.TrimSuffix(strings.TrimPrefix(msg.Topic(), prefix+"/devices/"), "/telemetry")
				if deviceIDRe.MatchString(dev) {
					m.onTelemetry(dev, msg.Payload())
				}
			}); token.WaitTimeout(5*time.Second) && token.Error() != nil {
				m.log.Error("mqtt", "subscribe failed", map[string]any{"error": token.Error().Error()})
			} else {
				m.log.Info("mqtt", "connected to external broker", map[string]any{"url": c.MQTT.URL, "subscribed": topic})
			}
		}
		client := mqtt.NewClient(opts)
		token := client.Connect()
		if !token.WaitTimeout(6*time.Second) || token.Error() != nil {
			return fmt.Errorf("external MQTT broker connect failed: %v", token.Error())
		}
		m.mu.Lock()
		m.client = client
		m.running = true
		m.mu.Unlock()
	default:
		return fmt.Errorf("unknown mqtt mode %q (builtin|external)", c.MQTT.Mode)
	}
	return nil
}

// Stop shuts MQTT down completely.
func (m *MQTTManager) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.broker != nil {
		m.broker.Close()
		m.broker = nil
	}
	if m.client != nil {
		m.client.Disconnect(250)
		m.client = nil
	}
	m.running = false
}

// Restart re-reads configuration (used by the settings page).
func (m *MQTTManager) Restart() error {
	m.Stop()
	return m.Start()
}

// PublishCommand implements mqttPublisher for command delivery.
func (m *MQTTManager) PublishCommand(deviceID string, payload []byte) bool {
	m.mu.Lock()
	running := m.running
	broker := m.broker
	client := m.client
	m.mu.Unlock()
	if !running {
		return false
	}
	c := m.cfg.Get()
	topic := c.MQTT.Prefix + "/devices/" + deviceID + "/commands"
	if c.MQTT.Mode == "builtin" && broker != nil {
		broker.Publish(topic, payload, 1)
		return true
	}
	if client != nil {
		if token := client.Publish(topic, 1, false, payload); token.WaitTimeout(5*time.Second) {
			return token.Error() == nil
		}
	}
	return false
}

// Status reports MQTT state for the dashboard.
func (m *MQTTManager) Status() map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.cfg.Get()
	out := map[string]any{
		"enabled": c.MQTT.Enabled,
		"mode":    c.MQTT.Mode,
		"prefix":  c.MQTT.Prefix,
		"running": m.running,
	}
	switch c.MQTT.Mode {
	case "builtin":
		if m.broker != nil {
			for k, v := range m.broker.Stats() {
				out[k] = v
			}
		}
	case "external":
		out["url"] = c.MQTT.URL
		out["client_id"] = m.clientID
		if m.client != nil {
			out["connected"] = m.client.IsConnectionOpen()
		} else {
			out["connected"] = false
		}
	}
	return out
}

// ExternalReady checks that an external broker is reachable (settings test).
func (m *MQTTManager) ExternalReady() bool {
	m.mu.Lock()
	client := m.client
	m.mu.Unlock()
	return client != nil && client.IsConnectionOpen()
}

// ============================================================================
// API MANAGER — auto-generated REST endpoints for every table, token-bucket
// rate limiting, and OpenAPI 3.0 specification generation.
// ============================================================================

// rlBucket is one token bucket.
type rlBucket struct {
	tokens float64
	last   time.Time
}

// rateLimiter is a bounded in-memory token bucket store.
type rateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*rlBucket
}

func newRateLimiter() *rateLimiter { return &rateLimiter{buckets: map[string]*rlBucket{}} }

func (l *rateLimiter) Allow(key string, rps float64, burst int) bool {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[key]
	if !ok {
		if len(l.buckets) > 50000 { // bound memory
			for k := range l.buckets {
				delete(l.buckets, k)
				break
			}
		}
		b = &rlBucket{tokens: float64(burst), last: now}
		l.buckets[key] = b
	}
	elapsed := now.Sub(b.last).Seconds()
	b.last = now
	b.tokens += elapsed * rps
	if b.tokens > float64(burst) {
		b.tokens = float64(burst)
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (l *rateLimiter) Cleanup() {
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff := time.Now().Add(-10 * time.Minute)
	for k, b := range l.buckets {
		if b.last.Before(cutoff) {
			delete(l.buckets, k)
		}
	}
}

type APIManager struct {
	db       *DatabaseManager
	schema   *SchemaManager
	perms    *PermissionManager
	log      *LoggingManager
	realtime *RealtimeManager
	events   *EventBus
	limiter  *rateLimiter
	cfg      *ConfigManager
}

func NewAPIManager(db *DatabaseManager, schema *SchemaManager, perms *PermissionManager,
	log *LoggingManager, rt *RealtimeManager, events *EventBus, cfg *ConfigManager) *APIManager {
	return &APIManager{db: db, schema: schema, perms: perms, log: log, realtime: rt,
		events: events, limiter: newRateLimiter(), cfg: cfg}
}

func (api *APIManager) RateLimit(r *http.Request, class string) bool {
	c := api.cfg.Get()
	rps := float64(c.API.RateLimitRPS)
	burst := c.API.RateLimitBurst
	if class == "auth" { // stricter for credential endpoints
		rps = 5
		burst = 15
	}
	return api.limiter.Allow(r.RemoteAddr+"|"+class, rps, burst)
}

func (api *APIManager) Cleanup() { api.limiter.Cleanup() }

// pkColumn returns the primary key column of a table (falls back to "id").
func pkColumn(info *TableInfo) (string, error) {
	for _, c := range info.Columns {
		if c.PK {
			return c.Name, nil
		}
	}
	for _, c := range info.Columns {
		if c.Name == "id" {
			return "id", nil
		}
	}
	return "", errors.New("table has no primary key or id column")
}

var queryOps = map[string]string{"eq": "=", "neq": "<>", "gt": ">", "gte": ">=", "lt": "<", "lte": "<="}

// queryBuilder compiles filter/sort/pagination params into SQL.
type queryBuilder struct {
	Table  string
	Info   *TableInfo
	Q      url.Values
	Where  []string
	Args   []any
	Order  string
	Limit  int
	Offset int
}

func newQueryBuilder(table string, info *TableInfo, q url.Values) (*queryBuilder, error) {
	qb := &queryBuilder{Table: table, Info: info, Q: q, Limit: defaultPageSize, Offset: 0}
	for k, vals := range q {
		if inList([]string{"select", "order", "limit", "offset", "count", "format", "apikey", "token"}, k) {
			continue
		}
		if !validIdent(k) {
			return nil, fmt.Errorf("invalid filter column %q", k)
		}
		if _, ok := qb.colMap()[k]; !ok {
			return nil, fmt.Errorf("unknown column %q for table %q", k, table)
		}
		for _, v := range vals {
			op, val := "eq", v
			if i := strings.Index(v, "."); i > 0 {
				candidate := v[:i]
				if _, ok := queryOps[candidate]; ok || candidate == "like" || candidate == "ilike" || candidate == "in" || candidate == "is" {
					op = candidate
					val = v[i+1:]
				}
			}
			switch op {
			case "like":
				qb.Where = append(qb.Where, quoteIdent(k)+" LIKE ?")
				qb.Args = append(qb.Args, val)
			case "ilike":
				qb.Where = append(qb.Where, "CAST("+quoteIdent(k)+" AS TEXT) LIKE ? ESCAPE '\\'")
				qb.Args = append(qb.Args, strings.ReplaceAll(val, "%", "%"))
			case "in":
				list := strings.Split(val, ",")
				ph := strings.TrimSuffix(strings.Repeat("?,", len(list)), ",")
				qb.Where = append(qb.Where, quoteIdent(k)+" IN ("+ph+")")
				for _, e := range list {
					qb.Args = append(qb.Args, e)
				}
			case "is":
				if strings.EqualFold(val, "null") {
					qb.Where = append(qb.Where, quoteIdent(k)+" IS NULL")
				} else if strings.EqualFold(val, "not.null") {
					qb.Where = append(qb.Where, quoteIdent(k)+" IS NOT NULL")
				} else if strings.EqualFold(val, "true") {
					qb.Where = append(qb.Where, quoteIdent(k)+" = 1")
				} else if strings.EqualFold(val, "false") {
					qb.Where = append(qb.Where, quoteIdent(k)+" = 0")
				} else {
					return nil, fmt.Errorf("is.%s not supported (use null, not.null, true, false)", val)
				}
			default:
				sqlOp, ok := queryOps[op]
				if !ok {
					// plain value means equality
					sqlOp, val = "=", v
				}
				qb.Where = append(qb.Where, quoteIdent(k)+" "+sqlOp+" ?")
				qb.Args = append(qb.Args, coerceFilterValue(qb.colMap()[k], val))
			}
		}
	}
	if o := q.Get("order"); o != "" {
		parts := []string{}
		for _, seg := range strings.Split(o, ",") {
			seg = strings.TrimSpace(seg)
			dir := "ASC"
			if i := strings.Index(seg, "."); i > 0 {
				if strings.EqualFold(seg[i+1:], "desc") {
					dir = "DESC"
				}
				seg = seg[:i]
			}
			if _, ok := qb.colMap()[seg]; !ok {
				return nil, fmt.Errorf("unknown order column %q", seg)
			}
			parts = append(parts, quoteIdent(seg)+" "+dir)
		}
		qb.Order = "ORDER BY " + strings.Join(parts, ", ")
	}
	qb.Limit = int(clamp(int64(atoiDefault(q.Get("limit"), defaultPageSize)), 1, maxPageSize))
	qb.Offset = int(clamp(int64(atoiDefault(q.Get("offset"), 0)), 0, 1<<30))
	return qb, nil
}

func (qb *queryBuilder) colMap() map[string]ColumnInfo {
	m := map[string]ColumnInfo{}
	for _, c := range qb.Info.Columns {
		m[c.Name] = c
	}
	return m
}

func coerceFilterValue(c ColumnInfo, val string) any {
	switch affinityOf(c.Type) {
	case "INTEGER":
		if n, err := strconv.ParseInt(val, 10, 64); err == nil {
			return n
		}
		return val
	case "REAL":
		if f, err := strconv.ParseFloat(val, 64); err == nil {
			return f
		}
		return val
	default:
		return val
	}
}

// selectClause builds the SELECT column list from ?select=
func (qb *queryBuilder) selectClause() string {
	cols := qb.Q.Get("select")
	if cols == "" || cols == "*" {
		return "*"
	}
	parts := []string{}
	for _, c := range strings.Split(cols, ",") {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if _, ok := qb.colMap()[c]; !ok {
			return "*"
		}
		parts = append(parts, quoteIdent(c))
	}
	if len(parts) == 0 {
		return "*"
	}
	return strings.Join(parts, ",")
}

// apiTableLoad validates a table for data-API access and returns its info.
func (api *APIManager) apiTableLoad(table string) (*TableInfo, error) {
	if !validIdent(table) {
		return nil, errors.New("invalid table name")
	}
	if isInternalTable(table) {
		return nil, errors.New("table not found")
	}
	info, err := api.db.TableIntrospect(table)
	if err != nil {
		return nil, errors.New("table not found")
	}
	if !api.schema.RESTEnabled(table) {
		return nil, errors.New("REST API disabled for this table")
	}
	return info, nil
}

// HandleList is GET /api/data/{table}.
func (api *APIManager) HandleList(w http.ResponseWriter, r *http.Request, ctx *AuthContext, table string) {
	info, err := api.apiTableLoad(table)
	if err != nil {
		errNotFound(w, "table")
		return
	}
	decision := api.perms.Evaluate(ctx, table, "read")
	if !decision.Allowed {
		errForbidden(w, "")
		return
	}
	qb, err := newQueryBuilder(table, info, r.URL.Query())
	if err != nil {
		errBadRequest(w, err.Error())
		return
	}
	if len(decision.Conditions) > 0 {
		frag, args := ConditionsToSQL(decision.Conditions, ctx)
		qb.Where = append(qb.Where, frag)
		qb.Args = append(qb.Args, args...)
	}
	where := ""
	if len(qb.Where) > 0 {
		where = " WHERE " + strings.Join(qb.Where, " AND ")
	}
	total := int64(-1)
	if r.URL.Query().Get("count") == "exact" {
		_ = api.db.DB().QueryRow("SELECT COUNT(*) FROM "+quoteIdent(table)+where, qb.Args...).Scan(&total)
	}
	rows, _, err := api.db.QueryMaps("SELECT "+qb.selectClause()+" FROM "+quoteIdent(table)+where+" "+qb.Order+" LIMIT ? OFFSET ?",
		append(qb.Args, qb.Limit, qb.Offset)...)
	if err != nil {
		errBadRequest(w, err.Error())
		return
	}
	resp := map[string]any{"records": rows}
	if total >= 0 {
		resp["total"] = total
	}
	writeJSON(w, 200, resp)
}

// HandleGet is GET /api/data/{table}/{id}.
func (api *APIManager) HandleGet(w http.ResponseWriter, r *http.Request, ctx *AuthContext, table, id string) {
	info, err := api.apiTableLoad(table)
	if err != nil {
		errNotFound(w, "table")
		return
	}
	decision := api.perms.Evaluate(ctx, table, "read")
	if !decision.Allowed {
		errForbidden(w, "")
		return
	}
	pk, err := pkColumn(info)
	if err != nil {
		errBadRequest(w, err.Error())
		return
	}
	cond := quoteIdent(pk) + " = ?"
	args := []any{coerceFilterValue(infoCol(info, pk), id)}
	if len(decision.Conditions) > 0 {
		frag, cargs := ConditionsToSQL(decision.Conditions, ctx)
		cond += " AND " + frag
		args = append(args, cargs...)
	}
	row, err := api.db.QueryMap("SELECT * FROM "+quoteIdent(table)+" WHERE "+cond+" LIMIT 1", args...)
	if err != nil {
		errNotFound(w, "record")
		return
	}
	writeJSON(w, 200, row)
}

func infoCol(info *TableInfo, name string) ColumnInfo {
	for _, c := range info.Columns {
		if c.Name == name {
			return c
		}
	}
	return ColumnInfo{Name: name, Type: "TEXT"}
}

// HandleCreate is POST /api/data/{table}.
func (api *APIManager) HandleCreate(w http.ResponseWriter, r *http.Request, ctx *AuthContext, table string) {
	if _, err := api.apiTableLoad(table); err != nil {
		errNotFound(w, "table")
		return
	}
	decision := api.perms.Evaluate(ctx, table, "create")
	if !decision.Allowed {
		errForbidden(w, "")
		return
	}
	var body map[string]any
	if err := readJSON(w, r, &body); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	if !CheckRowAccess(decision, ctx, body) {
		errForbidden(w, "record does not satisfy the create policy")
		return
	}
	rv, err := api.schema.ValidateRecord(table, body, false)
	if err != nil {
		errBadRequest(w, err.Error())
		return
	}
	if len(rv.Columns) == 0 {
		errBadRequest(w, "empty record")
		return
	}
	cols := make([]string, len(rv.Columns))
	ph := make([]string, len(rv.Columns))
	for i, c := range rv.Columns {
		cols[i] = quoteIdent(c)
		ph[i] = "?"
	}
	_, err = api.db.Exec("INSERT INTO "+quoteIdent(table)+" ("+strings.Join(cols, ",")+") VALUES ("+strings.Join(ph, ",")+")", rv.Values...)
	if err != nil {
		errBadRequest(w, translateSQLError(err))
		return
	}
	record := map[string]any{}
	for i, c := range rv.Columns {
		record[c] = normalizeDBValue(rv.Values[i])
	}
	api.afterChange(table, "insert", record)
	writeJSON(w, 201, record)
}

// HandleUpdate is PATCH /api/data/{table}/{id}.
func (api *APIManager) HandleUpdate(w http.ResponseWriter, r *http.Request, ctx *AuthContext, table, id string) {
	info, err := api.apiTableLoad(table)
	if err != nil {
		errNotFound(w, "table")
		return
	}
	decision := api.perms.Evaluate(ctx, table, "update")
	if !decision.Allowed {
		errForbidden(w, "")
		return
	}
	pk, err := pkColumn(info)
	if err != nil {
		errBadRequest(w, err.Error())
		return
	}
	// fetch the current row under policy conditions
	curCond := quoteIdent(pk) + " = ?"
	curArgs := []any{coerceFilterValue(infoCol(info, pk), id)}
	if len(decision.Conditions) > 0 {
		frag, cargs := ConditionsToSQL(decision.Conditions, ctx)
		curCond += " AND " + frag
		curArgs = append(curArgs, cargs...)
	}
	current, err := api.db.QueryMap("SELECT * FROM "+quoteIdent(table)+" WHERE "+curCond+" LIMIT 1", curArgs...)
	if err != nil {
		errNotFound(w, "record")
		return
	}
	var body map[string]any
	if err := readJSON(w, r, &body); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	rv, err := api.schema.ValidateRecord(table, body, true)
	if err != nil {
		errBadRequest(w, err.Error())
		return
	}
	if len(rv.Columns) == 0 {
		errBadRequest(w, "empty update")
		return
	}
	// the merged record must still satisfy the policy
	merged := map[string]any{}
	for k, v := range current {
		merged[k] = v
	}
	for i, c := range rv.Columns {
		merged[c] = normalizeDBValue(rv.Values[i])
	}
	if !CheckRowAccess(decision, ctx, merged) {
		errForbidden(w, "update violates the row policy")
		return
	}
	sets := make([]string, len(rv.Columns))
	for i, c := range rv.Columns {
		sets[i] = quoteIdent(c) + " = ?"
	}
	args := append(rv.Values, curArgs...)
	_, err = api.db.Exec("UPDATE "+quoteIdent(table)+" SET "+strings.Join(sets, ",")+" WHERE "+curCond, args...)
	if err != nil {
		errBadRequest(w, translateSQLError(err))
		return
	}
	api.afterChange(table, "update", merged)
	writeJSON(w, 200, merged)
}

// HandleDelete is DELETE /api/data/{table}/{id}.
func (api *APIManager) HandleDelete(w http.ResponseWriter, r *http.Request, ctx *AuthContext, table, id string) {
	info, err := api.apiTableLoad(table)
	if err != nil {
		errNotFound(w, "table")
		return
	}
	decision := api.perms.Evaluate(ctx, table, "delete")
	if !decision.Allowed {
		errForbidden(w, "")
		return
	}
	pk, err := pkColumn(info)
	if err != nil {
		errBadRequest(w, err.Error())
		return
	}
	cond := quoteIdent(pk) + " = ?"
	args := []any{coerceFilterValue(infoCol(info, pk), id)}
	if len(decision.Conditions) > 0 {
		frag, cargs := ConditionsToSQL(decision.Conditions, ctx)
		cond += " AND " + frag
		args = append(args, cargs...)
	}
	current, err := api.db.QueryMap("SELECT * FROM "+quoteIdent(table)+" WHERE "+cond+" LIMIT 1", args...)
	if err != nil {
		errNotFound(w, "record")
		return
	}
	if _, err := api.db.Exec("DELETE FROM "+quoteIdent(table)+" WHERE "+cond, args...); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	api.afterChange(table, "delete", current)
	writeJSON(w, 200, map[string]any{"deleted": true, "record": current})
}

// afterChange broadcasts realtime events and emits webhooks.
func (api *APIManager) afterChange(table, action string, record map[string]any) {
	api.realtime.PublishTable(table, action, record)
	api.events.Publish("record."+action+"ed", map[string]any{"table": table, "record": record})
}

// translateSQLError maps driver errors to friendly messages.
func translateSQLError(err error) string {
	s := err.Error()
	switch {
	case strings.Contains(s, "UNIQUE"):
		return "a record with the same unique value already exists"
	case strings.Contains(s, "NOT NULL"):
		return "a required field is missing"
	case strings.Contains(s, "FOREIGN KEY"):
		return "the referenced record does not exist"
	default:
		return s
	}
}

// ---- OpenAPI -----------------------------------------------------------------

// OpenAPISpec builds the OpenAPI 3.0 document for the public API surface.
func (api *APIManager) OpenAPISpec(baseURL string) map[string]any {
	tables, _ := api.schema.PublicTables()
	sort.Strings(tables)
	paths := map[string]any{}
	jsonBody := func(desc string) map[string]any {
		return map[string]any{
			"required": true,
			"content":  map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object"}}},
			"description": desc,
		}
	}
	jsonResponse := func(desc string) map[string]any {
		return map[string]any{
			"description": desc,
			"content":     map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object"}}},
		}
	}
	for _, t := range tables {
		base := "/api/data/" + t
		params := []any{
			map[string]any{"name": "select", "in": "query", "schema": map[string]any{"type": "string"},
				"description": "Comma-separated columns to return"},
			map[string]any{"name": "limit", "in": "query", "schema": map[string]any{"type": "integer", "default": 50}},
			map[string]any{"name": "offset", "in": "query", "schema": map[string]any{"type": "integer", "default": 0}},
			map[string]any{"name": "order", "in": "query", "schema": map[string]any{"type": "string"},
				"description": "Column ordering, e.g. created_at.desc"},
			map[string]any{"name": "filter", "in": "query", "schema": map[string]any{"type": "string"},
				"description": "Column filters as ?col=op.value with eq,neq,gt,gte,lt,lte,like,in,is"},
		}
		paths[base] = map[string]any{
			"get": map[string]any{
				"summary": "List rows of " + t, "tags": []string{"data"},
				"parameters": params,
				"responses": map[string]any{"200": jsonResponse("rows")},
			},
			"post": map[string]any{
				"summary": "Insert a row into " + t, "tags": []string{"data"},
				"requestBody": jsonBody("record"),
				"responses":   map[string]any{"201": jsonResponse("created record")},
			},
		}
		paths[base+"/{id}"] = map[string]any{
			"parameters": []any{map[string]any{"name": "id", "in": "path", "required": true,
				"schema": map[string]any{"type": "string"}}},
			"get": map[string]any{
				"summary": "Fetch one row of " + t, "tags": []string{"data"},
				"responses": map[string]any{"200": jsonResponse("row")},
			},
			"patch": map[string]any{
				"summary": "Update one row of " + t, "tags": []string{"data"},
				"requestBody": jsonBody("partial record"),
				"responses":   map[string]any{"200": jsonResponse("updated record")},
			},
			"delete": map[string]any{
				"summary": "Delete one row of " + t, "tags": []string{"data"},
				"responses": map[string]any{"200": jsonResponse("deleted")},
			},
		}
	}
	authPaths := map[string]any{}
	authEndpoints := []struct {
		path, method, summary string
		body                  bool
	}{
		{"/api/auth/register", "post", "Register a user", true},
		{"/api/auth/login", "post", "Login with email and password", true},
		{"/api/auth/refresh", "post", "Rotate the refresh token", true},
		{"/api/auth/logout", "post", "Revoke the session", true},
	}
	for _, p := range authEndpoints {
		e := map[string]any{"summary": p.summary, "tags": []string{"auth"},
			"responses": map[string]any{"200": jsonResponse("result")}}
		if p.body {
			e["requestBody"] = jsonBody("payload")
		}
		m, _ := authPaths[p.path].(map[string]any)
		if m == nil {
			m = map[string]any{}
		}
		m[strings.ToLower(p.method)] = e
		authPaths[p.path] = m
	}
	for k, v := range authPaths {
		paths[k] = v
	}
	paths["/api/iot/telemetry"] = map[string]any{
		"post": map[string]any{
			"summary": "Ingest telemetry (device token required)", "tags": []string{"iot"},
			"requestBody": jsonBody(`{"device_id":"...","temperature":36.5}`),
			"responses":   map[string]any{"202": jsonResponse("accepted")},
		},
	}
	paths["/api/iot/heartbeat"] = map[string]any{
		"post": map[string]any{
			"summary": "Device heartbeat", "tags": []string{"iot"},
			"responses": map[string]any{"200": jsonResponse("ok")},
		},
	}
	paths["/api/storage/upload"] = map[string]any{
		"post": map[string]any{
			"summary": "Upload a file (multipart)", "tags": []string{"storage"},
			"parameters": []any{
				map[string]any{"name": "bucket", "in": "query", "required": true, "schema": map[string]any{"type": "string"}},
			},
			"responses": map[string]any{"201": jsonResponse("file")},
		},
	}
	paths["/api/storage/download/{file_id}"] = map[string]any{
		"parameters": []any{map[string]any{"name": "file_id", "in": "path", "required": true,
			"schema": map[string]any{"type": "string"}}},
		"get": map[string]any{
			"summary": "Download a file", "tags": []string{"storage"},
			"responses": map[string]any{"200": map[string]any{"description": "file bytes"}},
		},
	}
	return map[string]any{
		"openapi": "3.0.3",
		"info": map[string]any{
			"title": "OpenBase API", "version": Version,
			"description": "Auto-generated OpenBase REST API. Authentication via `Authorization: Bearer <access_token>` or `apikey: <api_key>`.",
		},
		"servers": []any{map[string]any{"url": baseURL}},
		"paths":   paths,
		"components": map[string]any{
			"securitySchemes": map[string]any{
				"bearer": map[string]any{"type": "http", "scheme": "bearer", "bearerFormat": "JWT"},
				"apikey": map[string]any{"type": "apiKey", "in": "header", "name": "apikey"},
			},
		},
	}
}

// ============================================================================
// WEBHOOK MANAGER — event subscriptions with HMAC-signed delivery, bounded
// queue, retries with backoff and full delivery history.
// ============================================================================

type webhookDelivery struct {
	webhookID string
	event     string
	payload   []byte
	attempt   int
}

type WebhookManager struct {
	db    *DatabaseManager
	log   *LoggingManager
	queue chan webhookDelivery
	stop  chan struct{}
	wg    sync.WaitGroup
	started bool
	http  *http.Client
}

func NewWebhookManager(db *DatabaseManager, log *LoggingManager, events *EventBus) *WebhookManager {
	wm := &WebhookManager{
		db: db, log: log,
		queue: make(chan webhookDelivery, maxWebhookQueue),
		stop:  make(chan struct{}),
		http: &http.Client{Timeout: 10 * time.Second},
	}
	events.Subscribe(wm.handleEvent)
	return wm
}

// eventMatches supports exact names and trailing-* wildcards ("record.*").
func eventMatches(pattern, event string) bool {
	if pattern == "*" || pattern == event {
		return true
	}
	if strings.HasSuffix(pattern, "*") {
		return strings.HasPrefix(event, strings.TrimSuffix(pattern, "*"))
	}
	return false
}

func (wm *WebhookManager) handleEvent(event string, payload map[string]any) {
	hooks, err := wm.db.Rows(`SELECT id, url, secret, events, headers, enabled FROM _webhooks WHERE enabled = 1`)
	if err != nil {
		return
	}
	body := map[string]any{"event": event, "timestamp": nowISO(), "data": payload}
	b, _ := json.Marshal(body)
	for _, h := range hooks {
		var events []string
		_ = json.Unmarshal([]byte(fmt.Sprintf("%v", h["events"])), &events)
		matched := false
		for _, p := range events {
			if eventMatches(p, event) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		select {
		case wm.queue <- webhookDelivery{webhookID: fmt.Sprintf("%v", h["id"]), event: event, payload: b, attempt: 1}:
		default:
			wm.log.Warn("webhooks", "delivery queue full; event dropped", map[string]any{"event": event})
			return
		}
	}
}

// Start launches the delivery workers.
func (wm *WebhookManager) Start() {
	if wm.started {
		return
	}
	wm.started = true
	for i := 0; i < 2; i++ {
		wm.wg.Add(1)
		go wm.worker()
	}
}

func (wm *WebhookManager) worker() {
	defer wm.wg.Done()
	for {
		select {
		case <-wm.stop:
			return
		case d := <-wm.queue:
			wm.deliver(d)
		}
	}
}

// deliver performs one delivery attempt with retry re-enqueueing.
func (wm *WebhookManager) deliver(d webhookDelivery) {
	h, err := wm.db.QueryMap(`SELECT id, url, secret, headers, events FROM _webhooks WHERE id = ? AND enabled = 1`, d.webhookID)
	if err != nil {
		return
	}
	url := fmt.Sprintf("%v", h["url"])
	secret := fmt.Sprintf("%v", h["secret"])
	if d.attempt == 1 {
		_, _ = wm.db.Exec(`INSERT INTO _webhook_deliveries (webhook_id, event, status, attempts, created_at, payload)
			VALUES (?,?, 'pending', 0, ?, ?)`, d.webhookID, d.event, nowISO(), string(d.payload))
	}
	req, err := http.NewRequest("POST", url, bytes.NewReader(d.payload))
	if err != nil {
		wm.finishDelivery(d, 0, err.Error())
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-OpenBase-Event", d.event)
	req.Header.Set("X-OpenBase-Signature", "sha256="+hmacSHA256Hex(secret, string(d.payload)))
	if hdrs := fmt.Sprintf("%v", h["headers"]); hdrs != "" && hdrs != "<nil>" {
		var custom map[string]string
		if json.Unmarshal([]byte(hdrs), &custom) == nil {
			for k, v := range custom {
				req.Header.Set(k, v)
			}
		}
	}
	resp, err := wm.http.Do(req)
	if err != nil {
		if d.attempt < 3 {
			time.AfterFunc(time.Duration(d.attempt)*time.Duration(5)*time.Second, func() {
				select {
				case wm.queue <- webhookDelivery{webhookID: d.webhookID, event: d.event, payload: d.payload, attempt: d.attempt + 1}:
				default:
				}
			})
			return
		}
		wm.finishDelivery(d, 0, err.Error())
		return
	}
	resp.Body.Close()
	if resp.StatusCode >= 400 {
		if d.attempt < 3 {
			time.AfterFunc(time.Duration(d.attempt)*time.Duration(5)*time.Second, func() {
				select {
				case wm.queue <- webhookDelivery{webhookID: d.webhookID, event: d.event, payload: d.payload, attempt: d.attempt + 1}:
				default:
				}
			})
			return
		}
		wm.finishDelivery(d, resp.StatusCode, "non-2xx response")
		return
	}
	wm.finishDelivery(d, resp.StatusCode, "")
}

func (wm *WebhookManager) finishDelivery(d webhookDelivery, code int, errMsg string) {
	status := "success"
	if errMsg != "" {
		status = "failed"
	}
	_, _ = wm.db.Exec(`UPDATE _webhook_deliveries SET status = ?, response_code = ?, attempts = ?, error = ?
		WHERE webhook_id = ? AND event = ? AND status = 'pending'
		AND id = (SELECT id FROM _webhook_deliveries WHERE webhook_id = ? AND event = ? AND status='pending' ORDER BY id DESC LIMIT 1)`,
		status, code, d.attempt, nullableString(errMsg), d.webhookID, d.event, d.webhookID, d.event)
	_, _ = wm.db.Exec(`UPDATE _webhooks SET last_delivery = ? WHERE id = ?`, nowISO(), d.webhookID)
	if status == "failed" {
		wm.log.Warn("webhooks", "delivery failed", map[string]any{"webhook_id": d.webhookID, "event": d.event, "error": errMsg})
	}
}

func (wm *WebhookManager) Stop() {
	close(wm.stop)
	wm.wg.Wait()
}

// Create registers a webhook.
func (wm *WebhookManager) Create(name, urlStr string, events []string, headers map[string]string, secret string) (map[string]any, error) {
	if name == "" || len(events) == 0 {
		return nil, errors.New("name and at least one event are required")
	}
	u, err := url.Parse(urlStr)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("webhook URL must be http(s)")
	}
	if secret == "" {
		secret = "whsec_" + randomHex(24)
	}
	var headersJSON any
	if len(headers) > 0 {
		b, _ := json.Marshal(headers)
		headersJSON = string(b)
	}
	eventsJSON, _ := json.Marshal(events)
	id := newID("wh")
	if _, err := wm.db.Exec(`INSERT INTO _webhooks (id, name, url, events, secret, headers, enabled, created_at)
		VALUES (?,?,?,?,?,?,1,?)`, id, name, urlStr, string(eventsJSON), secret, headersJSON, nowISO()); err != nil {
		return nil, err
	}
	return wm.Get(id)
}

func (wm *WebhookManager) Get(id string) (map[string]any, error) {
	m, err := wm.db.QueryMap(`SELECT id, name, url, events, secret, COALESCE(headers,'') AS headers, enabled, created_at, last_delivery
		FROM _webhooks WHERE id = ?`, id)
	if err != nil {
		return nil, errors.New("webhook not found")
	}
	return m, nil
}

func (wm *WebhookManager) List() ([]map[string]any, error) {
	return wm.db.Rows(`SELECT w.id, w.name, w.url, w.events, w.secret, w.enabled, w.created_at, w.last_delivery,
		(SELECT COUNT(*) FROM _webhook_deliveries d WHERE d.webhook_id = w.id) AS deliveries,
		(SELECT COUNT(*) FROM _webhook_deliveries d WHERE d.webhook_id = w.id AND d.status = 'success') AS successes
		FROM _webhooks w ORDER BY w.created_at DESC`)
}

func (wm *WebhookManager) Update(id string, fields map[string]any) error {
	sets, args := []string{}, []any{}
	if v, ok := fields["name"]; ok {
		sets = append(sets, "name = ?")
		args = append(args, fmt.Sprintf("%v", v))
	}
	if v, ok := fields["url"]; ok {
		u, err := url.Parse(fmt.Sprintf("%v", v))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return errors.New("webhook URL must be http(s)")
		}
		sets = append(sets, "url = ?")
		args = append(args, fmt.Sprintf("%v", v))
	}
	if v, ok := fields["events"]; ok {
		if arr, ok := v.([]any); ok {
			b, _ := json.Marshal(arr)
			sets = append(sets, "events = ?")
			args = append(args, string(b))
		}
	}
	if v, ok := fields["enabled"]; ok {
		sets = append(sets, "enabled = ?")
		args = append(args, boolInt(v == true || asInt64(v) == 1))
	}
	if v, ok := fields["headers"]; ok {
		if m, ok := v.(map[string]any); ok {
			b, _ := json.Marshal(m)
			sets = append(sets, "headers = ?")
			args = append(args, string(b))
		}
	}
	if len(sets) == 0 {
		return errors.New("nothing to update")
	}
	args = append(args, id)
	_, err := wm.db.Exec(`UPDATE _webhooks SET `+strings.Join(sets, ", ")+` WHERE id = ?`, args...)
	return err
}

func (wm *WebhookManager) Delete(id string) error {
	_, err := wm.db.Exec(`DELETE FROM _webhooks WHERE id = ?`, id)
	return err
}

func (wm *WebhookManager) Deliveries(webhookID string, limit int) ([]map[string]any, error) {
	return wm.db.Rows(`SELECT id, webhook_id, event, status, COALESCE(response_code,0) AS response_code,
		attempts, COALESCE(error,'') AS error, created_at FROM _webhook_deliveries
		WHERE webhook_id = ? ORDER BY id DESC LIMIT ?`, webhookID, limit)
}

// Test sends a sample event immediately (synchronously for fast feedback).
func (wm *WebhookManager) Test(id string) (map[string]any, error) {
	h, err := wm.Get(id)
	if err != nil {
		return nil, err
	}
	payload, _ := json.Marshal(map[string]any{"event": "webhook.test", "timestamp": nowISO(),
		"data": map[string]any{"message": "OpenBase test delivery"}})
	secret := fmt.Sprintf("%v", h["secret"])
	req, _ := http.NewRequest("POST", fmt.Sprintf("%v", h["url"]), bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-OpenBase-Event", "webhook.test")
	req.Header.Set("X-OpenBase-Signature", "sha256="+hmacSHA256Hex(secret, string(payload)))
	resp, err := wm.http.Do(req)
	if err != nil {
		return map[string]any{"ok": false, "error": err.Error()}, nil
	}
	resp.Body.Close()
	return map[string]any{"ok": resp.StatusCode >= 200 && resp.StatusCode < 300, "status": resp.StatusCode}, nil
}

// ============================================================================
// JOB MANAGER — scheduled tasks: sql / http / backup, interval or one-shot.
// ============================================================================

type JobManager struct {
	db      *DatabaseManager
	log     *LoggingManager
	backups *BackupManager
	stop    chan struct{}
	wg      sync.WaitGroup
	started bool
	runMu   sync.Mutex
	running map[string]bool
}

func NewJobManager(db *DatabaseManager, log *LoggingManager, backups *BackupManager) *JobManager {
	return &JobManager{db: db, log: log, backups: backups,
		stop: make(chan struct{}), running: map[string]bool{}}
}

func (jm *JobManager) Start() {
	if jm.started {
		return
	}
	jm.started = true
	jm.wg.Add(1)
	go jm.loop()
}

func (jm *JobManager) loop() {
	defer jm.wg.Done()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-jm.stop:
			return
		case <-ticker.C:
			due, err := jm.db.Rows(`SELECT id, name, kind, interval_sec, payload FROM _jobs
				WHERE enabled = 1 AND next_run IS NOT NULL AND next_run <= ?`, nowISO())
			if err != nil {
				continue
			}
			for _, j := range due {
				go jm.runJob(j, true)
			}
		}
	}
}

func (jm *JobManager) Stop() {
	close(jm.stop)
	jm.wg.Wait()
}

// CreateJob validates and registers a job.
func (jm *JobManager) CreateJob(name, kind string, intervalSec int, runAt string, payload map[string]any, enabled bool) (map[string]any, error) {
	if name == "" {
		return nil, errors.New("name is required")
	}
	if !inList([]string{"sql", "http", "backup"}, kind) {
		return nil, errors.New("kind must be sql, http or backup")
	}
	payloadJSON := "{}"
	if payload != nil {
		b, _ := json.Marshal(payload)
		payloadJSON = string(b)
	}
	var nextRun any
	if runAt != "" {
		t, err := parseTime(runAt)
		if err != nil {
			return nil, errors.New("run_at must be a valid ISO timestamp")
		}
		nextRun = t.Format(tsFormat)
		if t.Before(time.Now()) && intervalSec == 0 {
			return nil, errors.New("run_at is in the past")
		}
	} else if intervalSec < 10 {
		return nil, errors.New("interval_sec must be at least 10")
	}
	if nextRun == nil && intervalSec >= 10 {
		nextRun = time.Now().UTC().Add(time.Duration(intervalSec) * time.Second).Format(tsFormat)
	}
	if nextRun == nil && intervalSec == 0 && runAt == "" {
		nextRun = nowISO()
	}
	id := newID("job")
	if _, err := jm.db.Exec(`INSERT INTO _jobs (id, name, kind, interval_sec, run_at, payload, enabled, created_at, next_run)
		VALUES (?,?,?,?,?,?,?,?,?)`,
		id, name, kind, intervalSec, nullableString(runAt), payloadJSON, boolInt(enabled), nowISO(), nextRun); err != nil {
		return nil, err
	}
	return jm.Get(id)
}

func (jm *JobManager) Get(id string) (map[string]any, error) {
	m, err := jm.db.QueryMap(`SELECT id, name, kind, interval_sec, COALESCE(run_at,'') AS run_at, payload, enabled,
		created_at, last_run, next_run FROM _jobs WHERE id = ?`, id)
	if err != nil {
		return nil, errors.New("job not found")
	}
	return m, nil
}

func (jm *JobManager) List() ([]map[string]any, error) {
	return jm.db.Rows(`SELECT id, name, kind, interval_sec, COALESCE(run_at,'') AS run_at, payload, enabled,
		created_at, last_run, next_run FROM _jobs ORDER BY created_at DESC`)
}

func (jm *JobManager) Update(id string, fields map[string]any) error {
	sets, args := []string{}, []any{}
	if v, ok := fields["name"]; ok {
		sets = append(sets, "name = ?")
		args = append(args, fmt.Sprintf("%v", v))
	}
	if v, ok := fields["enabled"]; ok {
		enabled := v == true || asInt64(v) == 1
		sets = append(sets, "enabled = ?")
		args = append(args, boolInt(enabled))
		if enabled {
			sets = append(sets, "next_run = ?")
			args = append(args, nowISO())
		}
	}
	if v, ok := fields["interval_sec"]; ok {
		iv := int(asInt64(v))
		if iv != 0 && iv < 10 {
			return errors.New("interval_sec must be at least 10")
		}
		sets = append(sets, "interval_sec = ?")
		args = append(args, iv)
	}
	if v, ok := fields["payload"]; ok {
		b, _ := json.Marshal(v)
		sets = append(sets, "payload = ?")
		args = append(args, string(b))
	}
	if len(sets) == 0 {
		return errors.New("nothing to update")
	}
	args = append(args, id)
	_, err := jm.db.Exec(`UPDATE _jobs SET `+strings.Join(sets, ", ")+` WHERE id = ?`, args...)
	return err
}

func (jm *JobManager) Delete(id string) error {
	_, err := jm.db.Exec(`DELETE FROM _jobs WHERE id = ?`, id)
	return err
}

func (jm *JobManager) Runs(jobID string, limit int) ([]map[string]any, error) {
	return jm.db.Rows(`SELECT id, job_id, status, COALESCE(output,'') AS output, started_at, finished_at
		FROM _job_runs WHERE job_id = ? ORDER BY id DESC LIMIT ?`, jobID, limit)
}

// runJob executes a job (once=true when triggered by the scheduler or manually).
func (jm *JobManager) runJob(j map[string]any, scheduled bool) map[string]any {
	id := fmt.Sprintf("%v", j["id"])
	jm.runMu.Lock()
	if jm.running[id] {
		jm.runMu.Unlock()
		return nil
	}
	jm.running[id] = true
	jm.runMu.Unlock()
	defer func() {
		jm.runMu.Lock()
		delete(jm.running, id)
		jm.runMu.Unlock()
	}()
	if scheduled {
		_, _ = jm.db.Exec(`UPDATE _jobs SET next_run = NULL WHERE id = ?`, id)
	}
	kind := fmt.Sprintf("%v", j["kind"])
	status, output := jm.execute(id, kind, fmt.Sprintf("%v", j["payload"]))
	var finished any
	if status == "running" {
		finished = nil
	} else {
		finished = nowISO()
	}
	_, _ = jm.db.Exec(`INSERT INTO _job_runs (job_id, status, output, started_at, finished_at) VALUES (?,?,?,?,?)`,
		id, status, output, nowISO(), finished)
	interval := int(asInt64(j["interval_sec"]))
	if scheduled {
		if interval >= 10 {
			_, _ = jm.db.Exec(`UPDATE _jobs SET last_run = ?, next_run = ? WHERE id = ?`,
				nowISO(), time.Now().UTC().Add(time.Duration(interval)*time.Second).Format(tsFormat), id)
		} else {
			_, _ = jm.db.Exec(`UPDATE _jobs SET last_run = ?, next_run = NULL, enabled = 0 WHERE id = ?`, nowISO(), id)
		}
	} else {
		_, _ = jm.db.Exec(`UPDATE _jobs SET last_run = ? WHERE id = ?`, nowISO(), id)
	}
	if status == "failed" {
		jm.log.Error("jobs", "job failed", map[string]any{"job": id, "output": truncate(output, 300)})
	}
	return map[string]any{"status": status, "output": output}
}

func (jm *JobManager) execute(id, kind, payloadJSON string) (string, string) {
	var payload map[string]any
	_ = json.Unmarshal([]byte(payloadJSON), &payload)
	switch kind {
	case "sql":
		sqlStr, _ := payload["sql"].(string)
		if sqlStr == "" {
			return "failed", "payload.sql is required"
		}
		results, err := jm.db.ExecBatch(splitSQLStatements(sqlStr))
		if err != nil {
			return "failed", err.Error()
		}
		affected := int64(0)
		for _, r := range results {
			affected += r.RowsAffected
		}
		return "success", fmt.Sprintf("%d statement(s), %d row(s) affected", len(results), affected)
	case "http":
		rawURL, _ := payload["url"].(string)
		if rawURL == "" {
			return "failed", "payload.url is required"
		}
		u, err := url.Parse(rawURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return "failed", "url must be http(s)"
		}
		method := strings.ToUpper(strings.TrimSpace(fmt.Sprintf("%v", payload["method"])))
		if method == "" {
			method = "GET"
		}
		var body io.Reader
		if b, ok := payload["body"].(string); ok && b != "" {
			body = strings.NewReader(b)
		}
		req, err := http.NewRequest(method, rawURL, body)
		if err != nil {
			return "failed", err.Error()
		}
		if hdrs, ok := payload["headers"].(map[string]any); ok {
			for k, v := range hdrs {
				req.Header.Set(k, fmt.Sprintf("%v", v))
			}
		}
		client := &http.Client{Timeout: 20 * time.Second}
		resp, err := client.Do(req)
		if err != nil {
			return "failed", err.Error()
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return "success", fmt.Sprintf("%d %s", resp.StatusCode, truncate(string(out), 200))
	case "backup":
		name, err := jm.backups.Create()
		if err != nil {
			return "failed", err.Error()
		}
		return "success", "backup created: " + name
	default:
		return "failed", "unknown job kind"
	}
}

// RunNow executes a job immediately (waits for completion, capped by the
// per-kind timeouts) and returns the run outcome.
func (jm *JobManager) RunNow(id string) (map[string]any, error) {
	j, err := jm.Get(id)
	if err != nil {
		return nil, err
	}
	out := jm.runJob(j, false)
	if out == nil {
		return nil, errors.New("job is already running")
	}
	return out, nil
}

// ============================================================================
// BACKUP MANAGER — VACUUM INTO snapshots, restore, retention, download.
// ============================================================================

type BackupManager struct {
	db   *DatabaseManager
	dir  string
	keep int
	log  *LoggingManager
}

func NewBackupManager(db *DatabaseManager, dir string, keep int, log *LoggingManager) (*BackupManager, error) {
	if err := ensureDir(dir); err != nil {
		return nil, err
	}
	return &BackupManager{db: db, dir: dir, keep: keep, log: log}, nil
}

var backupNameRe = regexp.MustCompile(`^openbase-[0-9]{8}-[0-9]{6}\.db$`)

// Create makes a new consistent snapshot using VACUUM INTO.
func (bm *BackupManager) Create() (string, error) {
	name := "openbase-" + time.Now().UTC().Format("20060102-150405") + ".db"
	dest := filepath.Join(bm.dir, name)
	if err := bm.db.Backup(dest); err != nil {
		return "", err
	}
	bm.log.Activity("database.backup_created", map[string]any{"name": name})
	bm.prune()
	return name, nil
}

func (bm *BackupManager) prune() {
	entries, _ := os.ReadDir(bm.dir)
	names := []string{}
	for _, e := range entries {
		if !e.IsDir() && backupNameRe.MatchString(e.Name()) {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names) // oldest first
	for len(names) > bm.keep {
		os.Remove(filepath.Join(bm.dir, names[0]))
		names = names[1:]
	}
}

// List returns available backups.
func (bm *BackupManager) List() ([]map[string]any, error) {
	entries, err := os.ReadDir(bm.dir)
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for _, e := range entries {
		if e.IsDir() || !backupNameRe.MatchString(e.Name()) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, map[string]any{
			"name": e.Name(), "size": info.Size(), "created_at": info.ModTime().UTC().Format(tsFormat),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i]["name"].(string) > out[j]["name"].(string)
	})
	return out, nil
}

// Path returns the absolute path for a validated backup name.
func (bm *BackupManager) Path(name string) (string, error) {
	if !backupNameRe.MatchString(name) {
		return "", errors.New("invalid backup name")
	}
	p := filepath.Join(bm.dir, name)
	if !fileExists(p) {
		return "", errors.New("backup not found")
	}
	return p, nil
}

// Delete removes a backup file.
func (bm *BackupManager) Delete(name string) error {
	p, err := bm.Path(name)
	if err != nil {
		return err
	}
	return os.Remove(p)
}

// Restore replaces the live database with a backup.
func (bm *BackupManager) Restore(name string) error {
	p, err := bm.Path(name)
	if err != nil {
		return err
	}
	if err := bm.db.Restore(p, bm.log); err != nil {
		return err
	}
	bm.log.Security("database.restored", map[string]any{"backup": name})
	return nil
}

// ============================================================================
// BACKGROUND MANAGER — internal system tasks surfaced in the dashboard.
// ============================================================================

type bgTaskState struct {
	Name      string  `json:"name"`
	Interval  string `json:"interval"`
	LastRun   string  `json:"last_run"`
	DurationMs float64 `json:"duration_ms"`
	Runs      int64   `json:"runs"`
	LastError string  `json:"last_error"`
}

type bgTask struct {
	state    *bgTaskState
	interval time.Duration
	fn       func() error
	nextRun  time.Time
}

type BackgroundManager struct {
	mu    sync.Mutex
	tasks []*bgTask
	stop  chan struct{}
	wg    sync.WaitGroup
}

func NewBackgroundManager() *BackgroundManager {
	return &BackgroundManager{stop: make(chan struct{})}
}

// Register adds a periodic system task.
func (bg *BackgroundManager) Register(name string, interval time.Duration, fn func() error) {
	bg.mu.Lock()
	defer bg.mu.Unlock()
	bg.tasks = append(bg.tasks, &bgTask{
		state:    &bgTaskState{Name: name, Interval: interval.String()},
		interval: interval, fn: fn, nextRun: time.Now().Add(interval),
	})
}

// Start launches the scheduler tick.
func (bg *BackgroundManager) Start() {
	bg.wg.Add(1)
	go func() {
		defer bg.wg.Done()
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-bg.stop:
				return
			case <-ticker.C:
				bg.runDue()
			}
		}
	}()
}

func (bg *BackgroundManager) runDue() {
	bg.mu.Lock()
	due := []*bgTask{}
	for _, t := range bg.tasks {
		if !t.nextRun.After(time.Now()) {
			due = append(due, t)
		}
	}
	bg.mu.Unlock()
	for _, t := range due {
		start := time.Now()
		err := t.fn()
		bg.mu.Lock()
		t.state.LastRun = nowISO()
		t.state.DurationMs = float64(time.Since(start).Microseconds()) / 1000
		t.state.Runs++
		if err != nil {
			t.state.LastError = err.Error()
		} else {
			t.state.LastError = ""
		}
		t.nextRun = time.Now().Add(t.interval)
		bg.mu.Unlock()
	}
}

func (bg *BackgroundManager) Stop() {
	close(bg.stop)
	bg.wg.Wait()
}

// Stats returns task states for the dashboard.
func (bg *BackgroundManager) Stats() []map[string]any {
	bg.mu.Lock()
	defer bg.mu.Unlock()
	out := []map[string]any{}
	for _, t := range bg.tasks {
		out = append(out, map[string]any{
			"name": t.state.Name, "interval": t.state.Interval, "last_run": t.state.LastRun,
			"duration_ms": t.state.DurationMs, "runs": t.state.Runs, "last_error": t.state.LastError,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i]["name"].(string) < out[j]["name"].(string)
	})
	return out
}

// ============================================================================
// APPLICATION — global wiring, middleware and HTTP server.
// ============================================================================

type ctxKeyType string

const authCtxKey ctxKeyType = "openbase.auth"

// Application is the root object owning every manager.
type Application struct {
	cfg       *ConfigManager
	log       *LoggingManager
	events    *EventBus
	db        *DatabaseManager
	schema    *SchemaManager
	auth      *AuthManager
	users     *UserManager
	perms     *PermissionManager
	storage   *StorageManager
	realtime  *RealtimeManager
	iot       *IoTManager
	telemetry *TelemetryManager
	mqtt      *MQTTManager
	api       *APIManager
	webhooks  *WebhookManager
	jobs      *JobManager
	backups   *BackupManager
	bg        *BackgroundManager
	studio    *AdminStudio

	router    *http.ServeMux
	server    *http.Server
	startedAt time.Time
	reqTotal  atomic.Int64
	reqLogQ   chan map[string]any
	reqLogWG  sync.WaitGroup
	shutdown  chan struct{}
}

// NewApp builds the full application (used by main and by the tests).
func NewApp(cfgPath string, portOverride int) (*Application, error) {
	cm, err := LoadConfig(cfgPath)
	if err != nil {
		return nil, err
	}
	if portOverride > 0 {
		_ = cm.Update(func(c *Config) { c.Server.Port = portOverride })
	}
	cfg := cm.Get()
	for _, dir := range []string{filepath.Dir(cfg.Database.Path), cfg.Storage.Dir, cfg.Backup.Dir, filepath.Dir(cfg.Logging.File)} {
		if dir != "" && dir != "." {
			if err := ensureDir(dir); err != nil {
				return nil, err
			}
		}
	}
	log := NewLoggingManager(cfg.Logging.File, cfg.Logging.Level, cfg.Logging.MaxMB, cfg.Logging.KeepFiles)
	db, err := OpenDatabase(cfg.Database.Path, log)
	if err != nil {
		return nil, err
	}
	if err := db.Init(); err != nil {
		return nil, fmt.Errorf("initialize database: %w", err)
	}
	log.SetDB(db.DB())

	app := &Application{
		cfg: cm, log: log, db: db, startedAt: time.Now(),
		events:   NewEventBus(),
		reqLogQ:  make(chan map[string]any, 1024),
		shutdown: make(chan struct{}),
	}
	app.schema = NewSchemaManager(db)
	app.auth = NewAuthManager(db, cm, log)
	app.users = NewUserManager(db, log)
	app.perms = NewPermissionManager(db, log)
	app.storage, err = NewStorageManager(db, cfg.Storage.Dir, cfg.Storage.MaxUploadMB, log)
	if err != nil {
		return nil, err
	}
	app.realtime = NewRealtimeManager(app.perms, app.schema, log)
	app.iot = NewIoTManager(db, cm, log, app.realtime, app.events)
	app.telemetry = NewTelemetryManager(db, cm, log, app.realtime, app.events)
	app.iot.SetTelemetry(app.telemetry)
	app.mqtt = NewMQTTManager(cm, app.iot, app.telemetry, log)
	app.iot.SetMQTT(app.mqtt)
	app.api = NewAPIManager(db, app.schema, app.perms, log, app.realtime, app.events, cm)
	app.backups, err = NewBackupManager(db, cfg.Backup.Dir, cfg.Backup.Keep, log)
	if err != nil {
		return nil, err
	}
	app.webhooks = NewWebhookManager(db, log, app.events)
	app.webhooks.Start()
	app.jobs = NewJobManager(db, log, app.backups)
	app.jobs.Start()
	app.bg = NewBackgroundManager()
	app.registerBackgroundTasks()
	app.bg.Start()
	app.studio = &AdminStudio{app: app}
	app.router = http.NewServeMux()
	app.studio.RegisterRoutes(app.router)
	if err := app.mqtt.Start(); err != nil {
		log.Warn("mqtt", "MQTT unavailable", map[string]any{"error": err.Error()})
	}
	// request log writer
	app.reqLogWG.Add(1)
	go app.reqLogWorker()
	return app, nil
}

func (a *Application) registerBackgroundTasks() {
	bg := a.bg
	bg.Register("iot.device_sweeper", 15*time.Second, func() error {
		a.iot.Sweep()
		return nil
	})
	bg.Register("iot.telemetry_retention", 6*time.Hour, func() error {
		_, err := a.telemetry.Retain()
		return err
	})
	bg.Register("auth.session_cleanup", time.Hour, func() error {
		_, err := a.users.CleanupExpired()
		return err
	})
	bg.Register("api.request_log_retention", time.Hour, func() error {
		cutoff := time.Now().UTC().AddDate(0, 0, -a.cfg.Get().API.RequestLogDays).Format(tsFormat)
		_, err := a.db.Exec(`DELETE FROM _request_logs WHERE ts < ?`, cutoff)
		return err
	})
	bg.Register("logging.retention", 12*time.Hour, func() error {
		_, err := a.log.Retain(a.cfg.Get().Logging.RetentionDays)
		return err
	})
	bg.Register("storage.resumable_cleanup", 10*time.Minute, func() error {
		a.storage.CleanupResumable()
		return nil
	})
	bg.Register("api.rate_limiter_cleanup", 10*time.Minute, func() error {
		a.api.Cleanup()
		return nil
	})
	bg.Register("backups.auto", 15*time.Minute, func() error {
		c := a.cfg.Get()
		if !c.Backup.Auto {
			return nil
		}
		list, _ := a.backups.List()
		if len(list) > 0 {
			if lastStr, ok := list[0]["created_at"].(string); ok {
				if last, err := parseTime(lastStr); err == nil && time.Since(last) < time.Duration(c.Backup.IntervalHours)*time.Hour {
					return nil
				}
			}
		}
		_, err := a.backups.Create()
		return err
	})
}

func (a *Application) reqLogWorker() {
	defer a.reqLogWG.Done()
	for {
		select {
		case <-a.shutdown:
			return
		case e := <-a.reqLogQ:
			_, _ = a.db.Exec(`INSERT INTO _request_logs (ts, method, path, status, duration_ms, ip, user_agent, user)
				VALUES (?,?,?,?,?,?,?,?)`,
				e["ts"], e["method"], e["path"], e["status"], e["duration_ms"], e["ip"], e["user_agent"], e["user"])
		}
	}
}

// NeedsSetup reports whether the first-run wizard must run.
func (a *Application) NeedsSetup() bool {
	v, ok := a.db.GetSetting("setup_complete")
	return !ok || v != "true"
}

// resolveAuth inspects headers/queries and resolves the caller identity.
func (a *Application) resolveAuth(r *http.Request) *AuthContext {
	// ?token= is used by WebSocket clients (browsers cannot set headers there):
	// accept device tokens, API keys and JWT access tokens.
	if qtok := r.URL.Query().Get("token"); qtok != "" {
		if strings.HasPrefix(qtok, "obd_") {
			if ctx := a.iot.ValidateToken(qtok); ctx != nil {
				return ctx
			}
			return &AuthContext{Kind: "anon", Role: "anonymous"}
		}
		if strings.HasPrefix(qtok, "obk_") {
			if ctx := a.auth.ValidateAPIKey(qtok); ctx != nil {
				return ctx
			}
			return &AuthContext{Kind: "anon", Role: "anonymous"}
		}
		if ctx, err := a.auth.ValidateAccessToken(qtok); err == nil {
			return ctx
		}
		return &AuthContext{Kind: "anon", Role: "anonymous"}
	}
	// device token via dedicated header
	if tok := r.Header.Get("X-Device-Token"); tok != "" {
		if ctx := a.iot.ValidateToken(tok); ctx != nil {
			return ctx
		}
	}
	if tok := r.Header.Get("X-Device-Token"); tok != "" {
		if ctx := a.iot.ValidateToken(tok); ctx != nil {
			return ctx
		}
	}
	// API key via apikey header or ?apikey=
	key := r.Header.Get("apikey")
	if key == "" {
		key = r.URL.Query().Get("apikey")
	}
	authHeader := r.Header.Get("Authorization")
	token := ""
	if strings.HasPrefix(authHeader, "Bearer ") {
		token = strings.TrimPrefix(authHeader, "Bearer ")
	} else if strings.HasPrefix(authHeader, "Apikey ") {
		token = strings.TrimPrefix(authHeader, "Apikey ")
	}
	if key == "" && strings.HasPrefix(token, "obk_") {
		key = token
		token = ""
	}
	if key != "" {
		if ctx := a.auth.ValidateAPIKey(key); ctx != nil {
			return ctx
		}
		return &AuthContext{Kind: "anon", Role: "anonymous"}
	}
	if strings.HasPrefix(token, "obd_") {
		if ctx := a.iot.ValidateToken(token); ctx != nil {
			return ctx
		}
		return &AuthContext{Kind: "anon", Role: "anonymous"}
	}
	if token != "" {
		if ctx, err := a.auth.ValidateAccessToken(token); err == nil {
			return ctx
		}
		return &AuthContext{Kind: "anon", Role: "anonymous"}
	}
	return &AuthContext{Kind: "anon", Role: "anonymous"}
}

// statusRecorder captures the response status for request logging.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

// Hijack passes through so websocket upgrades work through the recorder.
func (sr *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := sr.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("not a hijacker")
	}
	sr.status = 101
	return hj.Hijack()
}

// Handler builds the middleware chain around the router.
func (a *Application) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: 200}
		defer func() {
			if err := recover(); err != nil {
				a.log.Error("http", "panic recovered", map[string]any{
					"error": fmt.Sprintf("%v", err), "path": r.URL.Path})
				if rec.status == 200 {
					errServer(rec, fmt.Errorf("internal panic"))
				}
			}
			a.reqTotal.Add(1)
			if strings.HasPrefix(r.URL.Path, "/api/") && r.URL.Path != "/api/setup" {
				ms := float64(time.Since(start).Microseconds()) / 1000
				entry := map[string]any{
					"ts": nowISO(), "method": r.Method, "path": r.URL.Path,
					"status": rec.status, "duration_ms": ms,
					"ip": r.RemoteAddr, "user_agent": r.UserAgent(),
				}
				if ctx := r.Context().Value(authCtxKey); ctx != nil {
					entry["user"] = ctx.(*AuthContext).Display()
				}
				select {
				case a.reqLogQ <- entry:
				default: // bounded queue; drop rather than block
				}
			}
		}()
		// security headers + CORS
		origin := r.Header.Get("Origin")
		allowed := a.cfg.Get().API.CorsOrigins
		if origin != "" && (inList(allowed, "*") || inList(allowed, origin)) {
			rec.Header().Set("Access-Control-Allow-Origin", origin)
			rec.Header().Set("Access-Control-Allow-Methods", "GET, POST, PATCH, PUT, DELETE, OPTIONS")
			rec.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, apikey, X-Device-Token, X-File-Name")
			rec.Header().Set("Access-Control-Max-Age", "86400")
		}
		rec.Header().Set("X-Content-Type-Options", "nosniff")
		rec.Header().Set("X-Frame-Options", "DENY")
		rec.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		if r.Method == http.MethodOptions {
			rec.WriteHeader(http.StatusNoContent)
			return
		}
		// rate limiting on API paths
		if strings.HasPrefix(r.URL.Path, "/api/") {
			class := "api"
			if strings.HasPrefix(r.URL.Path, "/api/auth/login") || strings.HasPrefix(r.URL.Path, "/api/auth/register") ||
				strings.HasPrefix(r.URL.Path, "/api/setup") || strings.HasPrefix(r.URL.Path, "/api/auth/refresh") {
				class = "auth"
			}
			if !a.api.RateLimit(r, class) {
				rec.Header().Set("Retry-After", "10")
				writeErr(rec, 429, "rate_limited", "too many requests; slow down")
				return
			}
		}
		// resolve identity once; stash for handlers
		if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/health") {
			ctx := a.resolveAuth(r)
			r = r.WithContext(context.WithValue(r.Context(), authCtxKey, ctx))
		}
		a.router.ServeHTTP(rec, r)
	})
}

func authOf(r *http.Request) *AuthContext {
	if v := r.Context().Value(authCtxKey); v != nil {
		return v.(*AuthContext)
	}
	return &AuthContext{Kind: "anon", Role: "anonymous"}
}

// Start runs the HTTP server until the context is canceled.
func (a *Application) Start(ctx context.Context) error {
	c := a.cfg.Get()
	addr := fmt.Sprintf("%s:%d", c.Server.Host, c.Server.Port)
	a.server = &http.Server{
		Addr:              addr,
		Handler:           a.Handler(),
		ReadTimeout:       time.Duration(c.Server.ReadTimeoutSec) * time.Second,
		WriteTimeout:      time.Duration(c.Server.WriteTimeoutSec) * time.Second,
		IdleTimeout:       180 * time.Second,
		ReadHeaderTimeout: 10 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			errCh <- err
			return
		}
		a.log.Info("server", "listening", map[string]any{"addr": addr, "version": Version})
		errCh <- a.server.Serve(ln)
	}()
	select {
	case err := <-errCh:
		if err == http.ErrServerClosed {
			return nil
		}
		return err
	case <-ctx.Done():
		return a.Shutdown()
	}
}

// Shutdown gracefully stops every subsystem in order.
func (a *Application) Shutdown() error {
	if a.server != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		_ = a.server.Shutdown(ctx)
	}
	select {
	case <-a.shutdown:
	default:
		close(a.shutdown)
	}
	a.realtime.CloseAll()
	a.mqtt.Stop()
	a.telemetry.Stop()
	a.webhooks.Stop()
	a.jobs.Stop()
	a.bg.Stop()
	a.reqLogWG.Wait()
	return a.db.Close()
}

// ============================================================================
// ADMIN STUDIO — every HTTP route and handler, plus the embedded frontend.
// ============================================================================

type AdminStudio struct {
	app *Application
}

// RegisterRoutes wires the complete route table.
func (s *AdminStudio) RegisterRoutes(mux *http.ServeMux) {
	a := s.app
	// --- system / setup ---
	mux.HandleFunc("GET /health", s.handleHealth)
	mux.HandleFunc("GET /api/setup/status", s.handleSetupStatus)
	mux.HandleFunc("POST /api/setup", s.handleSetup)
	mux.HandleFunc("GET /api/openapi.json", s.handleOpenAPI)
	mux.HandleFunc("GET /docs", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/#/api/docs", http.StatusFound)
	})

	// --- auth ---
	mux.HandleFunc("POST /api/auth/register", s.handleRegister)
	mux.HandleFunc("POST /api/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/auth/refresh", s.handleRefresh)
	mux.HandleFunc("POST /api/auth/logout", s.handleLogout)
	mux.HandleFunc("GET /api/auth/me", s.handleMe)
	mux.HandleFunc("PUT /api/auth/me", s.handleUpdateMe)
	mux.HandleFunc("POST /api/auth/verify-email", s.handleVerifyEmail)
	mux.HandleFunc("POST /api/auth/reset-password-request", s.handleResetRequest)
	mux.HandleFunc("POST /api/auth/reset-password", s.handleResetPassword)

	// --- data API (auto REST, policy enforced) ---
	for _, prefix := range []string{"/api/data", "/api/v1/data"} {
		mux.HandleFunc("GET "+prefix+"/{table}", s.dataGuard(a.api.HandleList))
		mux.HandleFunc("GET "+prefix+"/{table}/{id}", s.dataGuardID(a.api.HandleGet))
		mux.HandleFunc("POST "+prefix+"/{table}", s.dataGuard(a.api.HandleCreate))
		mux.HandleFunc("PATCH "+prefix+"/{table}/{id}", s.dataGuardID(a.api.HandleUpdate))
		mux.HandleFunc("DELETE "+prefix+"/{table}/{id}", s.dataGuardID(a.api.HandleDelete))
	}

	// --- storage ---
	mux.HandleFunc("GET /api/storage/buckets", s.requireAuth(s.handleListBuckets))
	mux.HandleFunc("POST /api/storage/buckets", s.requireAdmin(s.handleCreateBucket))
	mux.HandleFunc("PATCH /api/storage/buckets/{id}", s.requireAdmin(s.handleUpdateBucket))
	mux.HandleFunc("DELETE /api/storage/buckets/{id}", s.requireAdmin(s.handleDeleteBucket))
	mux.HandleFunc("POST /api/storage/upload", s.handleUpload)
	mux.HandleFunc("POST /api/storage/upload/init", s.requireAuth(s.handleUploadInit))
	mux.HandleFunc("PUT /api/storage/upload/{upload_id}", s.requireAuth(s.handleUploadChunk))
	mux.HandleFunc("POST /api/storage/upload/{upload_id}/complete", s.requireAuth(s.handleUploadComplete))
	mux.HandleFunc("GET /api/storage/download/{file_id}", s.handleDownload)
	mux.HandleFunc("GET /api/storage/sign/{file_id}", s.requireAuth(s.handleSignURL))
	mux.HandleFunc("GET /api/storage/files", s.requireAuth(s.handleListFiles))
	mux.HandleFunc("PATCH /api/storage/files/{id}", s.requireAuth(s.handleRenameFile))
	mux.HandleFunc("DELETE /api/storage/files/{id}", s.requireAuth(s.handleDeleteFile))
	mux.HandleFunc("GET /api/storage/stats", s.requireAuth(s.handleStorageStats))
	mux.HandleFunc("GET /api/storage/folders", s.requireAuth(s.handleFolders))

	// --- realtime ---
	mux.HandleFunc("GET /api/realtime", s.handleRealtimeWS)
	mux.HandleFunc("GET /api/realtime/stats", s.requireDashboard(s.handleRealtimeStats))

	// --- IoT ---
	mux.HandleFunc("GET /api/iot/devices", s.requireDashboard(s.handleListDevices))
	mux.HandleFunc("POST /api/iot/devices", s.requireDashboard(s.handleRegisterDevice))
	mux.HandleFunc("GET /api/iot/devices/{id}", s.requireDashboard(s.handleGetDevice))
	mux.HandleFunc("PATCH /api/iot/devices/{id}", s.requireDashboard(s.handleUpdateDevice))
	mux.HandleFunc("DELETE /api/iot/devices/{id}", s.requireDashboard(s.handleDeleteDevice))
	mux.HandleFunc("POST /api/iot/devices/{id}/token", s.requireAdmin(s.handleDeviceToken))
	mux.HandleFunc("GET /api/iot/groups", s.requireDashboard(s.handleListGroups))
	mux.HandleFunc("POST /api/iot/groups", s.requireDashboard(s.handleCreateGroup))
	mux.HandleFunc("PATCH /api/iot/groups/{id}", s.requireDashboard(s.handleUpdateGroup))
	mux.HandleFunc("DELETE /api/iot/groups/{id}", s.requireDashboard(s.handleDeleteGroup))
	mux.HandleFunc("POST /api/iot/telemetry", s.handleTelemetry)
	mux.HandleFunc("POST /api/iot/telemetry/batch", s.handleTelemetryBatch)
	mux.HandleFunc("POST /api/iot/heartbeat", s.handleHeartbeat)
	mux.HandleFunc("GET /api/iot/telemetry/{device_id}", s.handleTelemetryQuery)
	mux.HandleFunc("GET /api/iot/telemetry/{device_id}/metrics", s.requireDashboard(s.handleTelemetryMetrics))
	mux.HandleFunc("GET /api/iot/commands", s.requireDashboard(s.handleListCommands))
	mux.HandleFunc("POST /api/iot/commands", s.requireDashboard(s.handleCreateCommand))
	mux.HandleFunc("GET /api/iot/commands/{id}", s.requireDashboard(s.handleGetCommand))
	mux.HandleFunc("POST /api/iot/commands/{id}/ack", s.handleAckCommand)
	mux.HandleFunc("GET /api/iot/ws", s.handleDeviceWS)
	mux.HandleFunc("GET /api/iot/stats", s.requireDashboard(s.handleIoTStats))
	mux.HandleFunc("GET /api/iot/alerts", s.requireDashboard(s.handleListAlerts))
	mux.HandleFunc("POST /api/iot/alerts/{id}/ack", s.requireDashboard(s.handleAckAlert))
	mux.HandleFunc("GET /api/iot/alert-rules", s.requireDashboard(s.handleListRules))
	mux.HandleFunc("POST /api/iot/alert-rules", s.requireDashboard(s.handleCreateRule))
	mux.HandleFunc("DELETE /api/iot/alert-rules/{id}", s.requireDashboard(s.handleDeleteRule))
	mux.HandleFunc("GET /api/iot/mqtt", s.requireDashboard(s.handleMQTTStatus))
	mux.HandleFunc("PUT /api/iot/mqtt", s.requireAdmin(s.handleMQTTUpdate))
	mux.HandleFunc("POST /api/iot/mqtt/restart", s.requireAdmin(s.handleMQTTRestart))
	mux.HandleFunc("POST /api/iot/mqtt/test", s.requireAdmin(s.handleMQTTTest))

	// --- tables & schema (dashboard) ---
	mux.HandleFunc("GET /api/tables", s.requireDashboard(s.handleListTables))
	mux.HandleFunc("POST /api/tables", s.requireDashboard(s.handleCreateTable))
	mux.HandleFunc("GET /api/tables/{t}", s.requireDashboard(s.handleGetTable))
	mux.HandleFunc("PATCH /api/tables/{t}", s.requireDashboard(s.handleUpdateTable))
	mux.HandleFunc("DELETE /api/tables/{t}", s.requireDashboard(s.handleDropTable))
	mux.HandleFunc("POST /api/tables/{t}/columns", s.requireDashboard(s.handleAddColumn))
	mux.HandleFunc("DELETE /api/tables/{t}/columns/{col}", s.requireDashboard(s.handleDropColumn))
	mux.HandleFunc("GET /api/admin/tables/{t}/rows", s.requireDashboard(s.handleAdminRows))
	mux.HandleFunc("POST /api/admin/tables/{t}/rows", s.requireDashboard(s.handleAdminRowCreate))
	mux.HandleFunc("PATCH /api/admin/tables/{t}/rows/{id}", s.requireDashboard(s.handleAdminRowUpdate))
	mux.HandleFunc("DELETE /api/admin/tables/{t}/rows/{id}", s.requireDashboard(s.handleAdminRowDelete))
	mux.HandleFunc("GET /api/admin/tables/{t}/export", s.requireDashboard(s.handleTableExport))
	mux.HandleFunc("POST /api/admin/tables/{t}/import", s.requireDashboard(s.handleTableImport))
	mux.HandleFunc("POST /api/sql", s.requireDashboard(s.handleSQL))
	mux.HandleFunc("GET /api/sql/history", s.requireDashboard(s.handleSQLHistory))
	mux.HandleFunc("GET /api/sql/saved", s.requireDashboard(s.handleSavedQueries))
	mux.HandleFunc("POST /api/sql/saved", s.requireDashboard(s.handleSaveQuery))
	mux.HandleFunc("DELETE /api/sql/saved/{id}", s.requireDashboard(s.handleDeleteSavedQuery))
	mux.HandleFunc("GET /api/admin/relationships", s.requireDashboard(s.handleRelationships))
	mux.HandleFunc("GET /api/admin/migrations", s.requireDashboard(s.handleListMigrations))
	mux.HandleFunc("POST /api/admin/migrations", s.requireDashboard(s.handleCreateMigration))
	mux.HandleFunc("GET /api/admin/db/stats", s.requireDashboard(s.handleDBStats))
	mux.HandleFunc("POST /api/admin/db/integrity-check", s.requireDashboard(s.handleIntegrityCheck))

	// --- backups ---
	mux.HandleFunc("GET /api/admin/backups", s.requireDashboard(s.handleListBackups))
	mux.HandleFunc("POST /api/admin/backups", s.requireDashboard(s.handleCreateBackup))
	mux.HandleFunc("POST /api/admin/backups/{name}/restore", s.requireAdmin(s.handleRestoreBackup))
	mux.HandleFunc("DELETE /api/admin/backups/{name}", s.requireAdmin(s.handleDeleteBackup))
	mux.HandleFunc("GET /api/admin/backups/{name}/download", s.requireDashboard(s.handleDownloadBackup))

	// --- users / sessions / keys / roles / policies ---
	mux.HandleFunc("GET /api/admin/users", s.requireAdmin(s.handleAdminUsers))
	mux.HandleFunc("POST /api/admin/users", s.requireAdmin(s.handleAdminCreateUser))
	mux.HandleFunc("GET /api/admin/users/{id}", s.requireAdmin(s.handleAdminGetUser))
	mux.HandleFunc("PATCH /api/admin/users/{id}", s.requireAdmin(s.handleAdminUpdateUser))
	mux.HandleFunc("DELETE /api/admin/users/{id}", s.requireAdmin(s.handleAdminDeleteUser))
	mux.HandleFunc("POST /api/admin/users/{id}/revoke-sessions", s.requireAdmin(s.handleRevokeUserSessions))
	mux.HandleFunc("GET /api/admin/sessions", s.requireAdmin(s.handleAdminSessions))
	mux.HandleFunc("DELETE /api/admin/sessions/{id}", s.requireAdmin(s.handleAdminRevokeSession))
	mux.HandleFunc("GET /api/admin/keys", s.requireAdmin(s.handleListKeys))
	mux.HandleFunc("POST /api/admin/keys", s.requireAdmin(s.handleCreateKey))
	mux.HandleFunc("PATCH /api/admin/keys/{id}", s.requireAdmin(s.handleUpdateKey))
	mux.HandleFunc("DELETE /api/admin/keys/{id}", s.requireAdmin(s.handleDeleteKey))
	mux.HandleFunc("GET /api/admin/roles", s.requireAdmin(s.handleListRoles))
	mux.HandleFunc("POST /api/admin/roles", s.requireAdmin(s.handleCreateRole))
	mux.HandleFunc("DELETE /api/admin/roles/{name}", s.requireAdmin(s.handleDeleteRole))
	mux.HandleFunc("GET /api/admin/policies", s.requireDashboard(s.handleListPolicies))
	mux.HandleFunc("POST /api/admin/policies", s.requireDashboard(s.handleCreatePolicy))
	mux.HandleFunc("DELETE /api/admin/policies/{id}", s.requireDashboard(s.handleDeletePolicy))

	// --- automation ---
	mux.HandleFunc("GET /api/admin/webhooks", s.requireAdmin(s.handleListWebhooks))
	mux.HandleFunc("POST /api/admin/webhooks", s.requireAdmin(s.handleCreateWebhook))
	mux.HandleFunc("PATCH /api/admin/webhooks/{id}", s.requireAdmin(s.handleUpdateWebhook))
	mux.HandleFunc("DELETE /api/admin/webhooks/{id}", s.requireAdmin(s.handleDeleteWebhook))
	mux.HandleFunc("POST /api/admin/webhooks/{id}/test", s.requireAdmin(s.handleTestWebhook))
	mux.HandleFunc("GET /api/admin/webhooks/{id}/deliveries", s.requireAdmin(s.handleWebhookDeliveries))
	mux.HandleFunc("GET /api/admin/jobs", s.requireAdmin(s.handleListJobs))
	mux.HandleFunc("POST /api/admin/jobs", s.requireAdmin(s.handleCreateJob))
	mux.HandleFunc("PATCH /api/admin/jobs/{id}", s.requireAdmin(s.handleUpdateJob))
	mux.HandleFunc("DELETE /api/admin/jobs/{id}", s.requireAdmin(s.handleDeleteJob))
	mux.HandleFunc("POST /api/admin/jobs/{id}/run", s.requireAdmin(s.handleRunJob))
	mux.HandleFunc("GET /api/admin/jobs/{id}/runs", s.requireAdmin(s.handleJobRuns))
	mux.HandleFunc("GET /api/admin/background-tasks", s.requireAdmin(s.handleBackgroundTasks))

	// --- monitoring / overview / settings ---
	mux.HandleFunc("GET /api/admin/health", s.requireDashboard(s.handleSystemHealth))
	mux.HandleFunc("GET /api/admin/logs", s.requireDashboard(s.handleLogs))
	mux.HandleFunc("GET /api/admin/request-logs", s.requireDashboard(s.handleRequestLogs))
	mux.HandleFunc("GET /api/admin/overview", s.requireDashboard(s.handleOverview))
	mux.HandleFunc("GET /api/admin/settings", s.requireAdmin(s.handleGetSettings))
	mux.HandleFunc("PUT /api/admin/settings", s.requireAdmin(s.handleUpdateSettings))

	// --- frontend ---
	mux.HandleFunc("GET /{$}", s.handleIndex)
	mux.HandleFunc("GET /assets/", s.handleAssets)
	mux.HandleFunc("GET /favicon.png", s.serveAsset("assets/favicon.png"))
	mux.HandleFunc("GET /favicon-32.png", s.serveAsset("assets/favicon-32.png"))
	mux.HandleFunc("GET /logo-light.png", s.serveAsset("assets/logo-light.png"))
	mux.HandleFunc("GET /logo-green.png", s.serveAsset("assets/logo-green.png"))
	mux.HandleFunc("GET /logo-dark.png", s.serveAsset("assets/logo-dark.png"))
}

// ---- guards -----------------------------------------------------------------

func (s *AdminStudio) requireAdmin(next func(w http.ResponseWriter, r *http.Request)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := authOf(r)
		if !ctx.IsAdmin() {
			if ctx.Kind == "anon" {
				errUnauthorized(w, "")
			} else {
				errForbidden(w, "administrator role required")
			}
			return
		}
		next(w, r)
	}
}

func (s *AdminStudio) requireDashboard(next func(w http.ResponseWriter, r *http.Request)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := authOf(r)
		if !ctx.CanAccessDashboard() {
			if ctx.Kind == "anon" {
				errUnauthorized(w, "")
			} else {
				errForbidden(w, "dashboard access requires admin or developer role")
			}
			return
		}
		next(w, r)
	}
}

func (s *AdminStudio) requireAuth(next func(w http.ResponseWriter, r *http.Request)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := authOf(r)
		if ctx.Kind == "anon" || (ctx.Kind == "key" && ctx.Role == "anonymous") {
			errUnauthorized(w, "")
			return
		}
		next(w, r)
	}
}

// The data API handlers take the resolved auth context; these adapters
// translate ServeMux closures into those calls.

type dataHandler = func(w http.ResponseWriter, r *http.Request, ctx *AuthContext, table string)
type dataIDHandler = func(w http.ResponseWriter, r *http.Request, ctx *AuthContext, table, id string)

func (s *AdminStudio) dataGuard(h dataHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h(w, r, authOf(r), r.PathValue("table"))
	}
}

func (s *AdminStudio) dataGuardID(h dataIDHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h(w, r, authOf(r), r.PathValue("table"), r.PathValue("id"))
	}
}

// ---- system & setup ---------------------------------------------------------

func (s *AdminStudio) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{
		"status": "ok", "version": Version,
		"uptime_sec": int64(time.Since(s.app.startedAt).Seconds()),
		"time": nowISO(),
	})
}

func (s *AdminStudio) handleSetupStatus(w http.ResponseWriter, r *http.Request) {
	name, _ := s.app.db.GetSetting("project_name")
	writeJSON(w, 200, map[string]any{
		"needs_setup": s.app.NeedsSetup(), "version": Version, "project": name,
	})
}

func (s *AdminStudio) handleSetup(w http.ResponseWriter, r *http.Request) {
	a := s.app
	if !a.NeedsSetup() {
		errConflict(w, "setup already completed")
		return
	}
	var body struct {
		ProjectName   string `json:"project_name"`
		AdminEmail    string `json:"admin_email"`
		AdminPassword string `json:"admin_password"`
	}
	if err := readJSON(w, r, &body); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	if strings.TrimSpace(body.ProjectName) == "" {
		errBadRequest(w, "project_name is required")
		return
	}
	user, err := a.auth.registerUser(body.AdminEmail, body.AdminPassword, "superadmin", true, nil)
	if err != nil {
		errBadRequest(w, err.Error())
		return
	}
	_ = a.db.SetSetting("project_name", strings.TrimSpace(body.ProjectName))
	_ = a.db.SetSetting("public_registration", "true")
	anon, err := a.auth.CreateAPIKey("anon (public)", "anonymous", "")
	if err != nil {
		errServer(w, err)
		return
	}
	service, err := a.auth.CreateAPIKey("service_role (server-side only)", "service", "")
	if err != nil {
		errServer(w, err)
		return
	}
	// auto-login the new superadmin
	m := map[string]any{"id": user["id"], "email": user["email"], "role": "superadmin",
		"disabled": 0, "email_verified": 1}
	session, err := a.auth.issueSession(m, r.UserAgent(), r.RemoteAddr, fmt.Sprintf("%v", user["email"]))
	if err != nil {
		errServer(w, err)
		return
	}
	_ = a.db.SetSetting("setup_complete", "true")
	a.log.Security("setup.completed", map[string]any{"admin_email": user["email"]})
	base := "http://" + r.Host
	writeJSON(w, 201, map[string]any{
		"access_token": session["access_token"], "refresh_token": session["refresh_token"],
		"user": session["user"],
		"keys": map[string]any{
			"anon_key":     anon["key"],
			"service_key":  service["key"],
			"anon_key_id":  anon["id"],
			"service_key_id": service["id"],
		},
		"project": map[string]any{"name": body.ProjectName, "url": base},
		"note": "Store the service key securely now — it is shown only once and grants full data access.",
	})
}

func (s *AdminStudio) handleOpenAPI(w http.ResponseWriter, r *http.Request) {
	base := "http://" + r.Host
	writeJSON(w, 200, s.app.api.OpenAPISpec(base))
}

// ---- auth --------------------------------------------------------------------

func (s *AdminStudio) handleRegister(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email    string         `json:"email"`
		Password string         `json:"password"`
		Metadata map[string]any `json:"metadata"`
	}
	if err := readJSON(w, r, &body); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	user, err := s.app.auth.Register(body.Email, body.Password, body.Metadata)
	if err != nil {
		errBadRequest(w, err.Error())
		return
	}
	s.app.events.Publish("user.created", map[string]any{"user_id": user["id"], "email": user["email"]})
	resp := map[string]any{"user": user}
	// verification architecture: without SMTP the link is in the activity log
	if m, err := s.app.db.QueryMap(`SELECT verification_token FROM _users WHERE id = ?`, user["id"]); err == nil {
		if tok, _ := m["verification_token"].(string); tok != "" {
			resp["verification_url"] = "/#/verify-email?token=" + tok
		}
	}
	writeJSON(w, 201, resp)
}

func (s *AdminStudio) handleLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := readJSON(w, r, &body); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	tokens, err := s.app.auth.Login(body.Email, body.Password, r.UserAgent(), r.RemoteAddr)
	if err != nil {
		errUnauthorized(w, err.Error())
		return
	}
	writeJSON(w, 200, tokens)
}

func (s *AdminStudio) handleRefresh(w http.ResponseWriter, r *http.Request) {
	var body struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := readJSON(w, r, &body); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	tokens, err := s.app.auth.Refresh(body.RefreshToken, r.UserAgent(), r.RemoteAddr)
	if err != nil {
		errUnauthorized(w, err.Error())
		return
	}
	writeJSON(w, 200, tokens)
}

func (s *AdminStudio) handleLogout(w http.ResponseWriter, r *http.Request) {
	var body struct {
		RefreshToken string `json:"refresh_token"`
	}
	_ = readJSON(w, r, &body)
	if body.RefreshToken == "" {
		errBadRequest(w, "refresh_token required")
		return
	}
	_ = s.app.auth.Logout(body.RefreshToken)
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *AdminStudio) handleMe(w http.ResponseWriter, r *http.Request) {
	ctx := authOf(r)
	if ctx.Kind != "user" {
		errUnauthorized(w, "user session required")
		return
	}
	user, err := s.app.users.Get(ctx.UserID)
	if err != nil {
		errNotFound(w, "user")
		return
	}
	if m, _, err2 := s.app.db.QueryMaps(`SELECT COUNT(*) AS n FROM _sessions WHERE user_id = ? AND expires_at > ?`, ctx.UserID, nowISO()); err2 == nil && len(m) > 0 {
		user["active_sessions"] = m[0]["n"]
	}
	writeJSON(w, 200, map[string]any{"user": user, "role": ctx.Role})
}

func (s *AdminStudio) handleUpdateMe(w http.ResponseWriter, r *http.Request) {
	ctx := authOf(r)
	if ctx.Kind != "user" {
		errUnauthorized(w, "user session required")
		return
	}
	var body struct {
		CurrentPassword string         `json:"current_password"`
		NewPassword     string         `json:"new_password"`
		Metadata        map[string]any `json:"metadata"`
	}
	if err := readJSON(w, r, &body); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	if body.NewPassword != "" {
		m, err := s.app.db.QueryMap(`SELECT password_hash FROM _users WHERE id = ?`, ctx.UserID)
		if err != nil || !argon2Verify(body.CurrentPassword, fmt.Sprintf("%v", m["password_hash"])) {
			errForbidden(w, "current password is incorrect")
			return
		}
		if err := s.app.users.Update(ctx.UserID, map[string]any{"password": body.NewPassword}); err != nil {
			errBadRequest(w, err.Error())
			return
		}
	}
	if body.Metadata != nil {
		if err := s.app.users.Update(ctx.UserID, map[string]any{"metadata": body.Metadata}); err != nil {
			errBadRequest(w, err.Error())
			return
		}
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *AdminStudio) handleVerifyEmail(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Token string `json:"token"`
	}
	if err := readJSON(w, r, &body); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	email, err := s.app.auth.VerifyEmail(body.Token)
	if err != nil {
		errBadRequest(w, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "email": email})
}

func (s *AdminStudio) handleResetRequest(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email string `json:"email"`
	}
	if err := readJSON(w, r, &body); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	_, _ = s.app.auth.RequestPasswordReset(body.Email)
	writeJSON(w, 200, map[string]any{"ok": true, "message": "if the account exists, a reset link was generated"})
}

func (s *AdminStudio) handleResetPassword(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Token       string `json:"token"`
		NewPassword string `json:"new_password"`
	}
	if err := readJSON(w, r, &body); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	if err := s.app.auth.ResetPassword(body.Token, body.NewPassword); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// ---- storage ------------------------------------------------------------------

func (s *AdminStudio) handleListBuckets(w http.ResponseWriter, r *http.Request) {
	buckets, err := s.app.storage.ListBuckets()
	if err != nil {
		errServer(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"buckets": buckets})
}

func (s *AdminStudio) handleCreateBucket(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name      string   `json:"name"`
		Public    bool     `json:"public"`
		MimeTypes []string `json:"mime_types"`
		MaxSize   int64    `json:"max_size"`
	}
	if err := readJSON(w, r, &body); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	bucket, err := s.app.storage.CreateBucket(body.Name, body.Public, body.MimeTypes, body.MaxSize)
	if err != nil {
		errBadRequest(w, err.Error())
		return
	}
	writeJSON(w, 201, bucket)
}

func (s *AdminStudio) handleUpdateBucket(w http.ResponseWriter, r *http.Request) {
	var fields map[string]any
	if err := readJSON(w, r, &fields); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	if err := s.app.storage.UpdateBucket(r.PathValue("id"), fields); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	bucket, _ := s.app.storage.GetBucket(r.PathValue("id"))
	writeJSON(w, 200, bucket)
}

func (s *AdminStudio) handleDeleteBucket(w http.ResponseWriter, r *http.Request) {
	if err := s.app.storage.DeleteBucket(r.PathValue("id")); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// storageUploadAllowed: authenticated users, service keys, dashboard roles.
func storageUploadAllowed(ctx *AuthContext) bool {
	if ctx.Kind == "device" || ctx.Kind == "anon" {
		return false
	}
	if ctx.Kind == "key" {
		return ctx.Role != "anonymous"
	}
	return true
}

func (s *AdminStudio) handleUpload(w http.ResponseWriter, r *http.Request) {
	ctx := authOf(r)
	if !storageUploadAllowed(ctx) {
		errForbidden(w, "uploads require authentication")
		return
	}
	limit := int64(s.app.cfg.Get().Storage.MaxUploadMB) << 20
	r.Body = http.MaxBytesReader(w, r.Body, limit+(1<<20))
	ctype := r.Header.Get("Content-Type")
	media, params, _ := mime.ParseMediaType(ctype)
	q := r.URL.Query()
	if strings.HasPrefix(media, "multipart/") {
		if err := r.ParseMultipartForm(32 << 20); err != nil {
			errBadRequest(w, "invalid multipart upload: "+err.Error())
			return
		}
		file, header, err := r.FormFile("file")
		if err != nil {
			errBadRequest(w, "multipart field 'file' is required")
			return
		}
		defer file.Close()
		name := header.Filename
		if n := r.FormValue("name"); n != "" {
			name = n
		}
		folder := r.FormValue("folder")
		bucket := r.FormValue("bucket")
		if bucket == "" {
			bucket = q.Get("bucket")
		}
		if bucket == "" {
			errBadRequest(w, "bucket is required (?bucket= or form field)")
			return
		}
		s.uploadAndRespond(w, bucket, folder, name, header.Header.Get("Content-Type"), file, ctx)
		return
	}
	// raw body upload
	name := r.Header.Get("X-File-Name")
	if name == "" {
		name = q.Get("name")
	}
	if name == "" {
		errBadRequest(w, "X-File-Name header or ?name= is required for raw uploads")
		return
	}
	bucket := q.Get("bucket")
	if bucket == "" {
		errBadRequest(w, "bucket is required (?bucket=)")
		return
	}
	folder := q.Get("folder")
	mime := ctype
	if mime == "" || mime == "application/octet-stream" {
		mime = ""
	}
	_ = params
	s.uploadAndRespond(w, bucket, folder, name, mime, r.Body, ctx)
}

func (s *AdminStudio) uploadAndRespond(w http.ResponseWriter, bucket, folder, name, mime string, rd io.Reader, ctx *AuthContext) {
	file, err := s.app.storage.Upload(uploadMeta{
		Bucket: bucket, Name: name, Folder: folder, Mime: mime, Ctx: ctx, Reader: rd,
	})
	if err != nil {
		errBadRequest(w, err.Error())
		return
	}
	s.app.events.Publish("storage.file_uploaded", map[string]any{
		"file_id": file["id"], "name": file["name"], "bucket": file["bucket"], "size": file["size"]})
	writeJSON(w, 201, file)
}

func (s *AdminStudio) handleUploadInit(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Bucket   string `json:"bucket"`
		Name     string `json:"name"`
		Mime     string `json:"mime"`
		Expected int64  `json:"expected_size"`
	}
	if err := readJSON(w, r, &body); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	up, err := s.app.storage.StartResumable(body.Bucket, body.Name, body.Mime, body.Expected, authOf(r))
	if err != nil {
		errBadRequest(w, err.Error())
		return
	}
	writeJSON(w, 201, up)
}

func (s *AdminStudio) handleUploadChunk(w http.ResponseWriter, r *http.Request) {
	upID := r.PathValue("upload_id")
	offset := int64(atoiDefault(r.URL.Query().Get("offset"), -1))
	if offset < 0 {
		errBadRequest(w, "?offset= is required")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	up, err := s.app.storage.AppendResumable(upID, offset, r.Body)
	if err != nil {
		errBadRequest(w, err.Error())
		return
	}
	writeJSON(w, 200, up)
}

func (s *AdminStudio) handleUploadComplete(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Folder string `json:"folder"`
	}
	_ = readJSON(w, r, &body)
	file, err := s.app.storage.CompleteResumable(r.PathValue("upload_id"), body.Folder, s.app.cfg.Get().JWT.Secret)
	if err != nil {
		errBadRequest(w, err.Error())
		return
	}
	s.app.events.Publish("storage.file_uploaded", map[string]any{
		"file_id": file["id"], "name": file["name"], "bucket": file["bucket"], "size": file["size"]})
	writeJSON(w, 201, file)
}

func (s *AdminStudio) handleDownload(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("file_id")
	file, err := s.app.storage.GetFile(id)
	if err != nil {
		errNotFound(w, "file")
		return
	}
	ctx := authOf(r)
	token := r.URL.Query().Get("token")
	if token != "" {
		if !s.app.storage.VerifySigned(s.app.cfg.Get().JWT.Secret, id, token) {
			errForbidden(w, "invalid or expired link")
			return
		}
	} else if !s.app.storage.CanDownload(file, ctx) {
		if ctx.Kind == "anon" {
			errUnauthorized(w, "private file: authentication or signed link required")
		} else {
			errForbidden(w, "you do not have access to this file")
		}
		return
	}
	f, err := s.app.storage.OpenFile(file)
	if err != nil {
		errNotFound(w, "file content")
		return
	}
	defer f.Close()
	mimeType := fmt.Sprintf("%v", file["mime"])
	disposition := "inline"
	if r.URL.Query().Get("dl") == "1" {
		disposition = "attachment"
	} else if !inList([]string{"image/jpeg", "image/png", "image/gif", "image/webp", "image/svg+xml",
		"video/mp4", "video/webm", "audio/mpeg", "audio/wav", "audio/ogg", "audio/webm",
		"application/pdf", "text/plain", "text/csv", "text/markdown", "application/json", "font/woff", "font/woff2"}, mimeType) {
		disposition = "attachment"
	}
	w.Header().Set("Content-Type", mimeType)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`%s; filename="%s"`, disposition, sanitizeName(fmt.Sprintf("%v", file["name"]))))
	st, _ := f.Stat()
	if st != nil {
		w.Header().Set("Content-Length", strconv.FormatInt(st.Size(), 10))
		w.Header().Set("Last-Modified", st.ModTime().UTC().Format(http.TimeFormat))
	}
	http.ServeContent(w, r, "", time.Time{}, f)
}

func (s *AdminStudio) handleSignURL(w http.ResponseWriter, r *http.Request) {
	ttl := time.Duration(atoiDefault(r.URL.Query().Get("expires"), 3600)) * time.Second
	if ttl <= 0 || ttl > 7*24*time.Hour {
		ttl = time.Hour
	}
	url, err := s.app.storage.SignedURL(s.app.cfg.Get().JWT.Secret, r.PathValue("file_id"), ttl)
	if err != nil {
		errNotFound(w, "file")
		return
	}
	writeJSON(w, 200, map[string]any{"url": url, "expires_at": time.Now().UTC().Add(ttl).Format(tsFormat)})
}

func (s *AdminStudio) handleListFiles(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := clamp(int64(atoiDefault(q.Get("limit"), 100)), 1, maxPageSize)
	offset := clamp(int64(atoiDefault(q.Get("offset"), 0)), 0, 1<<30)
	files, total, err := s.app.storage.ListFiles(q.Get("bucket"), q.Get("folder"), q.Get("search"), int(limit), int(offset))
	if err != nil {
		errServer(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"files": files, "total": total})
}

func (s *AdminStudio) handleRenameFile(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name   string `json:"name"`
		Folder string `json:"folder"`
	}
	if err := readJSON(w, r, &body); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	if err := s.app.storage.RenameFile(r.PathValue("id"), body.Name, body.Folder); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	file, _ := s.app.storage.GetFile(r.PathValue("id"))
	writeJSON(w, 200, file)
}

func (s *AdminStudio) handleDeleteFile(w http.ResponseWriter, r *http.Request) {
	ctx := authOf(r)
	file, err := s.app.storage.GetFile(r.PathValue("id"))
	if err != nil {
		errNotFound(w, "file")
		return
	}
	if !ctx.IsAdmin() && ctx.UserID != fmt.Sprintf("%v", file["uploaded_by"]) {
		errForbidden(w, "only the uploader or an administrator can delete this file")
		return
	}
	if err := s.app.storage.DeleteFile(r.PathValue("id")); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *AdminStudio) handleStorageStats(w http.ResponseWriter, r *http.Request) {
	stats, err := s.app.storage.Stats()
	if err != nil {
		errServer(w, err)
		return
	}
	writeJSON(w, 200, stats)
}

func (s *AdminStudio) handleFolders(w http.ResponseWriter, r *http.Request) {
	folders, err := s.app.storage.Folders(r.URL.Query().Get("bucket"))
	if err != nil {
		errServer(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"folders": folders})
}

// ---- realtime -------------------------------------------------------------------

func (s *AdminStudio) handleRealtimeWS(w http.ResponseWriter, r *http.Request) {
	s.app.realtime.ServeWS(w, r, authOf(r))
}

func (s *AdminStudio) handleRealtimeStats(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.app.realtime.Stats())
}

// ---- IoT ------------------------------------------------------------------------

func (s *AdminStudio) handleListDevices(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := clamp(int64(atoiDefault(q.Get("limit"), 100)), 1, maxPageSize)
	offset := clamp(int64(atoiDefault(q.Get("offset"), 0)), 0, 1<<30)
	devices, total, err := s.app.iot.ListDevices(q.Get("status"), q.Get("group"), q.Get("search"), int(limit), int(offset))
	if err != nil {
		errServer(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"devices": devices, "total": total})
}

func (s *AdminStudio) handleRegisterDevice(w http.ResponseWriter, r *http.Request) {
	var body struct {
		DeviceID string         `json:"device_id"`
		Name     string         `json:"name"`
		GroupID  string         `json:"group_id"`
		Metadata map[string]any `json:"metadata"`
	}
	if err := readJSON(w, r, &body); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	ctx := authOf(r)
	device, err := s.app.iot.Register(body.DeviceID, body.Name, body.GroupID, body.Metadata, ctx.Display())
	if err != nil {
		errBadRequest(w, err.Error())
		return
	}
	writeJSON(w, 201, device)
}

func (s *AdminStudio) handleGetDevice(w http.ResponseWriter, r *http.Request) {
	device, err := s.app.iot.GetDevice(r.PathValue("id"))
	if err != nil {
		errNotFound(w, "device")
		return
	}
	writeJSON(w, 200, device)
}

func (s *AdminStudio) handleUpdateDevice(w http.ResponseWriter, r *http.Request) {
	var fields map[string]any
	if err := readJSON(w, r, &fields); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	if err := s.app.iot.UpdateDevice(r.PathValue("id"), fields); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	device, _ := s.app.iot.GetDevice(r.PathValue("id"))
	writeJSON(w, 200, device)
}

func (s *AdminStudio) handleDeleteDevice(w http.ResponseWriter, r *http.Request) {
	if err := s.app.iot.DeleteDevice(r.PathValue("id")); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *AdminStudio) handleDeviceToken(w http.ResponseWriter, r *http.Request) {
	token, err := s.app.iot.RegenerateToken(r.PathValue("id"))
	if err != nil {
		errBadRequest(w, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"token": token})
}

func (s *AdminStudio) handleListGroups(w http.ResponseWriter, r *http.Request) {
	groups, err := s.app.iot.ListGroups()
	if err != nil {
		errServer(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"groups": groups})
}

func (s *AdminStudio) handleCreateGroup(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if err := readJSON(w, r, &body); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	group, err := s.app.iot.CreateGroup(body.Name, body.Description)
	if err != nil {
		errBadRequest(w, err.Error())
		return
	}
	writeJSON(w, 201, group)
}

func (s *AdminStudio) handleUpdateGroup(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Description string `json:"description"`
	}
	if err := readJSON(w, r, &body); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	if err := s.app.iot.UpdateGroup(r.PathValue("id"), body.Description); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *AdminStudio) handleDeleteGroup(w http.ResponseWriter, r *http.Request) {
	if err := s.app.iot.DeleteGroup(r.PathValue("id")); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *AdminStudio) handleTelemetry(w http.ResponseWriter, r *http.Request) {
	ctx := authOf(r)
	if ctx.Kind != "device" {
		errForbidden(w, "a device token is required (Authorization: Bearer obd_… or X-Device-Token)")
		return
	}
	var body map[string]any
	if err := readJSON(w, r, &body); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	if id, ok := body["device_id"].(string); ok && id != "" && id != ctx.DeviceID {
		errForbidden(w, "device_id does not match the authenticated device")
		return
	}
	if err := s.app.telemetry.Ingest(ctx.DeviceID, body, "http"); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	writeJSON(w, 202, map[string]any{"ok": true, "device_id": ctx.DeviceID, "ts": nowISO()})
}

func (s *AdminStudio) handleTelemetryBatch(w http.ResponseWriter, r *http.Request) {
	ctx := authOf(r)
	if ctx.Kind != "device" {
		errForbidden(w, "a device token is required")
		return
	}
	var body []map[string]any
	if err := readJSON(w, r, &body); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	if len(body) > 100 {
		errBadRequest(w, "batches are limited to 100 readings")
		return
	}
	accepted := 0
	for _, m := range body {
		if err := s.app.telemetry.Ingest(ctx.DeviceID, m, "http"); err == nil {
			accepted++
		}
	}
	writeJSON(w, 202, map[string]any{"ok": true, "accepted": accepted})
}

func (s *AdminStudio) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	ctx := authOf(r)
	if ctx.Kind != "device" {
		errForbidden(w, "a device token is required")
		return
	}
	s.app.iot.Heartbeat(ctx.DeviceID)
	writeJSON(w, 200, map[string]any{"ok": true, "status": "online", "server_time": nowISO()})
}

func (s *AdminStudio) handleTelemetryQuery(w http.ResponseWriter, r *http.Request) {
	ctx := authOf(r)
	device := r.PathValue("device_id")
	if !ctx.CanAccessDashboard() && !(ctx.Kind == "device" && ctx.DeviceID == device) {
		if ctx.Kind == "anon" {
			errUnauthorized(w, "")
		} else {
			errForbidden(w, "dashboard access required")
		}
		return
	}
	q := r.URL.Query()
	from := q.Get("from")
	to := q.Get("to")
	if from != "" {
		if t, err := parseTime(from); err == nil {
			from = t.Format(tsFormat)
		}
	}
	if to != "" {
		if t, err := parseTime(to); err == nil {
			to = t.Format(tsFormat)
		}
	}
	if q.Get("format") == "csv" {
		csvBytes, err := s.app.telemetry.ExportCSV(device, from, to, atoiDefault(q.Get("limit"), 10000))
		if err != nil {
			errBadRequest(w, err.Error())
			return
		}
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="telemetry-%s.csv"`, device))
		w.Write(csvBytes)
		return
	}
	interval := q.Get("interval")
	if interval != "" {
		var metrics []string
		for _, m := range strings.Split(q.Get("metrics"), ",") {
			if m = strings.TrimSpace(m); m != "" {
				metrics = append(metrics, m)
			}
		}
		rows, err := s.app.telemetry.QueryAggregated(device, from, to, interval, metrics)
		if err != nil {
			errBadRequest(w, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"series": rows, "interval": interval})
		return
	}
	limit := clamp(int64(atoiDefault(q.Get("limit"), 200)), 1, maxPageSize)
	offset := clamp(int64(atoiDefault(q.Get("offset"), 0)), 0, 1<<30)
	rows, err := s.app.telemetry.Query(device, from, to, int(limit), int(offset), q.Get("order"))
	if err != nil {
		errServer(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"records": rows})
}

func (s *AdminStudio) handleTelemetryMetrics(w http.ResponseWriter, r *http.Request) {
	keys, err := s.app.telemetry.MetricKeys(r.PathValue("device_id"))
	if err != nil {
		errServer(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"metrics": keys})
}

func (s *AdminStudio) handleListCommands(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := clamp(int64(atoiDefault(q.Get("limit"), 50)), 1, maxPageSize)
	offset := clamp(int64(atoiDefault(q.Get("offset"), 0)), 0, 1<<30)
	commands, total, err := s.app.iot.ListCommands(q.Get("device_id"), q.Get("status"), int(limit), int(offset))
	if err != nil {
		errServer(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"commands": commands, "total": total})
}

func (s *AdminStudio) handleCreateCommand(w http.ResponseWriter, r *http.Request) {
	var body struct {
		DeviceID   string `json:"device_id"`
		Command   string `json:"command"`
		Payload   any    `json:"payload"`
		TimeoutSec int    `json:"timeout_secs"`
	}
	if err := readJSON(w, r, &body); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	if body.DeviceID == "" || body.Command == "" {
		errBadRequest(w, "device_id and command are required")
		return
	}
	ctx := authOf(r)
	cmd, err := s.app.iot.CreateCommand(body.DeviceID, body.Command, body.Payload, ctx.Display(), body.TimeoutSec)
	if err != nil {
		errBadRequest(w, err.Error())
		return
	}
	writeJSON(w, 201, cmd)
}

func (s *AdminStudio) handleGetCommand(w http.ResponseWriter, r *http.Request) {
	cmd, err := s.app.iot.getCommand(r.PathValue("id"))
	if err != nil {
		errNotFound(w, "command")
		return
	}
	writeJSON(w, 200, cmd)
}

func (s *AdminStudio) handleAckCommand(w http.ResponseWriter, r *http.Request) {
	ctx := authOf(r)
	if ctx.Kind != "device" {
		errForbidden(w, "a device token is required")
		return
	}
	var body struct {
		Status   string `json:"status"`
		Response any    `json:"response"`
		Message  string `json:"message"`
	}
	if err := readJSON(w, r, &body); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	// a device may only acknowledge its own commands
	if m, err := s.app.db.QueryMap(`SELECT device_id FROM _commands WHERE id = ?`, r.PathValue("id")); err == nil {
		if fmt.Sprintf("%v", m["device_id"]) != ctx.DeviceID {
			errForbidden(w, "command belongs to a different device")
			return
		}
	}
	cmd, err := s.app.iot.AckCommand(r.PathValue("id"), ctx, body.Status, body.Response, body.Message)
	if err != nil {
		errBadRequest(w, err.Error())
		return
	}
	writeJSON(w, 200, cmd)
}

func (s *AdminStudio) handleDeviceWS(w http.ResponseWriter, r *http.Request) {
	ctx := authOf(r)
	if ctx.Kind != "device" {
		// plain HTTP response so curl shows a clear error
		writeErr(w, 401, "unauthorized", "a device token is required (?token=obd_…)")
		return
	}
	s.app.iot.ServeDeviceWS(w, r, ctx)
}

func (s *AdminStudio) handleIoTStats(w http.ResponseWriter, r *http.Request) {
	stats := s.app.iot.Stats()
	for k, v := range s.app.telemetry.Stats() {
		stats["telemetry_"+k] = v
	}
	writeJSON(w, 200, stats)
}

func (s *AdminStudio) handleListAlerts(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := clamp(int64(atoiDefault(q.Get("limit"), 50)), 1, maxPageSize)
	offset := clamp(int64(atoiDefault(q.Get("offset"), 0)), 0, 1<<30)
	alerts, total, err := s.app.telemetry.ListAlerts(q.Get("acknowledged"), int(limit), int(offset))
	if err != nil {
		errServer(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"alerts": alerts, "total": total})
}

func (s *AdminStudio) handleAckAlert(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		errBadRequest(w, "invalid alert id")
		return
	}
	if err := s.app.telemetry.AckAlert(id); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *AdminStudio) handleListRules(w http.ResponseWriter, r *http.Request) {
	rules, err := s.app.telemetry.ListRules()
	if err != nil {
		errServer(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"rules": rules})
}

func (s *AdminStudio) handleCreateRule(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name      string  `json:"name"`
		DeviceID  string  `json:"device_id"`
		Metric    string  `json:"metric"`
		Operator  string  `json:"operator"`
		Threshold float64 `json:"threshold"`
		Enabled   *bool   `json:"enabled"`
	}
	if err := readJSON(w, r, &body); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	enabled := true
	if body.Enabled != nil {
		enabled = *body.Enabled
	}
	rule, err := s.app.telemetry.CreateRule(body.Name, body.DeviceID, body.Metric, body.Operator, body.Threshold, enabled)
	if err != nil {
		errBadRequest(w, err.Error())
		return
	}
	writeJSON(w, 201, rule)
}

func (s *AdminStudio) handleDeleteRule(w http.ResponseWriter, r *http.Request) {
	if err := s.app.telemetry.DeleteRule(r.PathValue("id")); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *AdminStudio) handleMQTTStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.app.mqtt.Status())
}

func (s *AdminStudio) handleMQTTUpdate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled      *bool   `json:"enabled"`
		Mode         *string `json:"mode"`
		Host         *string `json:"host"`
		Port         *int    `json:"port"`
		URL          *string `json:"url"`
		Username     *string `json:"username"`
		Password     *string `json:"password"`
		Prefix       *string `json:"prefix"`
		KeepAliveSec *int    `json:"keep_alive_sec"`
	}
	if err := readJSON(w, r, &body); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	err := s.app.cfg.Update(func(c *Config) {
		if body.Enabled != nil {
			c.MQTT.Enabled = *body.Enabled
		}
		if body.Mode != nil {
			if *body.Mode != "builtin" && *body.Mode != "external" {
				return
			}
			c.MQTT.Mode = *body.Mode
		}
		if body.Host != nil {
			c.MQTT.Host = *body.Host
		}
		if body.Port != nil {
			c.MQTT.Port = *body.Port
		}
		if body.URL != nil {
			c.MQTT.URL = *body.URL
		}
		if body.Username != nil {
			c.MQTT.Username = *body.Username
		}
		if body.Password != nil && *body.Password != "" {
			c.MQTT.Password = *body.Password
		}
		if body.Prefix != nil && *body.Prefix != "" {
			c.MQTT.Prefix = *body.Prefix
		}
		if body.KeepAliveSec != nil && *body.KeepAliveSec > 0 {
			c.MQTT.KeepAliveSec = *body.KeepAliveSec
		}
	})
	if err != nil {
		errServer(w, err)
		return
	}
	if err := s.app.mqtt.Restart(); err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error(), "status": s.app.mqtt.Status()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "status": s.app.mqtt.Status()})
}

func (s *AdminStudio) handleMQTTRestart(w http.ResponseWriter, r *http.Request) {
	if err := s.app.mqtt.Restart(); err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error(), "status": s.app.mqtt.Status()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "status": s.app.mqtt.Status()})
}

func (s *AdminStudio) handleMQTTTest(w http.ResponseWriter, r *http.Request) {
	c := s.app.cfg.Get()
	if !c.MQTT.Enabled {
		writeJSON(w, 200, map[string]any{"ok": false, "error": "MQTT is disabled"})
		return
	}
	if c.MQTT.Mode != "external" {
		st := s.app.mqtt.Status()
		writeJSON(w, 200, map[string]any{"ok": st["running"] == true, "status": st})
		return
	}
	opts := mqtt.NewClientOptions().AddBroker(c.MQTT.URL).SetClientID("openbase-test-" + randomHex(4)).
		SetConnectTimeout(4 * time.Second)
	if c.MQTT.Username != "" {
		opts.SetUsername(c.MQTT.Username)
		opts.SetPassword(c.MQTT.Password)
	}
	client := mqtt.NewClient(opts)
	token := client.Connect()
	if token.WaitTimeout(5 * time.Second) && token.Error() == nil {
		client.Disconnect(100)
		writeJSON(w, 200, map[string]any{"ok": true})
		return
	}
	errMsg := "connection failed"
	if token.Error() != nil {
		errMsg = token.Error().Error()
	}
	writeJSON(w, 200, map[string]any{"ok": false, "error": errMsg})
}

// ---- tables & schema -------------------------------------------------------------

func (s *AdminStudio) handleListTables(w http.ResponseWriter, r *http.Request) {
	tables, err := s.app.schema.ListTables()
	if err != nil {
		errServer(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"tables": tables})
}

func (s *AdminStudio) handleCreateTable(w http.ResponseWriter, r *http.Request) {
	var spec CreateTableSpec
	if err := readJSON(w, r, &spec); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	info, err := s.app.schema.CreateTable(spec)
	if err != nil {
		errBadRequest(w, err.Error())
		return
	}
	s.app.log.Activity("schema.table_created", map[string]any{"table": spec.Name, "public_read": spec.PublicRead})
	writeJSON(w, 201, info)
}

func (s *AdminStudio) handleGetTable(w http.ResponseWriter, r *http.Request) {
	info, err := s.app.schema.GetTable(r.PathValue("t"))
	if err != nil {
		errNotFound(w, "table")
		return
	}
	writeJSON(w, 200, info)
}

func (s *AdminStudio) handleUpdateTable(w http.ResponseWriter, r *http.Request) {
	table := r.PathValue("t")
	var body struct {
		Rename      *string `json:"rename"`
		RESTEnabled *bool   `json:"rest_enabled"`
		Description *string `json:"description"`
	}
	if err := readJSON(w, r, &body); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	if body.Rename != nil && *body.Rename != "" {
		if err := s.app.schema.RenameTable(table, *body.Rename); err != nil {
			errBadRequest(w, err.Error())
			return
		}
		table = *body.Rename
	}
	if body.RESTEnabled != nil {
		if err := s.app.schema.SetRESTEnabled(table, *body.RESTEnabled); err != nil {
			errBadRequest(w, err.Error())
			return
		}
	}
	if body.Description != nil {
		if err := s.app.schema.SetDescription(table, *body.Description); err != nil {
			errBadRequest(w, err.Error())
			return
		}
	}
	info, _ := s.app.schema.GetTable(table)
	writeJSON(w, 200, info)
}

func (s *AdminStudio) handleDropTable(w http.ResponseWriter, r *http.Request) {
	if err := s.app.schema.DropTable(r.PathValue("t")); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	s.app.log.Security("schema.table_dropped", map[string]any{"table": r.PathValue("t")})
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *AdminStudio) handleAddColumn(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name     string `json:"name"`
		Type     string `json:"type"`
		Nullable bool   `json:"nullable"`
		Default  any    `json:"default"`
	}
	if err := readJSON(w, r, &body); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	if err := s.app.schema.AddColumn(r.PathValue("t"), body.Name, body.Type, body.Nullable, body.Default); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	info, _ := s.app.schema.GetTable(r.PathValue("t"))
	writeJSON(w, 200, info)
}

func (s *AdminStudio) handleDropColumn(w http.ResponseWriter, r *http.Request) {
	if err := s.app.schema.DropColumn(r.PathValue("t"), r.PathValue("col")); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	info, _ := s.app.schema.GetTable(r.PathValue("t"))
	writeJSON(w, 200, info)
}

// adminRowsBrowse runs the query builder without policy conditions.
func (s *AdminStudio) adminRowsBrowse(w http.ResponseWriter, r *http.Request, table string) (map[string]any, bool) {
	if isInternalTable(table) || !validIdent(table) {
		errBadRequest(w, "invalid table")
		return nil, false
	}
	info, err := s.app.db.TableIntrospect(table)
	if err != nil {
		errBadRequest(w, "table does not exist")
		return nil, false
	}
	qb, err := newQueryBuilder(table, info, r.URL.Query())
	if err != nil {
		errBadRequest(w, err.Error())
		return nil, false
	}
	where := ""
	if len(qb.Where) > 0 {
		where = " WHERE " + strings.Join(qb.Where, " AND ")
	}
	var total int64
	_ = s.app.db.DB().QueryRow("SELECT COUNT(*) FROM "+quoteIdent(table)+where, qb.Args...).Scan(&total)
	rows, _, err := s.app.db.QueryMaps("SELECT * FROM "+quoteIdent(table)+where+" "+qb.Order+" LIMIT ? OFFSET ?",
		append(qb.Args, qb.Limit, qb.Offset)...)
	if err != nil {
		errBadRequest(w, err.Error())
		return nil, false
	}
	return map[string]any{"records": rows, "total": total, "columns": info.Columns}, true
}

func (s *AdminStudio) handleAdminRows(w http.ResponseWriter, r *http.Request) {
	resp, ok := s.adminRowsBrowse(w, r, r.PathValue("t"))
	if !ok {
		return
	}
	writeJSON(w, 200, resp)
}

func (s *AdminStudio) handleAdminRowCreate(w http.ResponseWriter, r *http.Request) {
	table := r.PathValue("t")
	if isInternalTable(table) || !validIdent(table) {
		errBadRequest(w, "invalid table")
		return
	}
	var body map[string]any
	if err := readJSON(w, r, &body); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	rv, err := s.app.schema.ValidateRecord(table, body, false)
	if err != nil {
		errBadRequest(w, err.Error())
		return
	}
	cols := make([]string, len(rv.Columns))
	ph := make([]string, len(rv.Columns))
	for i, c := range rv.Columns {
		cols[i] = quoteIdent(c)
		ph[i] = "?"
	}
	if _, err := s.app.db.Exec("INSERT INTO "+quoteIdent(table)+" ("+strings.Join(cols, ",")+") VALUES ("+strings.Join(ph, ",")+")", rv.Values...); err != nil {
		errBadRequest(w, translateSQLError(err))
		return
	}
	record := map[string]any{}
	for i, c := range rv.Columns {
		record[c] = normalizeDBValue(rv.Values[i])
	}
	s.app.api.afterChange(table, "insert", record)
	writeJSON(w, 201, record)
}

func (s *AdminStudio) adminRowByPK(w http.ResponseWriter, table, id string) (map[string]any, *TableInfo, string, bool) {
	info, err := s.app.db.TableIntrospect(table)
	if err != nil {
		errBadRequest(w, "table does not exist")
		return nil, nil, "", false
	}
	pk, err := pkColumn(info)
	if err != nil {
		errBadRequest(w, err.Error())
		return nil, nil, "", false
	}
	row, err := s.app.db.QueryMap("SELECT * FROM "+quoteIdent(table)+" WHERE "+quoteIdent(pk)+" = ? LIMIT 1",
		coerceFilterValue(infoCol(info, pk), id))
	if err != nil {
		errNotFound(w, "record")
		return nil, nil, "", false
	}
	return row, info, pk, true
}

func (s *AdminStudio) handleAdminRowUpdate(w http.ResponseWriter, r *http.Request) {
	table, id := r.PathValue("t"), r.PathValue("id")
	if isInternalTable(table) || !validIdent(table) {
		errBadRequest(w, "invalid table")
		return
	}
	row, info, pk, ok := s.adminRowByPK(w, table, id)
	if !ok {
		return
	}
	var body map[string]any
	if err := readJSON(w, r, &body); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	rv, err := s.app.schema.ValidateRecord(table, body, true)
	if err != nil {
		errBadRequest(w, err.Error())
		return
	}
	sets := make([]string, len(rv.Columns))
	for i, c := range rv.Columns {
		sets[i] = quoteIdent(c) + " = ?"
	}
	args := append(rv.Values, coerceFilterValue(infoCol(info, pk), id))
	if _, err := s.app.db.Exec("UPDATE "+quoteIdent(table)+" SET "+strings.Join(sets, ",")+" WHERE "+quoteIdent(pk)+" = ?", args...); err != nil {
		errBadRequest(w, translateSQLError(err))
		return
	}
	merged := map[string]any{}
	for k, v := range row {
		merged[k] = v
	}
	for i, c := range rv.Columns {
		merged[c] = normalizeDBValue(rv.Values[i])
	}
	s.app.api.afterChange(table, "update", merged)
	writeJSON(w, 200, merged)
}

func (s *AdminStudio) handleAdminRowDelete(w http.ResponseWriter, r *http.Request) {
	table, id := r.PathValue("t"), r.PathValue("id")
	if isInternalTable(table) || !validIdent(table) {
		errBadRequest(w, "invalid table")
		return
	}
	row, info, pk, ok := s.adminRowByPK(w, table, id)
	if !ok {
		return
	}
	if _, err := s.app.db.Exec("DELETE FROM "+quoteIdent(table)+" WHERE "+quoteIdent(pk)+" = ?",
		coerceFilterValue(infoCol(info, pk), id)); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	s.app.api.afterChange(table, "delete", row)
	writeJSON(w, 200, map[string]any{"ok": true, "record": row})
}

func (s *AdminStudio) handleTableExport(w http.ResponseWriter, r *http.Request) {
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "csv"
	}
	data, ctype, err := s.app.schema.Export(r.PathValue("t"), format, atoiDefault(r.URL.Query().Get("limit"), 50000))
	if err != nil {
		errBadRequest(w, err.Error())
		return
	}
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.%s"`, r.PathValue("t"), format))
	w.Write(data)
}

func (s *AdminStudio) handleTableImport(w http.ResponseWriter, r *http.Request) {
	table := r.PathValue("t")
	if isInternalTable(table) || !validIdent(table) {
		errBadRequest(w, "invalid table")
		return
	}
	format := r.URL.Query().Get("format")
	var data []byte
	ctype := r.Header.Get("Content-Type")
	media, _, _ := mime.ParseMediaType(ctype)
	if strings.HasPrefix(media, "multipart/") {
		r.Body = http.MaxBytesReader(w, r.Body, 64<<20)
		if err := r.ParseMultipartForm(32 << 20); err != nil {
			errBadRequest(w, err.Error())
			return
		}
		file, _, err := r.FormFile("file")
		if err != nil {
			errBadRequest(w, "multipart field 'file' is required")
			return
		}
		defer file.Close()
		var buf bytes.Buffer
		if _, err := io.Copy(&buf, io.LimitReader(file, 64<<20)); err != nil {
			errBadRequest(w, err.Error())
			return
		}
		data = buf.Bytes()
		if format == "" {
			format = "csv"
		}
	} else {
		var body struct {
			Format string `json:"format"`
			Data   string `json:"data"`
		}
		if err := readJSON(w, r, &body); err != nil {
			errBadRequest(w, err.Error())
			return
		}
		if body.Format != "" {
			format = body.Format
		}
		if format == "" {
			format = "json"
		}
		data = []byte(body.Data)
	}
	inserted, err := s.app.schema.Import(table, format, data)
	if err != nil {
		errBadRequest(w, err.Error())
		return
	}
	s.app.log.Activity("schema.table_imported", map[string]any{"table": table, "rows": inserted, "format": format})
	writeJSON(w, 200, map[string]any{"ok": true, "inserted": inserted})
}

// ---- SQL editor -----------------------------------------------------------------

func (s *AdminStudio) handleSQL(w http.ResponseWriter, r *http.Request) {
	ctx := authOf(r)
	var body struct {
		SQL string `json:"sql"`
	}
	if err := readJSON(w, r, &body); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	if len(body.SQL) > maxSQLBatchBytes {
		errBadRequest(w, "SQL payload too large")
		return
	}
	if ctx.IsAdmin() || ctx.Role == "developer" {
		// full access
	} else {
		errForbidden(w, "SQL editor requires admin or developer role")
		return
	}
	stmts := splitSQLStatements(body.SQL)
	if len(stmts) == 0 {
		errBadRequest(w, "empty SQL")
		return
	}
	start := time.Now()
	results, err := s.app.db.ExecBatch(stmts)
	durMs := float64(time.Since(start).Microseconds()) / 1000
	totalRows := 0
	for _, res := range results {
		totalRows += len(res.Rows)
	}
	s.app.db.RecordQueryHistory(body.SQL, ctx.Display(), err == nil, durMs, totalRows, errStr(err))
	if err != nil {
		s.app.log.Warn("sql", "batch failed", map[string]any{"error": err.Error()})
		writeJSON(w, 400, map[string]any{
			"error": map[string]any{"code": "sql_error", "message": err.Error()},
			"results": results, "duration_ms": durMs,
		})
		return
	}
	// refresh table settings for any created tables + notify realtime subscribers
	seen := map[string]bool{}
	for _, stmt := range stmts {
		for _, t := range tablesFromStatement(stmt) {
			if seen[t] {
				continue
			}
			seen[t] = true
			if !isInternalTable(t) && s.app.db.TableExists(t) {
				s.app.schema.EnsureSettings(t)
			}
			s.app.realtime.publish("table:"+t, "sql", map[string]any{"sql": truncate(stmt, 200)})
		}
	}
	s.app.log.Activity("sql.executed", map[string]any{"statements": len(stmts), "duration_ms": durMs, "by": ctx.Display()})
	writeJSON(w, 200, map[string]any{"results": results, "duration_ms": durMs, "statements": len(stmts)})
}

func errStr(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func (s *AdminStudio) handleSQLHistory(w http.ResponseWriter, r *http.Request) {
	limit := clamp(int64(atoiDefault(r.URL.Query().Get("limit"), 50)), 1, 500)
	history, err := s.app.db.QueryHistory(int(limit))
	if err != nil {
		errServer(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"history": history})
}

func (s *AdminStudio) handleSavedQueries(w http.ResponseWriter, r *http.Request) {
	qs, err := s.app.db.Rows(`SELECT id, name, sql, created_at, updated_at FROM _saved_queries ORDER BY updated_at DESC`)
	if err != nil {
		errServer(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"queries": qs})
}

func (s *AdminStudio) handleSaveQuery(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name string `json:"name"`
		SQL  string `json:"sql"`
	}
	if err := readJSON(w, r, &body); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	if body.Name == "" || body.SQL == "" {
		errBadRequest(w, "name and sql are required")
		return
	}
	id := newID("sq")
	if _, err := s.app.db.Exec(`INSERT INTO _saved_queries (id, name, sql, created_at, updated_at) VALUES (?,?,?,?,?)`,
		id, body.Name, body.SQL, nowISO(), nowISO()); err != nil {
		errServer(w, err)
		return
	}
	writeJSON(w, 201, map[string]any{"id": id, "name": body.Name, "sql": body.SQL})
}

func (s *AdminStudio) handleDeleteSavedQuery(w http.ResponseWriter, r *http.Request) {
	if _, err := s.app.db.Exec(`DELETE FROM _saved_queries WHERE id = ?`, r.PathValue("id")); err != nil {
		errServer(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *AdminStudio) handleRelationships(w http.ResponseWriter, r *http.Request) {
	rels, err := s.app.schema.Relationships()
	if err != nil {
		errServer(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"relationships": rels})
}

func (s *AdminStudio) handleListMigrations(w http.ResponseWriter, r *http.Request) {
	migrations, err := s.app.db.UserMigrations()
	if err != nil {
		errServer(w, err)
		return
	}
	if migrations == nil {
		migrations = []map[string]any{}
	}
	internal, _ := s.app.db.Rows(`SELECT name, applied_at FROM _migrations WHERE kind = 'internal' ORDER BY id`)
	writeJSON(w, 200, map[string]any{"migrations": migrations, "internal": internal})
}

func (s *AdminStudio) handleCreateMigration(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name string `json:"name"`
		SQL  string `json:"sql"`
	}
	if err := readJSON(w, r, &body); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	if body.Name == "" || body.SQL == "" {
		errBadRequest(w, "name and sql are required")
		return
	}
	results, err := s.app.db.ApplyMigration(body.Name, body.SQL)
	if err != nil {
		writeJSON(w, 400, map[string]any{
			"error": map[string]any{"code": "migration_failed", "message": err.Error()},
			"results": results})
		return
	}
	// keep table settings fresh for created tables
	for _, stmt := range splitSQLStatements(body.SQL) {
		for _, t := range tablesFromStatement(stmt) {
			if !isInternalTable(t) && s.app.db.TableExists(t) {
				s.app.schema.EnsureSettings(t)
			}
		}
	}
	s.app.log.Activity("schema.migration_applied", map[string]any{"name": body.Name})
	writeJSON(w, 201, map[string]any{"ok": true, "results": results})
}

func (s *AdminStudio) handleDBStats(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.app.db.DBStats())
}

func (s *AdminStudio) handleIntegrityCheck(w http.ResponseWriter, r *http.Request) {
	quick := r.URL.Query().Get("quick") == "1"
	result, err := s.app.db.IntegrityCheck(quick)
	if err != nil {
		errServer(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": strings.TrimSpace(result) == "ok", "result": result})
}

// ---- backups -----------------------------------------------------------------

func (s *AdminStudio) handleListBackups(w http.ResponseWriter, r *http.Request) {
	backups, err := s.app.backups.List()
	if err != nil {
		errServer(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"backups": backups})
}

func (s *AdminStudio) handleCreateBackup(w http.ResponseWriter, r *http.Request) {
	name, err := s.app.backups.Create()
	if err != nil {
		errServer(w, err)
		return
	}
	writeJSON(w, 201, map[string]any{"ok": true, "name": name})
}

func (s *AdminStudio) handleRestoreBackup(w http.ResponseWriter, r *http.Request) {
	if err := s.app.backups.Restore(r.PathValue("name")); err != nil {
		errServer(w, err)
		return
	}
	s.app.realtime.publish("devices", "system.restored", nil)
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *AdminStudio) handleDeleteBackup(w http.ResponseWriter, r *http.Request) {
	if err := s.app.backups.Delete(r.PathValue("name")); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *AdminStudio) handleDownloadBackup(w http.ResponseWriter, r *http.Request) {
	path, err := s.app.backups.Path(r.PathValue("name"))
	if err != nil {
		errNotFound(w, "backup")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+r.PathValue("name")+`"`)
	http.ServeFile(w, r, path)
}

// ---- users / sessions / keys / roles / policies ---------------------------------

func (s *AdminStudio) handleAdminUsers(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := clamp(int64(atoiDefault(q.Get("limit"), 50)), 1, maxPageSize)
	offset := clamp(int64(atoiDefault(q.Get("offset"), 0)), 0, 1<<30)
	users, total, err := s.app.users.List(q.Get("search"), int(limit), int(offset))
	if err != nil {
		errServer(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"users": users, "total": total})
}

func (s *AdminStudio) handleAdminCreateUser(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email    string         `json:"email"`
		Password string         `json:"password"`
		Role     string         `json:"role"`
		Verified bool           `json:"email_verified"`
		Metadata map[string]any `json:"metadata"`
	}
	if err := readJSON(w, r, &body); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	if body.Role == "" {
		body.Role = "authenticated"
	}
	user, err := s.app.auth.registerUser(body.Email, body.Password, body.Role, body.Verified, body.Metadata)
	if err != nil {
		errBadRequest(w, err.Error())
		return
	}
	s.app.events.Publish("user.created", map[string]any{"user_id": user["id"], "email": user["email"], "by": authOf(r).Display()})
	writeJSON(w, 201, user)
}

func (s *AdminStudio) handleAdminGetUser(w http.ResponseWriter, r *http.Request) {
	user, err := s.app.users.Get(r.PathValue("id"))
	if err != nil {
		errNotFound(w, "user")
		return
	}
	writeJSON(w, 200, user)
}

func (s *AdminStudio) handleAdminUpdateUser(w http.ResponseWriter, r *http.Request) {
	ctx := authOf(r)
	var fields map[string]any
	if err := readJSON(w, r, &fields); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	target, err := s.app.users.Get(r.PathValue("id"))
	if err != nil {
		errNotFound(w, "user")
		return
	}
	// superadmin changes require superadmin; only superadmin can create superadmins
	if fields["role"] != nil {
		role, _ := fields["role"].(string)
		if role == "superadmin" && !ctx.IsSuperadmin() {
			errForbidden(w, "only a superadmin can assign the superadmin role")
			return
		}
		if fmt.Sprintf("%v", target["role"]) == "superadmin" && !ctx.IsSuperadmin() {
			errForbidden(w, "only a superadmin can modify a superadmin")
			return
		}
	}
	if fmt.Sprintf("%v", target["role"]) == "superadmin" && fields["disabled"] != nil && !ctx.IsSuperadmin() {
		errForbidden(w, "only a superadmin can disable a superadmin")
		return
	}
	if err := s.app.users.Update(r.PathValue("id"), fields); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	user, _ := s.app.users.Get(r.PathValue("id"))
	writeJSON(w, 200, user)
}

func (s *AdminStudio) handleAdminDeleteUser(w http.ResponseWriter, r *http.Request) {
	if err := s.app.users.Delete(r.PathValue("id"), authOf(r).UserID); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *AdminStudio) handleRevokeUserSessions(w http.ResponseWriter, r *http.Request) {
	n, err := s.app.users.RevokeUserSessions(r.PathValue("id"))
	if err != nil {
		errServer(w, err)
		return
	}
	s.app.log.Security("user.sessions_revoked", map[string]any{"user_id": r.PathValue("id"), "count": n})
	writeJSON(w, 200, map[string]any{"ok": true, "revoked": n})
}

func (s *AdminStudio) handleAdminSessions(w http.ResponseWriter, r *http.Request) {
	sessions, err := s.app.users.ListSessions()
	if err != nil {
		errServer(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"sessions": sessions})
}

func (s *AdminStudio) handleAdminRevokeSession(w http.ResponseWriter, r *http.Request) {
	if err := s.app.users.RevokeSession(r.PathValue("id")); err != nil {
		errServer(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *AdminStudio) handleListKeys(w http.ResponseWriter, r *http.Request) {
	keys, err := s.app.auth.ListAPIKeys()
	if err != nil {
		errServer(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"keys": keys})
}

func (s *AdminStudio) handleCreateKey(w http.ResponseWriter, r *http.Request) {
	ctx := authOf(r)
	var body struct {
		Name string `json:"name"`
		Role string `json:"role"`
	}
	if err := readJSON(w, r, &body); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	if body.Name == "" {
		errBadRequest(w, "name is required")
		return
	}
	if body.Role == "service" && !ctx.IsSuperadmin() {
		errForbidden(w, "only a superadmin can create service keys")
		return
	}
	key, err := s.app.auth.CreateAPIKey(body.Name, body.Role, ctx.UserID)
	if err != nil {
		errBadRequest(w, err.Error())
		return
	}
	writeJSON(w, 201, key)
}

func (s *AdminStudio) handleUpdateKey(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Disabled *bool `json:"disabled"`
	}
	if err := readJSON(w, r, &body); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	if body.Disabled != nil {
		if _, err := s.app.db.Exec(`UPDATE _api_keys SET disabled = ? WHERE id = ?`, boolInt(*body.Disabled), r.PathValue("id")); err != nil {
			errServer(w, err)
			return
		}
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *AdminStudio) handleDeleteKey(w http.ResponseWriter, r *http.Request) {
	if _, err := s.app.db.Exec(`DELETE FROM _api_keys WHERE id = ?`, r.PathValue("id")); err != nil {
		errServer(w, err)
		return
	}
	s.app.log.Security("apikey.deleted", map[string]any{"id": r.PathValue("id")})
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *AdminStudio) handleListRoles(w http.ResponseWriter, r *http.Request) {
	roles, err := s.app.perms.Roles()
	if err != nil {
		errServer(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"roles": roles})
}

func (s *AdminStudio) handleCreateRole(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name        string         `json:"name"`
		Description string         `json:"description"`
		Permissions map[string]any `json:"permissions"`
	}
	if err := readJSON(w, r, &body); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	if err := s.app.perms.CreateRole(body.Name, body.Description, body.Permissions); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"name": body.Name, "description": body.Description})
}

func (s *AdminStudio) handleDeleteRole(w http.ResponseWriter, r *http.Request) {
	if err := s.app.perms.DeleteRole(r.PathValue("name")); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *AdminStudio) handleListPolicies(w http.ResponseWriter, r *http.Request) {
	policies, err := s.app.perms.ListPolicies(r.URL.Query().Get("table"))
	if err != nil {
		errServer(w, err)
		return
	}
	if policies == nil {
		policies = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"policies": policies})
}

func (s *AdminStudio) handleCreatePolicy(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name       string      `json:"name"`
		Table      string      `json:"table"`
		Action     string      `json:"action"`
		AllowRoles []string    `json:"allow_roles"`
		Condition  *Condition  `json:"condition"`
		Priority   int         `json:"priority"`
	}
	if err := readJSON(w, r, &body); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	if body.Action == "" {
		body.Action = "read"
	}
	if body.Name == "" {
		body.Name = fmt.Sprintf("%s %s policy", body.Table, body.Action)
	}
	policy, err := s.app.perms.CreatePolicy(body.Name, body.Table, body.Action, body.AllowRoles, body.Condition, body.Priority)
	if err != nil {
		errBadRequest(w, err.Error())
		return
	}
	writeJSON(w, 201, policy)
}

func (s *AdminStudio) handleDeletePolicy(w http.ResponseWriter, r *http.Request) {
	if err := s.app.perms.DeletePolicy(r.PathValue("id")); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// ---- automation -------------------------------------------------------------------

func (s *AdminStudio) handleListWebhooks(w http.ResponseWriter, r *http.Request) {
	webhooks, err := s.app.webhooks.List()
	if err != nil {
		errServer(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"webhooks": webhooks})
}

func (s *AdminStudio) handleCreateWebhook(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name    string            `json:"name"`
		URL     string            `json:"url"`
		Events  []string          `json:"events"`
		Headers map[string]string `json:"headers"`
		Secret  string            `json:"secret"`
	}
	if err := readJSON(w, r, &body); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	webhook, err := s.app.webhooks.Create(body.Name, body.URL, body.Events, body.Headers, body.Secret)
	if err != nil {
		errBadRequest(w, err.Error())
		return
	}
	writeJSON(w, 201, webhook)
}

func (s *AdminStudio) handleUpdateWebhook(w http.ResponseWriter, r *http.Request) {
	var fields map[string]any
	if err := readJSON(w, r, &fields); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	if err := s.app.webhooks.Update(r.PathValue("id"), fields); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	webhook, _ := s.app.webhooks.Get(r.PathValue("id"))
	writeJSON(w, 200, webhook)
}

func (s *AdminStudio) handleDeleteWebhook(w http.ResponseWriter, r *http.Request) {
	if err := s.app.webhooks.Delete(r.PathValue("id")); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *AdminStudio) handleTestWebhook(w http.ResponseWriter, r *http.Request) {
	result, err := s.app.webhooks.Test(r.PathValue("id"))
	if err != nil {
		errNotFound(w, "webhook")
		return
	}
	writeJSON(w, 200, result)
}

func (s *AdminStudio) handleWebhookDeliveries(w http.ResponseWriter, r *http.Request) {
	deliveries, err := s.app.webhooks.Deliveries(r.PathValue("id"), 50)
	if err != nil {
		errServer(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"deliveries": deliveries})
}

func (s *AdminStudio) handleListJobs(w http.ResponseWriter, r *http.Request) {
	jobs, err := s.app.jobs.List()
	if err != nil {
		errServer(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"jobs": jobs})
}

func (s *AdminStudio) handleCreateJob(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name        string         `json:"name"`
		Kind        string         `json:"kind"`
		IntervalSec int            `json:"interval_sec"`
		RunAt       string         `json:"run_at"`
		Payload     map[string]any `json:"payload"`
		Enabled     *bool          `json:"enabled"`
	}
	if err := readJSON(w, r, &body); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	enabled := true
	if body.Enabled != nil {
		enabled = *body.Enabled
	}
	job, err := s.app.jobs.CreateJob(body.Name, body.Kind, body.IntervalSec, body.RunAt, body.Payload, enabled)
	if err != nil {
		errBadRequest(w, err.Error())
		return
	}
	writeJSON(w, 201, job)
}

func (s *AdminStudio) handleUpdateJob(w http.ResponseWriter, r *http.Request) {
	var fields map[string]any
	if err := readJSON(w, r, &fields); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	if err := s.app.jobs.Update(r.PathValue("id"), fields); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	job, _ := s.app.jobs.Get(r.PathValue("id"))
	writeJSON(w, 200, job)
}

func (s *AdminStudio) handleDeleteJob(w http.ResponseWriter, r *http.Request) {
	if err := s.app.jobs.Delete(r.PathValue("id")); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *AdminStudio) handleRunJob(w http.ResponseWriter, r *http.Request) {
	result, err := s.app.jobs.RunNow(r.PathValue("id"))
	if err != nil {
		errBadRequest(w, err.Error())
		return
	}
	writeJSON(w, 200, result)
}

func (s *AdminStudio) handleJobRuns(w http.ResponseWriter, r *http.Request) {
	runs, err := s.app.jobs.Runs(r.PathValue("id"), 50)
	if err != nil {
		errServer(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"runs": runs})
}

func (s *AdminStudio) handleBackgroundTasks(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"tasks": s.app.bg.Stats()})
}

// ---- monitoring / overview / settings ---------------------------------------------

func (s *AdminStudio) handleSystemHealth(w http.ResponseWriter, r *http.Request) {
	a := s.app
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	uptime := int64(time.Since(a.startedAt).Seconds())
	health := map[string]any{
		"version":      Version,
		"go_version":   runtime.Version(),
		"os":           runtime.GOOS,
		"arch":         runtime.GOARCH,
		"uptime_sec":   uptime,
		"goroutines":   runtime.NumGoroutine(),
		"heap_mb":      math.Round(float64(ms.HeapAlloc)/1048576*10) / 10,
		"sys_mb":       math.Round(float64(ms.Sys)/1048576*10) / 10,
		"gc_cycles":    ms.NumGC,
		"cpus":         runtime.NumCPU(),
		"requests":     a.reqTotal.Load(),
		"start_time":   a.startedAt.Format(tsFormat),
	}
	health["database"] = a.db.DBStats()
	if result, err := a.db.IntegrityCheck(true); err == nil {
		health["db_integrity"] = result
	}
	health["mqtt"] = a.mqtt.Status()
	health["realtime"] = map[string]any{
		"connections": func() int { st := a.realtime.Stats(); return st["connections"].(int) }(),
		"events_sent": func() int64 { st := a.realtime.Stats(); return st["events_sent"].(int64) }(),
	}
	writeJSON(w, 200, health)
}

func (s *AdminStudio) handleLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := clamp(int64(atoiDefault(q.Get("limit"), 100)), 1, 500)
	offset := clamp(int64(atoiDefault(q.Get("offset"), 0)), 0, 1<<30)
	source := q.Get("source")
	if q.Get("security") == "1" {
		source = "security"
	}
	logs, total, err := s.app.log.QueryLogs(q.Get("level"), source, q.Get("search"), int(limit), int(offset))
	if err != nil {
		errServer(w, err)
		return
	}
	if logs == nil {
		logs = []LogEntry{}
	}
	writeJSON(w, 200, map[string]any{"logs": logs, "total": total})
}

func (s *AdminStudio) handleRequestLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := clamp(int64(atoiDefault(q.Get("limit"), 100)), 1, 500)
	where := "1=1"
	args := []any{}
	if p := q.Get("path"); p != "" {
		where = "path LIKE ?"
		args = append(args, "%"+p+"%")
	}
	if sc := q.Get("status"); sc != "" {
		where += " AND status = ?"
		args = append(args, asInt64(sc))
	}
	logs, _, err := s.app.db.QueryMaps(`SELECT id, ts, method, path, status, duration_ms, ip, user_agent, COALESCE(user,'') AS user
		FROM _request_logs WHERE `+where+` ORDER BY id DESC LIMIT ?`,
		append(args, int(limit))...)
	if err != nil {
		errServer(w, err)
		return
	}
	if logs == nil {
		logs = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"logs": logs})
}

func (s *AdminStudio) handleOverview(w http.ResponseWriter, r *http.Request) {
	a := s.app
	name, _ := a.db.GetSetting("project_name")
	publicRegistration, _ := a.db.GetSetting("public_registration")
	users, verified, _ := a.users.CountUsers()
	tables, _ := a.schema.ListTables()
	tableCount, recordCount := 0, int64(0)
	for _, t := range tables {
		if !t.Internal {
			tableCount++
			recordCount += t.RowCount
		}
	}
	storage, _ := a.storage.Stats()
	iotStats := a.iot.Stats()
	telStats := a.telemetry.Stats()
	rtStats := a.realtime.Stats()
	since24h := time.Now().UTC().Add(-24 * time.Hour).Format(tsFormat)
	since7d := time.Now().UTC().AddDate(0, 0, -7).Format(tsFormat)
	var requestsToday, requests7d int64
	_ = a.db.DB().QueryRow(`SELECT COUNT(*) FROM _request_logs WHERE ts >= ?`,
		time.Now().UTC().Format("2006-01-02")+"T00:00:00.000Z").Scan(&requestsToday)
	_ = a.db.DB().QueryRow(`SELECT COUNT(*) FROM _request_logs WHERE ts >= ?`, since7d).Scan(&requests7d)
	requestsHourly := []map[string]any{}
	if rows, _, err := a.db.QueryMaps(`SELECT substr(ts,1,13) AS hour, COUNT(*) AS n FROM _request_logs
		WHERE ts >= ? GROUP BY hour ORDER BY hour`, since24h); err == nil {
		requestsHourly = rows
	}
	telemetryHourly := []map[string]any{}
	if rows, _, err := a.db.QueryMaps(`SELECT substr(ts,1,13) AS hour, COUNT(*) AS n FROM _telemetry
		WHERE ts >= ? GROUP BY hour ORDER BY hour`, since24h); err == nil {
		telemetryHourly = rows
	}
	activity := []map[string]any{}
	if rows, _, err := a.db.QueryMaps(`SELECT ts, source, message, COALESCE(meta,'') AS meta FROM _logs
		WHERE source IN ('activity','security') ORDER BY id DESC LIMIT 15`); err == nil {
		for _, row := range rows {
			row["meta"] = jsonMaybe(row["meta"])
			activity = append(activity, row)
		}
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	writeJSON(w, 200, map[string]any{
		"project": map[string]any{
			"name": name, "version": Version,
			"uptime_sec":     int64(time.Since(a.startedAt).Seconds()),
			"public_registration": publicRegistration != "false",
		},
		"users": map[string]any{"total": users, "verified": verified},
		"database": map[string]any{"tables": tableCount, "records": recordCount, "stats": a.db.DBStats()},
		"storage": storage,
		"iot": iotStats,
		"telemetry": telStats,
		"realtime": map[string]any{"connections": rtStats["connections"], "events_sent": rtStats["events_sent"]},
		"api": map[string]any{"requests_today": requestsToday, "requests_7d": requests7d, "total": a.reqTotal.Load()},
		"charts": map[string]any{
			"requests_hourly": requestsHourly,
			"telemetry_hourly": telemetryHourly,
		},
		"recent_activity": activity,
		"system": map[string]any{
			"go_version": runtime.Version(), "goroutines": runtime.NumGoroutine(),
			"heap_mb": math.Round(float64(ms.HeapAlloc)/1048576*10) / 10,
			"mqtt": a.mqtt.Status(),
		},
	})
}

func jsonMaybe(v any) map[string]any {
	s, _ := v.(string)
	if s == "" {
		return nil
	}
	var m map[string]any
	_ = json.Unmarshal([]byte(s), &m)
	return m
}

func (s *AdminStudio) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	a := s.app
	c := a.cfg.Get()
	name, _ := a.db.GetSetting("project_name")
	pubReg, _ := a.db.GetSetting("public_registration")
	writeJSON(w, 200, map[string]any{
		"project_name": name,
		"public_registration": pubReg != "false",
		"server": map[string]any{"port": c.Server.Port, "host": c.Server.Host,
			"read_timeout_sec": c.Server.ReadTimeoutSec, "write_timeout_sec": c.Server.WriteTimeoutSec},
		"storage": map[string]any{"dir": c.Storage.Dir, "max_upload_mb": c.Storage.MaxUploadMB},
		"jwt": map[string]any{"access_ttl_min": c.JWT.AccessTTLMin, "refresh_ttl_hours": c.JWT.RefreshTTLHours},
		"api": map[string]any{"rate_limit_rps": c.API.RateLimitRPS, "rate_limit_burst": c.API.RateLimitBurst,
			"request_log_days": c.API.RequestLogDays, "cors_origins": c.API.CorsOrigins},
		"mqtt": map[string]any{"enabled": c.MQTT.Enabled, "mode": c.MQTT.Mode, "host": c.MQTT.Host,
			"port": c.MQTT.Port, "url": c.MQTT.URL, "username": c.MQTT.Username,
			"password_configured": c.MQTT.Password != "", "prefix": c.MQTT.Prefix,
			"keep_alive_sec": c.MQTT.KeepAliveSec, "status": a.mqtt.Status()},
		"backup": map[string]any{"auto": c.Backup.Auto, "interval_hours": c.Backup.IntervalHours, "keep": c.Backup.Keep},
		"iot": map[string]any{"heartbeat_timeout_sec": c.IoT.HeartbeatTimeoutSec,
			"telemetry_retention_days": c.IoT.TelemetryRetentionDays, "command_timeout_sec": c.IoT.CommandTimeoutSec},
		"smtp": map[string]any{"enabled": c.SMTP.Enabled, "host": c.SMTP.Host, "port": c.SMTP.Port,
			"username": c.SMTP.Username, "from": c.SMTP.From, "password_configured": c.SMTP.Password != ""},
		"logging": map[string]any{"level": c.Logging.Level, "retention_days": c.Logging.RetentionDays},
		"version": Version,
	})
}

func (s *AdminStudio) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	a := s.app
	var body struct {
		ProjectName        *string   `json:"project_name"`
		PublicRegistration *bool     `json:"public_registration"`
		Storage            *struct {
			MaxUploadMB *int `json:"max_upload_mb"`
		} `json:"storage"`
		JWT *struct {
			AccessTTLMin    *int `json:"access_ttl_min"`
			RefreshTTLHours *int `json:"refresh_ttl_hours"`
		} `json:"jwt"`
		API *struct {
			RateLimitRPS    *int     `json:"rate_limit_rps"`
			RateLimitBurst *int     `json:"rate_limit_burst"`
			RequestLogDays *int     `json:"request_log_days"`
			CorsOrigins    []string `json:"cors_origins"`
		} `json:"api"`
		Backup *struct {
			Auto          *bool `json:"auto"`
			IntervalHours *int  `json:"interval_hours"`
			Keep          *int  `json:"keep"`
		} `json:"backup"`
		IoT *struct {
			HeartbeatTimeoutSec    *int `json:"heartbeat_timeout_sec"`
			TelemetryRetentionDays *int `json:"telemetry_retention_days"`
			CommandTimeoutSec      *int `json:"command_timeout_sec"`
		} `json:"iot"`
		SMTP *struct {
			Enabled  *bool   `json:"enabled"`
			Host     *string `json:"host"`
			Port     *int    `json:"port"`
			Username *string `json:"username"`
			Password *string `json:"password"`
			From     *string `json:"from"`
		} `json:"smtp"`
		Logging *struct {
			Level         *string `json:"level"`
			RetentionDays *int    `json:"retention_days"`
		} `json:"logging"`
	}
	if err := readJSON(w, r, &body); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	if body.ProjectName != nil && *body.ProjectName != "" {
		_ = a.db.SetSetting("project_name", *body.ProjectName)
	}
	if body.PublicRegistration != nil {
		v := "true"
		if !*body.PublicRegistration {
			v = "false"
		}
		_ = a.db.SetSetting("public_registration", v)
	}
	var cfgErr error
	_ = a.cfg.Update(func(c *Config) {
		if body.Storage != nil && body.Storage.MaxUploadMB != nil && *body.Storage.MaxUploadMB > 0 {
			c.Storage.MaxUploadMB = *body.Storage.MaxUploadMB
		}
		if body.JWT != nil {
			if body.JWT.AccessTTLMin != nil && *body.JWT.AccessTTLMin > 0 {
				c.JWT.AccessTTLMin = *body.JWT.AccessTTLMin
			}
			if body.JWT.RefreshTTLHours != nil && *body.JWT.RefreshTTLHours > 0 {
				c.JWT.RefreshTTLHours = *body.JWT.RefreshTTLHours
			}
		}
		if body.API != nil {
			if body.API.RateLimitRPS != nil && *body.API.RateLimitRPS > 0 {
				c.API.RateLimitRPS = *body.API.RateLimitRPS
			}
			if body.API.RateLimitBurst != nil && *body.API.RateLimitBurst > 0 {
				c.API.RateLimitBurst = *body.API.RateLimitBurst
			}
			if body.API.RequestLogDays != nil && *body.API.RequestLogDays > 0 {
				c.API.RequestLogDays = *body.API.RequestLogDays
			}
			if body.API.CorsOrigins != nil {
				c.API.CorsOrigins = body.API.CorsOrigins
			}
		}
		if body.Backup != nil {
			if body.Backup.Auto != nil {
				c.Backup.Auto = *body.Backup.Auto
			}
			if body.Backup.IntervalHours != nil && *body.Backup.IntervalHours > 0 {
				c.Backup.IntervalHours = *body.Backup.IntervalHours
			}
			if body.Backup.Keep != nil && *body.Backup.Keep > 0 {
				c.Backup.Keep = *body.Backup.Keep
			}
		}
		if body.IoT != nil {
			if body.IoT.HeartbeatTimeoutSec != nil && *body.IoT.HeartbeatTimeoutSec >= 10 {
				c.IoT.HeartbeatTimeoutSec = *body.IoT.HeartbeatTimeoutSec
			}
			if body.IoT.TelemetryRetentionDays != nil && *body.IoT.TelemetryRetentionDays > 0 {
				c.IoT.TelemetryRetentionDays = *body.IoT.TelemetryRetentionDays
			}
			if body.IoT.CommandTimeoutSec != nil && *body.IoT.CommandTimeoutSec >= 5 {
				c.IoT.CommandTimeoutSec = *body.IoT.CommandTimeoutSec
			}
		}
		if body.SMTP != nil {
			if body.SMTP.Enabled != nil {
				c.SMTP.Enabled = *body.SMTP.Enabled
			}
			if body.SMTP.Host != nil {
				c.SMTP.Host = *body.SMTP.Host
			}
			if body.SMTP.Port != nil {
				c.SMTP.Port = *body.SMTP.Port
			}
			if body.SMTP.Username != nil {
				c.SMTP.Username = *body.SMTP.Username
			}
			if body.SMTP.Password != nil && *body.SMTP.Password != "" {
				c.SMTP.Password = *body.SMTP.Password
			}
			if body.SMTP.From != nil {
				c.SMTP.From = *body.SMTP.From
			}
		}
		if body.Logging != nil {
			if body.Logging.Level != nil && inList([]string{"debug", "info", "warn", "error"}, *body.Logging.Level) {
				c.Logging.Level = *body.Logging.Level
			}
			if body.Logging.RetentionDays != nil && *body.Logging.RetentionDays > 0 {
				c.Logging.RetentionDays = *body.Logging.RetentionDays
			}
		}
	})
	a.log.Security("settings.updated", map[string]any{"by": authOf(r).Display()})
	if cfgErr != nil {
		errServer(w, cfgErr)
		return
	}
	s.handleGetSettings(w, r)
}

// ---- frontend -----------------------------------------------------------------

func (s *AdminStudio) serveAsset(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		data, err := frontendFS.ReadFile("frontend/" + name)
		if err != nil {
			errNotFound(w, "asset")
			return
		}
		ctype := mime.TypeByExtension(filepath.Ext(name))
		if ctype == "" {
			ctype = "application/octet-stream"
		}
		w.Header().Set("Content-Type", ctype)
		w.Header().Set("Cache-Control", "public, max-age=3600")
		w.Write(data)
	}
}

func (s *AdminStudio) handleIndex(w http.ResponseWriter, r *http.Request) {
	data, err := frontendFS.ReadFile("frontend/index.html")
	if err != nil {
		http.Error(w, "frontend not embedded", 500)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(data)
}

func (s *AdminStudio) handleAssets(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/assets/")
	name = strings.ReplaceAll(name, "..", "")
	data, err := frontendFS.ReadFile("frontend/assets/" + name)
	if err != nil {
		errNotFound(w, "asset")
		return
	}
	ctype := mime.TypeByExtension(filepath.Ext(name))
	if ctype == "" {
		ctype = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ctype)
	etag := `"` + fmt.Sprintf("%x", sha256.Sum256(data))[:32] + `"`
	w.Header().Set("ETag", etag)
	if strings.HasPrefix(ctype, "image/") || strings.HasPrefix(ctype, "font/") {
		w.Header().Set("Cache-Control", "public, max-age=3600")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Write(data)
}

// ============================================================================
// MAIN
// ============================================================================

func printBanner(a *Application) {
	c := a.cfg.Get()
	line := strings.Repeat("─", 52)
	dbSize := int64(0)
	if st, err := os.Stat(c.Database.Path); err == nil {
		dbSize = st.Size()
	}
	mqtt := "disabled (enable in IoT → MQTT)"
	if st := a.mqtt.Status(); st["enabled"].(bool) {
		mqtt = fmt.Sprintf("enabled (%s)", st["mode"])
	}
	fmt.Printf(`
%s
  ____                        ____                   _
 / __ \                      / __ \                 | |
| |  | |_ __   ___ _ __     | |  | |_   _  ___  ___| |_
| |  | | '_ \ / _ \ '_ \    | |  | | | | |/ _ \/ __| __|
| |__| | |_) |  __/ | | |   | |__| | |_| |  __/\__ \ |_
 \____/| .__/ \___|_| |_|    \____/ \__,_|\___||___/\__|
       | |        OpenBase v%s — Backend-as-a-Service
       |_|        One file. One executable. Your entire backend.
%s

  Dashboard : http://localhost:%d
  Admin API : http://localhost:%d/api
  Data dir  : %s
  Database  : %s (%s)
  MQTT      : %s
  Docs      : http://localhost:%d/docs

  First run? Open the dashboard to complete setup.
%s
`, line, Version, line, c.Server.Port, c.Server.Port, c.Data.Dir, c.Database.Path, humanBytes(dbSize), mqtt, c.Server.Port, line)
}

func main() {
	configPath := flag.String("config", "openbase.json", "path to openbase.json")
	portFlag := flag.Int("port", 0, "override server port")
	versionFlag := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *versionFlag {
		fmt.Printf("OpenBase %s (%s/%s, go %s)\n", Version, runtime.GOOS, runtime.GOARCH, runtime.Version())
		return
	}
	app, err := NewApp(*configPath, *portFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "openbase: failed to start: %v\n", err)
		os.Exit(1)
	}
	printBanner(app)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := app.Start(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "openbase: server error: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("\nopenbase: shutdown complete")
}
