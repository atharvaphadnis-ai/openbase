// backend_test.go — OpenBase automated test suite.
//
// Covers: database initialization, SQL execution, automatic API generation,
// authentication, permissions & row-level policies, API keys, file storage and
// access control, IoT device registration/authentication, telemetry ingestion,
// MQTT integration (built-in broker, via the Eclipse Paho client), device and
// realtime WebSockets, commands & acknowledgements, webhooks, jobs and
// database backup/restore.

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"
)

// uploadMultipart POSTs a multipart file upload and returns (status, parsed body).
func uploadMultipart(t *testing.T, url, token, field, filename, ctype string, content []byte) (int, map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	h := textproto.MIMEHeader{}
	h.Set("Content-Disposition", fmt.Sprintf(`form-data; name="%s"; filename="%s"`, field, filename))
	if ctype != "" {
		h.Set("Content-Type", ctype)
	}
	fw, err := w.CreatePart(h)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	r, err := http.NewRequest("POST", url, &buf)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", w.FormDataContentType())
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out := map[string]any{}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

// writeTestConfig writes an openbase.json rooted at dir.
func writeTestConfig(t *testing.T, path, dir string, mqttEnabled bool, mqttPort int) {
	t.Helper()
	cfg := defaultConfig()
	cfg.Data.Dir = filepath.Join(dir, "data")
	cfg.Database.Path = filepath.Join(dir, "data", "openbase.db")
	cfg.Storage.Dir = filepath.Join(dir, "data", "storage")
	cfg.Backup.Dir = filepath.Join(dir, "data", "backups")
	cfg.Logging.File = filepath.Join(dir, "data", "logs", "openbase.log")
	cfg.JWT.Secret = "test-secret"
	cfg.MQTT.Enabled = mqttEnabled
	cfg.MQTT.Mode = "builtin"
	cfg.MQTT.Host = "127.0.0.1"
	cfg.MQTT.Port = mqttPort
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// newTestApp boots a full application on an ephemeral HTTP server.
func newTestApp(t *testing.T) (*Application, *httptest.Server) {
	return newTestAppMQTT(t, false, 0)
}

func newTestAppMQTT(t *testing.T, mqttEnabled bool, mqttPort int) (*Application, *httptest.Server) {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "openbase.json")
	writeTestConfig(t, cfgPath, dir, mqttEnabled, mqttPort)
	app, err := NewApp(cfgPath, 0)
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	ts := httptest.NewServer(app.Handler())
	t.Cleanup(func() {
		ts.Close()
		_ = app.Shutdown()
	})
	return app, ts
}

// req performs an HTTP request with an optional bearer token; returns status
// and the parsed body (map when JSON).
func req(t *testing.T, method, url, token string, body any) (int, map[string]any) {
	t.Helper()
	var rd *bytes.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	r, err := http.NewRequest(method, url, rd)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw := new(bytes.Buffer)
	_, _ = raw.ReadFrom(resp.Body)
	out := map[string]any{}
	if raw.Len() > 0 && strings.Contains(resp.Header.Get("Content-Type"), "json") {
		if err := json.Unmarshal(raw.Bytes(), &out); err != nil {
			t.Fatalf("invalid JSON response (%s %s): %s", method, url, raw.String())
		}
	}
	return resp.StatusCode, out
}

// setupApp completes first-run setup and logs in as the superadmin.
func setupApp(t *testing.T, ts *httptest.Server) map[string]any {
	t.Helper()
	status, body := req(t, "POST", ts.URL+"/api/setup", "", map[string]any{
		"project_name": "Test Project", "admin_email": "admin@openbase.test",
		"admin_password": "supersecret123",
	})
	if status != 201 {
		t.Fatalf("setup status %d: %v", status, body)
	}
	return body
}

func loginAs(t *testing.T, ts *httptest.Server, email, password string) (string, map[string]any) {
	t.Helper()
	status, body := req(t, "POST", ts.URL+"/api/auth/login", "", map[string]any{
		"email": email, "password": password,
	})
	if status != 200 {
		t.Fatalf("login status %d: %v", status, body)
	}
	access, _ := body["access_token"].(string)
	return access, body
}

func adminToken(t *testing.T, ts *httptest.Server) string {
	setupApp(t, ts)
	tok, _ := loginAs(t, ts, "admin@openbase.test", "supersecret123")
	return tok
}

// waitFor polls until fn returns true or the deadline passes.
func waitFor(t *testing.T, d time.Duration, fn func() bool) bool {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if fn() {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

// registerDevice creates a device through the API and returns its token.
func registerDevice(t *testing.T, ts *httptest.Server, token, deviceID string) string {
	t.Helper()
	status, body := req(t, "POST", ts.URL+"/api/iot/devices", token, map[string]any{
		"device_id": deviceID, "name": deviceID,
	})
	if status != 201 {
		t.Fatalf("register device status %d: %v", status, body)
	}
	tok, _ := body["token"].(string)
	return tok
}

// ---------------------------------------------------------------------------
// unit tests: hashing, JWT, SQL splitting, rate limiting
// ---------------------------------------------------------------------------

func TestArgon2HashVerify(t *testing.T) {
	h, err := argon2Hash("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$") {
		t.Fatalf("unexpected hash prefix: %s", h)
	}
	if argon2Verify("wrong password", h) {
		t.Fatal("argon2Verify accepted a wrong password")
	}
	if !argon2Verify("correct horse battery", h) {
		t.Fatal("argon2Verify rejected the correct password")
	}
	if _, err := argon2Hash("abc"); err == nil { // short password must error
		t.Fatal("expected error for short password")
	}
	// verify is constant with regard to hash parameters
	h2, _ := argon2Hash("another password 123")
	if argon2Verify("another password 123", h2) != true {
		t.Fatal("second hash failed")
	}
}

func TestJWTSignVerify(t *testing.T) {
	claims := JWTClaims{Sub: "usr_1", Role: "admin", Typ: "access", Sid: "ses_1",
		Iat: time.Now().Unix(), Exp: time.Now().Add(time.Hour).Unix()}
	tok, err := signJWT("secret", claims)
	if err != nil {
		t.Fatal(err)
	}
	got, err := verifyJWT("secret", tok)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if got.Sub != "usr_1" || got.Role != "admin" {
		t.Fatalf("claims mismatch: %+v", got)
	}
	if _, err := verifyJWT("other-secret", tok); err == nil {
		t.Fatal("verified with wrong secret")
	}
	// tampered payload
	parts := strings.Split(tok, ".")
	tampered := parts[0] + "." + b64url([]byte(`{"sub":"usr_2"}`)) + "." + parts[2]
	if _, err := verifyJWT("secret", tampered); err == nil {
		t.Fatal("verified a tampered token")
	}
	// expired
	expired := JWTClaims{Sub: "u", Typ: "access", Iat: time.Now().Add(-2 * time.Hour).Unix(),
		Exp: time.Now().Add(-time.Hour).Unix()}
	tokExp, _ := signJWT("secret", expired)
	if _, err := verifyJWT("secret", tokExp); err == nil {
		t.Fatal("verified an expired token")
	}
}

func TestSQLStatementSplitter(t *testing.T) {
	script := `-- a comment with a ; semicolon
CREATE TABLE t (a TEXT DEFAULT 'x;y');
INSERT INTO t VALUES ('it''s');
/* block ; comment */
UPDATE t SET a = "quote;inside" WHERE a = 1;
SELECT 1;
`
	stmts := splitSQLStatements(script)
	if len(stmts) != 4 {
		t.Fatalf("expected 4 statements, got %d: %q", len(stmts), stmts)
	}
	if !strings.Contains(stmts[1], "it''s") {
		t.Fatalf("escaped quote mishandled: %q", stmts[1])
	}
}

func TestRateLimiter(t *testing.T) {
	l := newRateLimiter()
	for i := 0; i < 5; i++ {
		if !l.Allow("k", 100, 5) {
			t.Fatalf("unexpected early rejection at %d", i)
		}
	}
	if l.Allow("k", 100, 5) {
		t.Fatal("6th request should be rejected by burst=5")
	}
	if !l.Allow("other", 100, 5) {
		t.Fatal("different key should be independent")
	}
}

// ---------------------------------------------------------------------------
// integration: setup, auth, users, sessions
// ---------------------------------------------------------------------------

func TestSetupAndAuthFlow(t *testing.T) {
	app, ts := newTestApp(t)

	// needs setup
	status, body := req(t, "GET", ts.URL+"/api/setup/status", "", nil)
	if status != 200 || body["needs_setup"] != true {
		t.Fatalf("needs_setup should be true: %v", body)
	}
	// second setup is rejected after completion
	setupApp(t, ts)
	status, body = req(t, "GET", ts.URL+"/api/setup/status", "", nil)
	if body["needs_setup"] != false {
		t.Fatalf("needs_setup should be false: %v", body)
	}
	status, _ = req(t, "POST", ts.URL+"/api/setup", "", map[string]any{
		"project_name": "x", "admin_email": "a@b.c", "admin_password": "supersecret123"})
	if status != 409 {
		t.Fatalf("second setup should 409, got %d", status)
	}

	// login with bad credentials
	status, _ = req(t, "POST", ts.URL+"/api/auth/login", "", map[string]any{
		"email": "admin@openbase.test", "password": "wrong-password"})
	if status != 401 {
		t.Fatalf("bad login should 401, got %d", status)
	}

	// good login
	access, loginBody := loginAs(t, ts, "admin@openbase.test", "supersecret123")
	refresh, _ := loginBody["refresh_token"].(string)
	if access == "" || refresh == "" {
		t.Fatal("missing tokens")
	}

	// me
	status, me := req(t, "GET", ts.URL+"/api/auth/me", access, nil)
	if status != 200 {
		t.Fatalf("me status %d: %v", status, me)
	}
	user, _ := me["user"].(map[string]any)
	if user["email"] != "admin@openbase.test" {
		t.Fatalf("me returned wrong user: %v", me)
	}

	// refresh rotates
	status, refreshed := req(t, "POST", ts.URL+"/api/auth/refresh", "", map[string]any{
		"refresh_token": refresh})
	if status != 200 {
		t.Fatalf("refresh status %d: %v", status, refreshed)
	}

	// old refresh token is invalidated
	status, _ = req(t, "POST", ts.URL+"/api/auth/refresh", "", map[string]any{
		"refresh_token": refresh})
	if status != 401 {
		t.Fatalf("reused refresh token should 401, got %d", status)
	}

	// logout revokes the session
	newAccess, _ := refreshed["access_token"].(string)
	newRefresh, _ := refreshed["refresh_token"].(string)
	status, _ = req(t, "POST", ts.URL+"/api/auth/logout", "", map[string]any{
		"refresh_token": newRefresh})
	if status != 200 {
		t.Fatalf("logout status %d", status)
	}
	status, _ = req(t, "GET", ts.URL+"/api/auth/me", newAccess, nil)
	if status != 401 {
		t.Fatalf("access token should be dead after logout, got %d", status)
	}

	// registration + verification architecture
	status, reg := req(t, "POST", ts.URL+"/api/auth/register", "", map[string]any{
		"email": "user@openbase.test", "password": "userpassword1"})
	if status != 201 {
		t.Fatalf("register status %d: %v", status, reg)
	}
	if _, ok := reg["verification_url"].(string); !ok {
		t.Fatal("expected a verification_url in the response (no SMTP configured)")
	}
	// password reset architecture
	status, _ = req(t, "POST", ts.URL+"/api/auth/reset-password-request", "", map[string]any{
		"email": "user@openbase.test"})
	if status != 200 {
		t.Fatalf("reset request status %d", status)
	}
	// the activity log contains the reset link for offline installs
	logs, _, err := app.db.QueryMaps(`SELECT message, meta FROM _logs WHERE source='activity' AND message='auth.reset_requested'`)
	if err != nil || len(logs) == 0 {
		t.Fatalf("reset link not logged: %v %v", logs, err)
	}

	// sessions listing requires admin
	adm, _ := loginAs(t, ts, "admin@openbase.test", "supersecret123")
	status, sessions := req(t, "GET", ts.URL+"/api/admin/sessions", adm, nil)
	if status != 200 {
		t.Fatalf("sessions status %d: %v", status, sessions)
	}
	if _, ok := sessions["sessions"].([]any); !ok {
		t.Fatalf("sessions list missing: %v", sessions)
	}
}

// ---------------------------------------------------------------------------
// integration: SQL editor + auto REST API + policies
// ---------------------------------------------------------------------------

func execSQL(t *testing.T, ts *httptest.Server, token, sql string) (int, map[string]any) {
	t.Helper()
	return req(t, "POST", ts.URL+"/api/sql", token, map[string]any{"sql": sql})
}

func TestSQLExecutionAndAutoAPI(t *testing.T) {
	_, ts := newTestApp(t)
	tok := adminToken(t, ts)

	// create a table using SQL (the acceptance path)
	status, body := execSQL(t, ts, tok, `CREATE TABLE sensors (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL,
		device_key TEXT UNIQUE NOT NULL,
		status TEXT DEFAULT 'offline',
		temperature REAL,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP
	); INSERT INTO sensors (name, device_key, temperature) VALUES ('dht22', 'key-1', 21.5);`)
	if status != 200 {
		t.Fatalf("sql status %d: %v", status, body)
	}
	results, _ := body["results"].([]any)
	if len(results) != 2 {
		t.Fatalf("expected 2 statement results, got %v", body)
	}

	// schema explorer sees the new table with detected columns
	status, tables := req(t, "GET", ts.URL+"/api/tables", tok, nil)
	if status != 200 {
		t.Fatalf("tables status %d", status)
	}
	found := false
	for _, tm := range tables["tables"].([]any) {
		m := tm.(map[string]any)
		if m["name"] == "sensors" {
			found = true
			if asInt64(m["columns"]) < 6 {
				t.Fatalf("columns not detected: %v", m)
			}
		}
	}
	if !found {
		t.Fatal("sensors table not listed in schema explorer")
	}

	// REST endpoints were generated (table introspection shows them)
	status, info := req(t, "GET", ts.URL+"/api/tables/sensors", tok, nil)
	if status != 200 {
		t.Fatalf("table info status %d", status)
	}
	endpoints, _ := info["endpoints"].([]any)
	if len(endpoints) != 5 {
		t.Fatalf("expected 5 generated endpoints, got %v", info)
	}

	// admin can insert through the generated API
	status, _ = req(t, "POST", ts.URL+"/api/data/sensors", tok, map[string]any{
		"name": "bmp280", "device_key": "key-2", "temperature": 19.0})
	if status != 201 {
		t.Fatalf("insert status %d", status)
	}

	// anonymous access is denied without a policy
	status, _ = req(t, "GET", ts.URL+"/api/data/sensors", "", nil)
	if status != 403 {
		t.Fatalf("anonymous should be 403, got %d", status)
	}

	// versioned alias works too
	status, _ = req(t, "GET", ts.URL+"/api/v1/data/sensors", "", nil)
	if status != 403 {
		t.Fatalf("anonymous v1 should be 403, got %d", status)
	}

	// create a public read policy
	status, _ = req(t, "POST", ts.URL+"/api/admin/policies", tok, map[string]any{
		"name": "public read", "table": "sensors", "action": "read",
		"allow_roles": []string{"anonymous", "authenticated"}})
	if status != 201 {
		t.Fatalf("policy status %d", status)
	}

	// anonymous can now read, with filters/sort/select
	status, list := req(t, "GET", ts.URL+"/api/data/sensors?select=name,temperature&temperature=lt.20.1&order=temperature.desc&count=exact", "", nil)
	if status != 200 {
		t.Fatalf("anon read status %d: %v", status, list)
	}
	records, _ := list["records"].([]any)
	if len(records) != 1 || asInt64(list["total"]) != 1 {
		t.Fatalf("filtered list wrong: %v", list)
	}
	rec := records[0].(map[string]any)
	if rec["name"] != "bmp280" {
		t.Fatalf("wrong record returned: %v", rec)
	}

	// validation: unknown columns rejected
	status, errBody := req(t, "POST", ts.URL+"/api/data/sensors", tok, map[string]any{
		"name": "x", "device_key": "k9", "nonexistent": 1})
	if status != 400 {
		t.Fatalf("unknown column should 400, got %d: %v", status, errBody)
	}

	// validation: NOT NULL enforced
	status, _ = req(t, "POST", ts.URL+"/api/data/sensors", tok, map[string]any{"name": "x"})
	if status != 400 {
		t.Fatalf("missing required field should 400, got %d", status)
	}

	// unique constraint mapped to friendly error
	status, _ = req(t, "POST", ts.URL+"/api/data/sensors", tok, map[string]any{
		"name": "dup", "device_key": "key-1"})
	if status != 400 {
		t.Fatalf("unique violation should 400, got %d", status)
	}

	// fetch one row, patch it, delete it
	status, one := req(t, "GET", ts.URL+"/api/data/sensors/2", "", nil)
	if status != 200 || one["name"] != "bmp280" {
		t.Fatalf("get by id failed: %d %v", status, one)
	}
	status, _ = req(t, "PATCH", ts.URL+"/api/data/sensors/2", tok, map[string]any{"temperature": 30.5})
	if status != 200 {
		t.Fatalf("patch status %d", status)
	}
	status, one = req(t, "GET", ts.URL+"/api/data/sensors/2", "", nil)
	if temp, _ := asFloat(one["temperature"]); temp != 30.5 {
		t.Fatalf("patch not applied: %v", one)
	}
	status, _ = req(t, "DELETE", ts.URL+"/api/data/sensors/2", tok, nil)
	if status != 200 {
		t.Fatalf("delete status %d", status)
	}
	status, _ = req(t, "GET", ts.URL+"/api/data/sensors/2", "", nil)
	if status != 404 {
		t.Fatalf("deleted row should 404, got %d", status)
	}
}

func TestRowLevelPolicies(t *testing.T) {
	_, ts := newTestApp(t)
	tok := adminToken(t, ts)
	execSQL(t, ts, tok, `CREATE TABLE notes (
		id TEXT PRIMARY KEY, body TEXT NOT NULL, owner_id TEXT NOT NULL);`)
	// policy: authenticated users only read/update their own rows
	status, _ := req(t, "POST", ts.URL+"/api/admin/policies", tok, map[string]any{
		"name": "own rows", "table": "notes", "action": "read",
		"allow_roles": []string{"authenticated"},
		"condition":   map[string]any{"field": "owner_id", "op": "eq", "value": "$user.id"},
	})
	if status != 201 {
		t.Fatalf("policy status %d", status)
	}

	// two users
	_, _ = req(t, "POST", ts.URL+"/api/auth/register", "", map[string]any{"email": "alice@x.io", "password": "password1"})
	_, _ = req(t, "POST", ts.URL+"/api/auth/register", "", map[string]any{"email": "bob@x.io", "password": "password2"})
	aliceTok, aliceBody := loginAs(t, ts, "alice@x.io", "password1")
	bobTok, bobBody := loginAs(t, ts, "bob@x.io", "password2")
	aliceID, _ := aliceBody["user"].(map[string]any)["id"].(string)
	bobID, _ := bobBody["user"].(map[string]any)["id"].(string)
	if aliceID == "" || bobID == "" {
		t.Fatal("missing user ids from login")
	}

	// no create policy → alice cannot insert
	status, _ = req(t, "POST", ts.URL+"/api/data/notes", aliceTok, map[string]any{"body": "a", "owner_id": aliceID})
	if status != 403 {
		t.Fatalf("create without policy should 403, got %d", status)
	}

	// admin inserts rows for both
	status, _ = req(t, "POST", ts.URL+"/api/data/notes", tok, map[string]any{"id": "n1", "body": "alice note", "owner_id": aliceID})
	if status != 201 {
		t.Fatalf("admin insert 1 failed: %d", status)
	}
	status, _ = req(t, "POST", ts.URL+"/api/data/notes", tok, map[string]any{"id": "n2", "body": "bob note", "owner_id": bobID})
	if status != 201 {
		t.Fatalf("admin insert 2 failed: %d", status)
	}

	// alice sees only her row
	status, list := req(t, "GET", ts.URL+"/api/data/notes", aliceTok, nil)
	if status != 200 {
		t.Fatalf("list status %d", status)
	}
	records := list["records"].([]any)
	if len(records) != 1 || records[0].(map[string]any)["body"] != "alice note" {
		t.Fatalf("row-level filter failed: %v", list)
	}

	// bob sees only his
	status, list = req(t, "GET", ts.URL+"/api/data/notes", bobTok, nil)
	if status != 200 {
		t.Fatalf("bob list status %d", status)
	}
	bobRecs := list["records"].([]any)
	if len(bobRecs) != 1 || bobRecs[0].(map[string]any)["body"] != "bob note" {
		t.Fatalf("bob row-level filter failed: %v", list)
	}

	// alice cannot fetch bob's row directly
	status, _ = req(t, "GET", ts.URL+"/api/data/notes/n2", aliceTok, nil)
	if status != 404 {
		t.Fatalf("cross-row access should 404, got %d", status)
	}

	// anonymous still blocked (policy requires authenticated)
	status, _ = req(t, "GET", ts.URL+"/api/data/notes", "", nil)
	if status != 403 {
		t.Fatalf("anonymous should be 403, got %d", status)
	}
}

func TestAPIKeysAndRoles(t *testing.T) {
	_, ts := newTestApp(t)
	tok := adminToken(t, ts)
	execSQL(t, ts, tok, `CREATE TABLE logs_t (id INTEGER PRIMARY KEY, msg TEXT);`)
	_, _ = req(t, "POST", ts.URL+"/api/admin/policies", tok, map[string]any{
		"table": "logs_t", "action": "read", "allow_roles": []string{"authenticated"}})

	// create an API key with the authenticated role
	status, keyResp := req(t, "POST", ts.URL+"/api/admin/keys", tok, map[string]any{
		"name": "ci-key", "role": "authenticated"})
	if status != 201 {
		t.Fatalf("key create %d: %v", status, keyResp)
	}
	key, _ := keyResp["key"].(string)

	// use the key via the apikey header
	r, _ := http.NewRequest("GET", ts.URL+"/api/data/logs_t", nil)
	r.Header.Set("apikey", key)
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("apikey read failed: %d", resp.StatusCode)
	}

	// the key never appears in listings
	status, keys := req(t, "GET", ts.URL+"/api/admin/keys", tok, nil)
	for _, k := range keys["keys"].([]any) {
		if strings.Contains(fmt.Sprint(k), key) {
			t.Fatal("raw key material leaked in listing")
		}
	}

	// service key bypasses policies entirely
	status, serviceKey := req(t, "POST", ts.URL+"/api/admin/keys", tok, map[string]any{
		"name": "svc", "role": "service"})
	if status != 201 {
		t.Fatalf("service key create: %d", status)
	}
	status, _ = req(t, "POST", ts.URL+"/api/data/logs_t", serviceKey["key"].(string), map[string]any{"msg": "hi"})
	if status != 201 {
		t.Fatalf("service key should bypass policies, got %d", status)
	}

	// disabled key is rejected
	keyID, _ := keyResp["id"].(string)
	status, _ = req(t, "PATCH", ts.URL+"/api/admin/keys/"+keyID, tok, map[string]any{"disabled": true})
	if status != 200 {
		t.Fatalf("disable key: %d", status)
	}
	r2, _ := http.NewRequest("GET", ts.URL+"/api/data/logs_t", nil)
	r2.Header.Set("apikey", key)
	resp2, err := http.DefaultClient.Do(r2)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != 403 {
		t.Fatalf("disabled key should be 403, got %d", resp2.StatusCode)
	}

	// developer role: dashboard yes, admin-only no
	_, _ = req(t, "POST", ts.URL+"/api/auth/register", "", map[string]any{"email": "dev@x.io", "password": "devpassword"})
	_, devLogin := loginAs(t, ts, "dev@x.io", "devpassword")
	devID, _ := devLogin["user"].(map[string]any)["id"].(string)
	req(t, "PATCH", ts.URL+"/api/admin/users/"+devID, tok, map[string]any{"role": "developer"})
	devTok, _ := loginAs(t, ts, "dev@x.io", "devpassword")
	status, _ = req(t, "GET", ts.URL+"/api/tables", devTok, nil)
	if status != 200 {
		t.Fatalf("developer should access the dashboard tables, got %d", status)
	}
	status, _ = req(t, "GET", ts.URL+"/api/admin/users", devTok, nil)
	if status != 403 {
		t.Fatalf("developer should be denied user admin, got %d", status)
	}

	// plain user: no dashboard
	_, _ = req(t, "POST", ts.URL+"/api/auth/register", "", map[string]any{"email": "p@x.io", "password": "plainpassword"})
	pTok, _ := loginAs(t, ts, "p@x.io", "plainpassword")
	status, _ = req(t, "GET", ts.URL+"/api/tables", pTok, nil)
	if status != 403 {
		t.Fatalf("plain user should be denied dashboard, got %d", status)
	}
}

// ---------------------------------------------------------------------------
// integration: storage
// ---------------------------------------------------------------------------

func TestStorageEngine(t *testing.T) {
	_, ts := newTestApp(t)
	tok := adminToken(t, ts)

	// buckets
	status, _ := req(t, "POST", ts.URL+"/api/storage/buckets", tok, map[string]any{"name": "public-imgs", "public": true})
	if status != 201 {
		t.Fatalf("public bucket status %d", status)
	}
	status, _ = req(t, "POST", ts.URL+"/api/storage/buckets", tok, map[string]any{"name": "private-data", "public": false})
	if status != 201 {
		t.Fatalf("private bucket status %d", status)
	}
	// duplicate rejected
	status, _ = req(t, "POST", ts.URL+"/api/storage/buckets", tok, map[string]any{"name": "public-imgs", "public": true})
	if status != 400 {
		t.Fatalf("duplicate bucket should 400, got %d", status)
	}

	// multipart upload to the public bucket
	upload := func(bucket, filename, ctype string, content []byte) (int, string, map[string]any) {
		status, out := uploadMultipart(t, ts.URL+"/api/storage/upload?bucket="+bucket, tok, "file", filename, ctype, content)
		id, _ := out["id"].(string)
		return status, id, out
	}
	status, pubID, pubFile := upload("public-imgs", "hello.txt", "text/plain", []byte("hello openbase storage"))
	if status != 201 {
		t.Fatalf("upload status %d: %v", status, pubFile)
	}
	status, privID, privFile := upload("private-data", "secret.txt", "text/plain", []byte("top secret"))
	if status != 201 {
		t.Fatalf("private upload status %d: %v", status, privFile)
	}

	// public download works anonymously
	resp, err := http.Get(ts.URL + "/api/storage/download/" + pubID)
	if err != nil {
		t.Fatal(err)
	}
	body := new(bytes.Buffer)
	_, _ = body.ReadFrom(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || body.String() != "hello openbase storage" {
		t.Fatalf("public download failed: %d %q", resp.StatusCode, body.String())
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("wrong content type: %s", ct)
	}

	// private download: anonymous rejected
	resp, err = http.Get(ts.URL + "/api/storage/download/" + privID)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("anonymous private download should 401, got %d", resp.StatusCode)
	}

	// signed URL grants anonymous access
	status, signed := req(t, "GET", ts.URL+"/api/storage/sign/"+privID, tok, nil)
	if status != 200 {
		t.Fatalf("sign status %d: %v", status, signed)
	}
	signedURL, _ := signed["url"].(string)
	resp, err = http.Get(ts.URL + signedURL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("signed download should 200, got %d", resp.StatusCode)
	}
	// tampered token rejected
	resp, err = http.Get(ts.URL + "/api/storage/download/" + privID + "?token=deadbeef-9999999999")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("tampered signed token should 403, got %d", resp.StatusCode)
	}

	// uploader (admin) can download the private file
	status, _ = req(t, "GET", ts.URL+"/api/storage/download/"+privID, tok, nil)
	if status != 200 {
		t.Fatalf("owner download failed: %d", status)
	}

	// another authenticated user cannot
	_, _ = req(t, "POST", ts.URL+"/api/auth/register", "", map[string]any{"email": "snoopy@x.io", "password": "snooping123"})
	snoopTok, _ := loginAs(t, ts, "snoopy@x.io", "snooping123")
	status, _ = req(t, "GET", ts.URL+"/api/storage/download/"+privID, snoopTok, nil)
	if status != 403 {
		t.Fatalf("other user private download should 403, got %d", status)
	}

	// renaming and metadata
	status, renamed := req(t, "PATCH", ts.URL+"/api/storage/files/"+privID, tok, map[string]any{
		"name": "renamed.txt", "folder": "docs/2026"})
	if status != 200 {
		t.Fatalf("rename status %d: %v", status, renamed)
	}
	if renamed["name"] != "renamed.txt" || renamed["folder"] != "docs/2026" {
		t.Fatalf("rename not applied: %v", renamed)
	}

	// HTML uploads are rejected (stored XSS protection)
	if code, _, _ := upload("public-imgs", "evil.html", "text/html", []byte("<script>alert(1)</script>")); code != 400 {
		t.Fatalf("HTML upload should be rejected, got %d", code)
	}

	// stats reflect the files
	status, stats := req(t, "GET", ts.URL+"/api/storage/stats", tok, nil)
	if status != 200 || asInt64(stats["files"]) < 2 {
		t.Fatalf("storage stats wrong: %v", stats)
	}

	// delete cleans up
	status, _ = req(t, "DELETE", ts.URL+"/api/storage/files/"+pubID, tok, nil)
	if status != 200 {
		t.Fatalf("delete status %d", status)
	}
	resp, err = http.Get(ts.URL + "/api/storage/download/" + pubID)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Fatalf("deleted file should 404, got %d", resp.StatusCode)
	}
}

func newMultipartWriterRemoved() {}// ---------------------------------------------------------------------------
// integration: IoT devices, telemetry, commands, alerts
// ---------------------------------------------------------------------------

func TestIoTDeviceFlows(t *testing.T) {
	_, ts := newTestApp(t)
	tok := adminToken(t, ts)
	_ = tok
	// device group
	status, grp := req(t, "POST", ts.URL+"/api/iot/groups", tok, map[string]any{
		"name": "home", "description": "home devices"})
	if status != 201 {
		t.Fatalf("group status %d: %v", status, grp)
	}
	status, grpList := req(t, "GET", ts.URL+"/api/iot/groups", tok, nil)
	if status != 200 || len(grpList["groups"].([]any)) != 1 {
		t.Fatalf("groups list wrong: %v", grpList)
	}

	// device registration returns a token exactly once
	status, dev := req(t, "POST", ts.URL+"/api/iot/devices", tok, map[string]any{
		"device_id": "neoguard_001", "name": "NeoGuard", "group_id": "home",
		"metadata": map[string]any{"firmware": "1.2.0"}})
	if status != 201 {
		t.Fatalf("device register %d: %v", status, dev)
	}
	dtok, _ := dev["token"].(string)
	if !strings.HasPrefix(dtok, "obd_") {
		t.Fatalf("device token format: %s", dtok)
	}
	status, devAgain := req(t, "GET", ts.URL+"/api/iot/devices/neoguard_001", tok, nil)
	if status != 200 || devAgain["status"] != "online" {
		t.Fatalf("device should be online after register: %v", devAgain)
	}

	// telemetry requires the device token
	status, _ = req(t, "POST", ts.URL+"/api/iot/telemetry", tok, map[string]any{"temperature": 1})
	if status != 403 {
		t.Fatalf("non-device telemetry should 403, got %d", status)
	}
	status, _ = req(t, "POST", ts.URL+"/api/iot/telemetry", "obd_invalid", map[string]any{"temperature": 1})
	if status != 403 {
		t.Fatalf("bad device token should 403, got %d", status)
	}

	// ingest telemetry
	status, _ = req(t, "POST", ts.URL+"/api/iot/telemetry", dtok, map[string]any{
		"device_id": "neoguard_001", "temperature": 36.5, "humidity": 62.0, "lux": 2150})
	if status != 202 {
		t.Fatalf("telemetry status %d", status)
	}
	// cross-device spoofing rejected
	status, _ = req(t, "POST", ts.URL+"/api/iot/telemetry", dtok, map[string]any{
		"device_id": "other_device", "temperature": 1})
	if status != 403 {
		t.Fatalf("spoofed device_id should 403, got %d", status)
	}
	// batched pipeline flushes
	if !waitFor(t, 2*time.Second, func() bool {
		_, q := req(t, "GET", ts.URL+"/api/iot/telemetry/neoguard_001?limit=10", tok, nil)
		recs, _ := q["records"].([]any)
		return len(recs) >= 1
	}) {
		t.Fatal("telemetry was not stored by the batch pipeline")
	}
	// metric discovery
	status, metrics := req(t, "GET", ts.URL+"/api/iot/telemetry/neoguard_001/metrics", tok, nil)
	if status != 200 {
		t.Fatalf("metrics status %d", status)
	}
	found := map[string]bool{}
	for _, m := range metrics["metrics"].([]any) {
		found[m.(string)] = true
	}
	if !found["temperature"] || !found["humidity"] || !found["lux"] {
		t.Fatalf("metrics not discovered: %v", metrics)
	}
	// aggregation query
	status, agg := req(t, "GET", ts.URL+"/api/iot/telemetry/neoguard_001?interval=1h&metrics=temperature", tok, nil)
	if status != 200 || len(agg["series"].([]any)) != 1 {
		t.Fatalf("aggregation failed: %d %v", status, agg)
	}
	if avg, _ := asFloat(agg["series"].([]any)[0].(map[string]any)["temperature"]); avg != 36.5 {
		t.Fatalf("aggregated value wrong: %v", agg)
	}

	// heartbeat keeps the device online
	status, _ = req(t, "POST", ts.URL+"/api/iot/heartbeat", dtok, nil)
	if status != 200 {
		t.Fatalf("heartbeat status %d", status)
	}

	// threshold alerts
	_, _ = req(t, "POST", ts.URL+"/api/iot/alert-rules", tok, map[string]any{
		"name": "fever", "device_id": "neoguard_001", "metric": "temperature",
		"operator": "gt", "threshold": 35.0})
	status, _ = req(t, "POST", ts.URL+"/api/iot/telemetry", dtok, map[string]any{"temperature": 38.0})
	if status != 202 {
		t.Fatalf("alert ingest status %d", status)
	}
	if !waitFor(t, 2*time.Second, func() bool {
		_, alerts := req(t, "GET", ts.URL+"/api/iot/alerts?acknowledged=false", tok, nil)
		return len(alerts["alerts"].([]any)) >= 1
	}) {
		t.Fatal("threshold alert was not raised")
	}

	// commands: create → device ack
	status, cmd := req(t, "POST", ts.URL+"/api/iot/commands", tok, map[string]any{
		"device_id": "neoguard_001", "command": "set_mode", "payload": map[string]any{"mode": "eco"}})
	if status != 201 {
		t.Fatalf("command status %d: %v", status, cmd)
	}
	cmdID, _ := cmd["id"].(string)
	if cmd["status"] != "pending" {
		t.Fatalf("command should start pending: %v", cmd)
	}
	// a different device cannot ack
	_, dev2 := req(t, "POST", ts.URL+"/api/iot/devices", tok, map[string]any{"device_id": "other_002", "name": "other"})
	dtok2, _ := dev2["token"].(string)
	status, _ = req(t, "POST", ts.URL+"/api/iot/commands/"+cmdID+"/ack", dtok2, map[string]any{"status": "success"})
	if status != 403 {
		t.Fatalf("foreign device ack should 403, got %d", status)
	}
	// the owner device acks
	status, acked := req(t, "POST", ts.URL+"/api/iot/commands/"+cmdID+"/ack", dtok, map[string]any{
		"status": "success", "response": map[string]any{"applied": true}})
	if status != 200 || acked["status"] != "success" {
		t.Fatalf("ack failed: %d %v", status, acked)
	}

	// command timeouts: create a command that can expire (covered in detail by
	// TestCommandTimeout) — here just verify history is queryable
	status, cmds := req(t, "GET", ts.URL+"/api/iot/commands?device_id=neoguard_001", tok, nil)
	if status != 200 || asInt64(cmds["total"]) < 1 {
		t.Fatalf("command history wrong: %v", cmds)
	}

	// device stats
	status, stats := req(t, "GET", ts.URL+"/api/iot/stats", tok, nil)
	if status != 200 || asInt64(stats["devices"]) < 2 {
		t.Fatalf("iot stats wrong: %v", stats)
	}
}

func TestCommandTimeout(t *testing.T) {
	app, ts := newTestApp(t)
	tok := adminToken(t, ts)
	_, dev := req(t, "POST", ts.URL+"/api/iot/devices", tok, map[string]any{"device_id": "tmo_001", "name": "tmo"})
	dtok, _ := dev["token"].(string)
	_ = dtok
	// create a command that is already expired
	status, cmd := req(t, "POST", ts.URL+"/api/iot/commands", tok, map[string]any{
		"device_id": "tmo_001", "command": "stale", "timeout_secs": 5})
	if status != 201 {
		t.Fatalf("command %d", status)
	}
	cmdID, _ := cmd["id"].(string)
	// force expire by backdating expires_at
	_, err := app.db.Exec(`UPDATE _commands SET expires_at = ? WHERE id = ?`,
		time.Now().UTC().Add(-time.Minute).Format(tsFormat), cmdID)
	if err != nil {
		t.Fatal(err)
	}
	app.iot.Sweep()
	status, out := req(t, "GET", ts.URL+"/api/iot/commands/"+cmdID, tok, nil)
	if status != 200 || out["status"] != "timeout" {
		t.Fatalf("command should be timed out after sweep: %v", out)
	}
}

// ---------------------------------------------------------------------------
// integration: realtime + device WebSockets
// ---------------------------------------------------------------------------

// wsRead reads one realtime protocol message.
func wsRead(t *testing.T, c *wsConn) map[string]any {
	t.Helper()
	_, data, err := c.ReadMessage()
	if err != nil {
		t.Fatalf("ws read: %v", err)
	}
	var msg map[string]any
	if err := json.Unmarshal(data, &msg); err != nil {
		t.Fatalf("ws message not JSON: %s", data)
	}
	return msg
}

func wsSend(t *testing.T, c *wsConn, v map[string]any) {
	t.Helper()
	b, _ := json.Marshal(v)
	if err := c.WriteText(b); err != nil {
		t.Fatalf("ws write: %v", err)
	}
}

func TestRealtimeWebSocket(t *testing.T) {
	_, ts := newTestApp(t)
	tok := adminToken(t, ts)
	execSQL(t, ts, tok, `CREATE TABLE events (id INTEGER PRIMARY KEY, label TEXT);`)
	_, _ = req(t, "POST", ts.URL+"/api/admin/policies", tok, map[string]any{
		"table": "events", "action": "read", "allow_roles": []string{"authenticated"}})

	wsURL := strings.Replace(ts.URL, "http://", "ws://", 1) + "/api/realtime"
	c, err := wsDial(wsURL, map[string]string{"Authorization": "Bearer " + tok})
	if err != nil {
		t.Fatalf("ws dial: %v", err)
	}
	defer c.Close()

	wsSend(t, c, map[string]any{"type": "subscribe", "channel": "table:events"})
	msg := wsRead(t, c)
	if msg["type"] != "subscribed" {
		t.Fatalf("subscribe reply: %v", msg)
	}

	// internal tables cannot be subscribed to
	wsSend(t, c, map[string]any{"type": "subscribe", "channel": "table:_users"})
	msg = wsRead(t, c)
	if msg["type"] != "error" {
		t.Fatalf("internal table subscribe should error: %v", msg)
	}

	// a change through the REST API streams to the subscriber
	go func() {
		time.Sleep(200 * time.Millisecond)
		_, _ = req(t, "POST", ts.URL+"/api/data/events", tok, map[string]any{"label": "ping"})
	}()
	msg = wsRead(t, c)
	if msg["type"] != "event" || msg["event"] != "insert" {
		t.Fatalf("expected insert event, got %v", msg)
	}
	if rec, _ := msg["data"].(map[string]any); rec["label"] != "ping" {
		t.Fatalf("event record wrong: %v", msg)
	}

	// ping/pong
	wsSend(t, c, map[string]any{"type": "ping"})
	msg = wsRead(t, c)
	if msg["type"] != "pong" {
		t.Fatalf("pong expected: %v", msg)
	}

	// unauthenticated subscription to a protected channel is rejected
	c2, err := wsDial(wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	wsSend(t, c2, map[string]any{"type": "subscribe", "channel": "devices"})
	msg = wsRead(t, c2)
	if msg["type"] != "error" {
		t.Fatalf("unauthenticated devices channel should error: %v", msg)
	}
}

func TestDeviceWebSocket(t *testing.T) {
	app, ts := newTestApp(t)
	tok := adminToken(t, ts)
	_, dev := req(t, "POST", ts.URL+"/api/iot/devices", tok, map[string]any{"device_id": "wsdev_001", "name": "wsdev"})
	dtok, _ := dev["token"].(string)

	wsURL := strings.Replace(ts.URL, "http://", "ws://", 1) + "/api/iot/ws?token=" + dtok
	c, err := wsDial(wsURL, nil)
	if err != nil {
		t.Fatalf("device ws dial: %v", err)
	}
	defer c.Close()

	// device connection marks it online
	if !waitFor(t, 2*time.Second, func() bool {
		m, err := app.iot.GetDevice("wsdev_001")
		return err == nil && m["status"] == "online"
	}) {
		t.Fatal("device did not come online after WS connect")
	}

	// telemetry through the WebSocket
	wsSend(t, c, map[string]any{"type": "telemetry", "data": map[string]any{"temperature": 20.5}})
	if !waitFor(t, 2*time.Second, func() bool {
		_, q := req(t, "GET", ts.URL+"/api/iot/telemetry/wsdev_001?limit=1", tok, nil)
		recs, _ := q["records"].([]any)
		return len(recs) >= 1
	}) {
		t.Fatal("ws telemetry was not ingested")
	}

	// a command created while connected is pushed to the device
	go func() {
		time.Sleep(200 * time.Millisecond)
		_, _ = req(t, "POST", ts.URL+"/api/iot/commands", tok, map[string]any{
			"device_id": "wsdev_001", "command": "reboot", "payload": map[string]any{"delay": 5}})
	}()
	msg := wsRead(t, c)
	if msg["type"] != "command" || msg["command"] != "reboot" {
		t.Fatalf("command push failed: %v", msg)
	}
	cmdID, _ := msg["id"].(string)

	// device acks over the same socket
	wsSend(t, c, map[string]any{"type": "ack", "command_id": cmdID, "status": "success",
		"response": map[string]any{"rebooting": true}})
	if !waitFor(t, 2*time.Second, func() bool {
		m, err := app.iot.getCommand(cmdID)
		return err == nil && m["status"] == "success"
	}) {
		t.Fatal("ws ack was not recorded")
	}

	// heartbeat over the socket
	wsSend(t, c, map[string]any{"type": "heartbeat"})
	msg = wsRead(t, c)
	if msg["type"] != "heartbeat_ack" {
		t.Fatalf("heartbeat ack: %v", msg)
	}
}

// ---------------------------------------------------------------------------
// integration: MQTT (built-in broker over the Paho client)
// ---------------------------------------------------------------------------

func TestMQTTIntegration(t *testing.T) {
	// pick a free port for the built-in broker
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mqttPort := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	app, ts := newTestAppMQTT(t, true, mqttPort)
	tok := adminToken(t, ts)
	if !waitFor(t, 3*time.Second, func() bool {
		st := app.mqtt.Status()
		return st["running"] == true
	}) {
		t.Fatal("built-in MQTT broker did not start")
	}

	// register a device
	status, dev := req(t, "POST", ts.URL+"/api/iot/devices", tok, map[string]any{
		"device_id": "mqttdev_001", "name": "mqtt device"})
	if status != 201 {
		t.Fatalf("device %d: %v", status, dev)
	}
	dtok, _ := dev["token"].(string)

	broker := fmt.Sprintf("tcp://127.0.0.1:%d", mqttPort)

	// unauthenticated connect is refused
	bad := mqtt.NewClientOptions().AddBroker(broker).SetClientID("bad").SetUsername("mqttdev_001").SetPassword("obd_wrong")
	badClient := mqtt.NewClient(bad)
	if tk := badClient.Connect(); tk.WaitTimeout(3*time.Second) && tk.Error() == nil {
		t.Fatal("broker accepted invalid credentials")
	}

	// authenticated connect
	opts := mqtt.NewClientOptions().
		AddBroker(broker).
		SetClientID("openbase-test").
		SetUsername("mqttdev_001").
		SetPassword(dtok).
		SetConnectTimeout(3 * time.Second)
	client := mqtt.NewClient(opts)
	if conn := client.Connect(); !conn.WaitTimeout(3*time.Second) || conn.Error() != nil {
		t.Fatalf("paho connect failed: %v", conn.Error())
	}
	defer client.Disconnect(100)

	// subscribe to the device's command topic
	cmdCh := make(chan string, 4)
	if sub := client.Subscribe("openbase/devices/mqttdev_001/commands", 1, func(_ mqtt.Client, m mqtt.Message) {
		cmdCh <- string(m.Payload())
	}); !sub.WaitTimeout(2*time.Second) || sub.Error() != nil {
		t.Fatalf("subscribe failed: %v", sub.Error())
	}

	// publish telemetry through MQTT → ingested by OpenBase
	payload, _ := json.Marshal(map[string]any{"temperature": 25.5, "humidity": 40})
	if pub := client.Publish("openbase/devices/mqttdev_001/telemetry", 1, false, payload); !pub.WaitTimeout(2*time.Second) || pub.Error() != nil {
		t.Fatalf("publish failed: %v", pub.Error())
	}
	if !waitFor(t, 3*time.Second, func() bool {
		_, q := req(t, "GET", ts.URL+"/api/iot/telemetry/mqttdev_001?limit=5", tok, nil)
		recs, _ := q["records"].([]any)
		return len(recs) >= 1
	}) {
		t.Fatal("MQTT telemetry was not ingested")
	}

	// a command created via HTTP arrives on the command topic
	_, cmd := req(t, "POST", ts.URL+"/api/iot/commands", tok, map[string]any{
		"device_id": "mqttdev_001", "command": "mqtt_cmd", "payload": map[string]any{"x": 1}})
	if cmd["status"] == nil {
		t.Fatalf("command create failed: %v", cmd)
	}
	select {
	case got := <-cmdCh:
		var m map[string]any
		_ = json.Unmarshal([]byte(got), &m)
		if m["command"] != "mqtt_cmd" {
			t.Fatalf("wrong command payload: %v", m)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("command was not delivered over MQTT")
	}

	// broker stats exposed through the API
	status, mqttStatus := req(t, "GET", ts.URL+"/api/iot/mqtt", tok, nil)
	if status != 200 || mqttStatus["running"] != true {
		t.Fatalf("mqtt status wrong: %v", mqttStatus)
	}

	// telemetry published by a foreign device is rejected (topic/credential mismatch)
	foreign := mqtt.NewClientOptions().
		AddBroker(broker).
		SetClientID("foreign").
		SetUsername("mqttdev_001").
		SetPassword(dtok)
	fc := mqtt.NewClient(foreign)
	if c := fc.Connect(); !c.WaitTimeout(2*time.Second) || c.Error() != nil {
		t.Fatalf("foreign connect: %v", c.Error())
	}
	if pub := fc.Publish("openbase/devices/other_device/telemetry", 1, false, payload); pub.WaitTimeout(2*time.Second) && pub.Error() != nil {
		t.Fatalf("unexpected publish error: %v", pub.Error())
	}
	fc.Disconnect(50)
	// the foreign telemetry must NOT appear
	time.Sleep(400 * time.Millisecond)
	_, q := req(t, "GET", ts.URL+"/api/iot/telemetry/other_device?limit=5", tok, nil)
	if recs, _ := q["records"].([]any); len(recs) != 0 {
		t.Fatal("telemetry from a device that only authenticated as another was accepted")
	}
}

// ---------------------------------------------------------------------------
// integration: webhooks, jobs, backups
// ---------------------------------------------------------------------------

func TestWebhooks(t *testing.T) {
	_, ts := newTestApp(t)
	tok := adminToken(t, ts)

	type delivery struct {
		event     string
		signature string
		body      map[string]any
	}
	got := make(chan delivery, 4)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d := delivery{event: r.Header.Get("X-OpenBase-Event"), signature: r.Header.Get("X-OpenBase-Signature")}
		_ = json.NewDecoder(r.Body).Decode(&d.body)
		got <- d
		w.WriteHeader(200)
	}))
	defer receiver.Close()

	// register a webhook for user events
	status, wh := req(t, "POST", ts.URL+"/api/admin/webhooks", tok, map[string]any{
		"name": "user hook", "url": receiver.URL, "events": []string{"user.*"}})
	if status != 201 {
		t.Fatalf("webhook create %d: %v", status, wh)
	}
	webhookID, _ := wh["id"].(string)
	secret, _ := wh["secret"].(string)

	// trigger: register a user
	_, _ = req(t, "POST", ts.URL+"/api/auth/register", "", map[string]any{
		"email": "hooked@x.io", "password": "password123"})

	select {
	case d := <-got:
		if d.event != "user.created" {
			t.Fatalf("wrong event: %s", d.event)
		}
		// verify the HMAC signature
		raw, _ := json.Marshal(d.body)
		want := "sha256=" + hmacSHA256Hex(secret, string(raw))
		if want != d.signature {
			t.Fatalf("signature mismatch:\nwant %s\ngot  %s", want, d.signature)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("webhook delivery did not arrive")
	}

	// delivery history is recorded
	if !waitFor(t, 3*time.Second, func() bool {
		_, h := req(t, "GET", ts.URL+"/api/admin/webhooks/"+webhookID+"/deliveries", tok, nil)
		dl, _ := h["deliveries"].([]any)
		return len(dl) >= 1
	}) {
		t.Fatal("webhook delivery not recorded in history")
	}

	// a non-matching event is not delivered
	before := len(got)
	_, _ = req(t, "GET", ts.URL+"/api/tables", tok, nil)
	time.Sleep(300 * time.Millisecond)
	if len(got) != before {
		// schema events shouldn't reach the user.* webhook
		t.Fatal("webhook received a non-subscribed event")
	}
}

func TestJobsAndBackgroundTasks(t *testing.T) {
	_, ts := newTestApp(t)
	tok := adminToken(t, ts)
	execSQL(t, ts, tok, `CREATE TABLE job_log (id INTEGER PRIMARY KEY, msg TEXT);`)

	// sql job
	status, job := req(t, "POST", ts.URL+"/api/admin/jobs", tok, map[string]any{
		"name": "log hello", "kind": "sql", "interval_sec": 3600,
		"payload": map[string]any{"sql": "INSERT INTO job_log (msg) VALUES ('ran')"}})
	if status != 201 {
		t.Fatalf("job create %d: %v", status, job)
	}
	jobID, _ := job["id"].(string)

	// run it now and verify the effect
	status, run := req(t, "POST", ts.URL+"/api/admin/jobs/"+jobID+"/run", tok, nil)
	if status != 200 || run["status"] != "success" {
		t.Fatalf("job run: %d %v", status, run)
	}
	if !waitFor(t, 2*time.Second, func() bool {
		_, q := req(t, "GET", ts.URL+"/api/data/job_log", tok, nil)
		recs, _ := q["records"].([]any)
		return len(recs) >= 1
	}) {
		t.Fatal("sql job had no effect")
	}
	// run history
	status, runs := req(t, "GET", ts.URL+"/api/admin/jobs/"+jobID+"/runs", tok, nil)
	if status != 200 || len(runs["runs"].([]any)) < 1 {
		t.Fatalf("job runs not recorded: %v", runs)
	}

	// http job with a bad URL fails and reports it
	status, badJob := req(t, "POST", ts.URL+"/api/admin/jobs", tok, map[string]any{
		"name": "bad http", "kind": "http", "interval_sec": 3600,
		"payload": map[string]any{"url": "http://127.0.0.1:1/nope"}})
	if status != 201 {
		t.Fatalf("bad job create: %d %v", status, badJob)
	}
	badID, _ := badJob["id"].(string)
	status, badRun := req(t, "POST", ts.URL+"/api/admin/jobs/"+badID+"/run", tok, nil)
	if status != 200 || badRun["status"] != "failed" {
		t.Fatalf("bad http job should fail cleanly: %d %v", status, badRun)
	}

	// backup job
	status, backupJob := req(t, "POST", ts.URL+"/api/admin/jobs", tok, map[string]any{
		"name": "auto backup", "kind": "backup", "interval_sec": 3600, "payload": map[string]any{}})
	if status != 201 {
		t.Fatalf("backup job: %d", status)
	}
	backupID, _ := backupJob["id"].(string)
	status, bkRun := req(t, "POST", ts.URL+"/api/admin/jobs/"+backupID+"/run", tok, nil)
	if status != 200 || bkRun["status"] != "success" {
		t.Fatalf("backup job run: %d %v", status, bkRun)
	}

	// system background tasks are exposed
	status, tasks := req(t, "GET", ts.URL+"/api/admin/background-tasks", tok, nil)
	if status != 200 || len(tasks["tasks"].([]any)) < 5 {
		t.Fatalf("background tasks missing: %v", tasks)
	}
}

func TestBackupRestore(t *testing.T) {
	_, ts := newTestApp(t)
	tok := adminToken(t, ts)
	execSQL(t, ts, tok, `CREATE TABLE keep (id INTEGER PRIMARY KEY, v TEXT);
		INSERT INTO keep (v) VALUES ('one'), ('two');`)
	// make a backup
	status, _ := req(t, "POST", ts.URL+"/api/admin/backups", tok, nil)
	if status != 201 {
		t.Fatalf("backup create %d", status)
	}
	status, list := req(t, "GET", ts.URL+"/api/admin/backups", tok, nil)
	backups, _ := list["backups"].([]any)
	if status != 200 || len(backups) != 1 {
		t.Fatalf("backup list wrong: %v", list)
	}
	name, _ := backups[0].(map[string]any)["name"].(string)

	// destroy data
	execSQL(t, ts, tok, `DELETE FROM keep;`)
	_, q := req(t, "GET", ts.URL+"/api/data/keep", tok, nil)
	recs, _ := q["records"].([]any)
	if len(recs) != 0 {
		t.Fatal("expected empty table after delete")
	}

	// restore and verify — the admin session existed at backup time, so the
	// current access token is valid again after the restore
	status, _ = req(t, "POST", ts.URL+"/api/admin/backups/"+name+"/restore", tok, nil)
	if status != 200 {
		t.Fatalf("restore failed: %d", status)
	}
	if !waitFor(t, 3*time.Second, func() bool {
		_, q := req(t, "GET", ts.URL+"/api/data/keep", tok, nil)
		recs, _ := q["records"].([]any)
		return len(recs) == 2
	}) {
		t.Fatal("restored table does not contain the original 2 rows")
	}
}

func TestIntegrityCheckAndDBStats(t *testing.T) {
	_, ts := newTestApp(t)
	tok := adminToken(t, ts)
	status, chk := req(t, "POST", ts.URL+"/api/admin/db/integrity-check", tok, nil)
	if status != 200 || chk["ok"] != true {
		t.Fatalf("integrity check failed: %v", chk)
	}
	status, stats := req(t, "GET", ts.URL+"/api/admin/db/stats", tok, nil)
	if status != 200 || stats["journal_mode"] != "WAL" {
		t.Fatalf("db stats wrong: %v", stats)
	}
	if asInt64(stats["page_size"]) == 0 {
		t.Fatal("page size not reported")
	}
}

func TestOpenAPIAndDocs(t *testing.T) {
	_, ts := newTestApp(t)
	tok := adminToken(t, ts)
	execSQL(t, ts, tok, `CREATE TABLE api_docs_t (id INTEGER PRIMARY KEY, v TEXT);`)
	resp, err := http.Get(ts.URL + "/api/openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var spec map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&spec); err != nil {
		t.Fatal(err)
	}
	if spec["openapi"] != "3.0.3" {
		t.Fatalf("openapi version wrong: %v", spec)
	}
	paths, _ := spec["paths"].(map[string]any)
	if _, ok := paths["/api/data/api_docs_t"]; !ok {
		t.Fatalf("generated table missing from OpenAPI: %v", paths)
	}
	if _, ok := paths["/api/auth/login"]; !ok {
		t.Fatal("auth endpoints missing from OpenAPI")
	}
	// docs redirect
	resp2, err := http.Get(ts.URL + "/docs")
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != 200 {
		t.Fatalf("docs page status %d", resp2.StatusCode)
	}
}

// ---------------------------------------------------------------------------
// integration: dashboard access control + CSV import/export
// ---------------------------------------------------------------------------

func TestCSVImportExport(t *testing.T) {
	_, ts := newTestApp(t)
	tok := adminToken(t, ts)
	execSQL(t, ts, tok, `CREATE TABLE imports (id INTEGER PRIMARY KEY, name TEXT, score REAL);`)

	csvData := "name,score\nalpha,1.5\nbeta,2.5\n"
	status, imp := req(t, "POST", ts.URL+"/api/admin/tables/imports/import?format=csv", tok, map[string]any{
		"format": "csv", "data": csvData})
	if status != 200 {
		t.Fatalf("csv import %d: %v", status, imp)
	}
	if asInt64(imp["inserted"]) != 2 {
		t.Fatalf("csv inserted wrong count: %v", imp)
	}
	// export as JSON
	r, _ := http.NewRequest("GET", ts.URL+"/api/admin/tables/imports/export?format=json", nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var rows []map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("export rows wrong: %d", len(rows))
	}
}

func TestUsersAdmin(t *testing.T) {
	_, ts := newTestApp(t)
	tok := adminToken(t, ts)
	// create a user through the admin API
	status, u := req(t, "POST", ts.URL+"/api/admin/users", tok, map[string]any{
		"email": "managed@x.io", "password": "managed123", "role": "developer"})
	if status != 201 {
		t.Fatalf("admin user create %d: %v", status, u)
	}
	uid, _ := u["id"].(string)
	// change the role
	status, _ = req(t, "PATCH", ts.URL+"/api/admin/users/"+uid, tok, map[string]any{"role": "authenticated"})
	if status != 200 {
		t.Fatalf("role update failed: %d", status)
	}
	// disable blocks login
	status, _ = req(t, "PATCH", ts.URL+"/api/admin/users/"+uid, tok, map[string]any{"disabled": true})
	if status != 200 {
		t.Fatalf("disable failed: %d", status)
	}
	status, _ = req(t, "POST", ts.URL+"/api/auth/login", "", map[string]any{
		"email": "managed@x.io", "password": "managed123"})
	if status != 401 {
		t.Fatalf("disabled user login should 401, got %d", status)
	}
	// listing and search
	status, list := req(t, "GET", ts.URL+"/api/admin/users?search=managed", tok, nil)
	if status != 200 || asInt64(list["total"]) != 1 {
		t.Fatalf("user search wrong: %v", list)
	}
	// delete
	status, _ = req(t, "DELETE", ts.URL+"/api/admin/users/"+uid, tok, nil)
	if status != 200 {
		t.Fatalf("delete user failed: %d", status)
	}
}
