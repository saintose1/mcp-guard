package dlp

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/saintose1/mcp-guard/internal/config"
)

func TestDLPOverlapConsistencyDSNAndObjectKeys(t *testing.T) {
	// MG-074: redact=true and redact=false must report identical finding types even with overlapping custom rules.
	sc, err := NewScanner(config.DLPConfig{
		Enabled:          true,
		EntropyThreshold: 3.8,
		CustomPatterns: []config.CustomDLPPattern{
			{Name: "CUSTOM_OUTER", Pattern: `TOK_[A-Z0-9_]{12,}`, Severity: "high"},
			{Name: "CUSTOM_INNER", Pattern: `[A-Z0-9]{10,}`, Severity: "medium"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	input := "val=TOK_ABCDEF1234567890"
	_, fDetect, _ := sc.ScanAndRedactString(input, "arg", false)
	redacted, fRedact, ch := sc.ScanAndRedactString(input, "arg", true)
	if !ch || len(fDetect) != len(fRedact) || len(fDetect) == 0 || fDetect[0].Type != fRedact[0].Type {
		t.Fatalf("detect vs redact mismatch: detect=%+v redact=%+v out=%q", fDetect, fRedact, redacted)
	}

	// MG-075: real secret containing substring "dummy" must NOT be suppressed, while whole placeholder is ignored.
	realWithDummy := "password=x9K2dummy7Qp4Lm8Vz3Rn"
	if _, fs, _ := sc.ScanAndRedactString(realWithDummy, "cfg", false); len(fs) == 0 {
		t.Fatalf("real high-entropy secret containing 'dummy' substring was falsely suppressed")
	}
	if _, fs, _ := sc.ScanAndRedactString("password=your_api_key_here", "cfg", false); len(fs) != 0 {
		t.Fatalf("whole placeholder value was falsely flagged: %+v", fs)
	}

	// MG-076: DSN credentials and secret JSON object keys are detected and redacted without leaking key in Location.
	dsn := "postgres://admin:Sup3rS3cr3tP4ss!@db.internal:5432/prod"
	outDSN, dsnFindings, dsnCh := sc.ScanAndRedactString(dsn, "uri", true)
	if !dsnCh || len(dsnFindings) == 0 || strings.Contains(outDSN, "Sup3rS3cr3tP4ss!") {
		t.Fatalf("DSN credentials not redacted: ch=%v out=%q findings=%+v", dsnCh, outDSN, dsnFindings)
	}

	fakeGH := "ghp_" + "1234567890abcdefABCDEF1234567890abcd"
	rawObj := json.RawMessage(`{"` + fakeGH + `":"ok","num":9007199254740993}`)
	outObj, objFindings, objCh, err := sc.ScanAndRedactJSON(rawObj, "args", true)
	if err != nil || !objCh || len(objFindings) == 0 {
		t.Fatalf("secret in JSON object key missed: err=%v ch=%v findings=%+v", err, objCh, objFindings)
	}
	if strings.Contains(string(outObj), fakeGH) {
		t.Fatalf("secret key remained in redacted JSON: %s", string(outObj))
	}
	for _, f := range objFindings {
		if strings.Contains(f.Location, fakeGH) {
			t.Fatalf("secret key leaked into Finding.Location: %q", f.Location)
		}
	}
	if !strings.Contains(string(outObj), "9007199254740993") {
		t.Fatalf("64-bit integer precision lost during JSON redaction: %s", string(outObj))
	}
}

func FuzzDLPJSON(f *testing.F) {
	f.Add([]byte(`{"msg":"hello","id":9007199254740993}`))
	f.Add([]byte(`{"dsn":"postgres://u:Sup3rS3cr3tPass@h/db","arr":["plain"]}`))
	f.Add([]byte(`{"token":"550e8400-e29b-41d4-a716-446655440000"}`))
	sc, _ := NewScanner(config.DLPConfig{Enabled: true, EntropyThreshold: 3.8})
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 8192 || !json.Valid(raw) {
			return
		}
		out, fs1, ch, err := sc.ScanAndRedactJSON(raw, "root", true)
		if err != nil {
			return
		}
		if ch && !json.Valid(out) {
			t.Fatalf("redacted JSON is no longer valid: %s", string(out))
		}
		// Idempotence: running redaction a second time on already redacted output should not break JSON.
		if ch {
			out2, _, _, err2 := sc.ScanAndRedactJSON(out, "root", true)
			if err2 != nil || !json.Valid(out2) {
				t.Fatalf("second redaction pass failed: err=%v out=%s", err2, string(out2))
			}
		}
		_ = fs1
	})
}
