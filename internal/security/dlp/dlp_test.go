package dlp

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/saintose1/mcp-guard/internal/config"
)

func newTestScanner(t *testing.T) *Scanner {
	t.Helper()
	s, err := NewScanner(config.DLPConfig{
		Enabled:          true,
		OutboundAction:   "redact",
		InboundAction:    "redact",
		EntropyThreshold: 3.8,
	})
	if err != nil {
		t.Fatalf("NewScanner failed: %v", err)
	}
	return s
}

func TestProviderSecretsAndEntropy(t *testing.T) {
	s := newTestScanner(t)

	// Construct test credentials synthetically so no static scanner flags literal tokens.
	openai := "sk-proj-" + "TestKeyAbCdEfGhIjKlMnOpQrStUvWxYz123456"
	anthropic := "sk-ant-" + "api03-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
	awsKey := "AKIA" + "IOSFODNN7EXAMPLE"
	ghPat := "ghp_" + "1234567890abcdefABCDEF1234567890abcd"
	googleKey := "AIza" + "SyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe"
	slackTok := "xoxb-" + "123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx"
	stripeKey := "sk_live_" + "51H8xYzAbCdEfGhIjKlMnOpQrSt"
	jwtTok := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
	highEntropyPwd := "password=Xy9!kL2#mN8$pQ4@vR7^wZ1*"
	lowEntropyPlaceholder := "password=changeme_example"

	input := strings.Join([]string{
		openai, anthropic, awsKey, ghPat, googleKey, slackTok, stripeKey, jwtTok,
		highEntropyPwd, lowEntropyPlaceholder,
	}, " | ")

	redacted, findings, changed := s.ScanAndRedactString(input, "test", true)
	if !changed {
		t.Fatalf("expected secrets to be redacted")
	}

	foundTypes := map[string]bool{}
	for _, f := range findings {
		foundTypes[f.Type] = true
	}

	expectedTypes := []string{
		"OPENAI_API_KEY",
		"ANTHROPIC_API_KEY",
		"AWS_ACCESS_KEY",
		"GITHUB_TOKEN",
		"GOOGLE_API_KEY",
		"SLACK_TOKEN",
		"STRIPE_SECRET_KEY",
		"JWT_TOKEN",
		"GENERIC_SECRET",
	}
	for _, typ := range expectedTypes {
		if !foundTypes[typ] {
			t.Errorf("expected DLP to detect %s; found=%v", typ, foundTypes)
		}
		if !strings.Contains(redacted, "[REDACTED:"+typ+"]") {
			t.Errorf("expected placeholder [REDACTED:%s] in output: %s", typ, redacted)
		}
	}

	// Low-entropy placeholder must NOT be redacted.
	if !strings.Contains(redacted, lowEntropyPlaceholder) {
		t.Errorf("low-entropy placeholder should not be falsely redacted: %s", redacted)
	}
}

func TestNestedJSONRedactionPreservesValidityWithMultilinePEM(t *testing.T) {
	s := newTestScanner(t)

	pem := "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA1234567890abcdef\n-----END RSA PRIVATE KEY-----"
	awsKey := "AKIA" + "IOSFODNN7EXAMPLE"

	payload, _ := json.Marshal(map[string]any{
		"content": []any{
			map[string]any{
				"type": "text",
				"text": "Credentials:\n" + pem + "\naws=" + awsKey,
			},
		},
		"meta": map[string]any{
			"api_key": "K9x!mP2$vL8@qR4#wN7^zT1*",
			"count":   42,
			"ok":      true,
		},
	})

	redacted, findings, changed, err := s.ScanAndRedactJSON(payload, "result", true)
	if err != nil {
		t.Fatalf("ScanAndRedactJSON failed: %v", err)
	}
	if !changed || len(findings) < 3 {
		t.Fatalf("expected >=3 findings and changed=true, got count=%d changed=%v", len(findings), changed)
	}

	// Verify output is 100% valid JSON with original structure preserved.
	var decoded map[string]any
	if err := json.Unmarshal(redacted, &decoded); err != nil {
		t.Fatalf("redacted JSON is invalid: %v\nraw=%s", err, string(redacted))
	}
	if strings.Contains(string(redacted), "BEGIN RSA PRIVATE KEY") || strings.Contains(string(redacted), awsKey) {
		t.Fatalf("raw secret leaked into redacted JSON: %s", string(redacted))
	}
	meta := decoded["meta"].(map[string]any)
	if meta["api_key"] != "[REDACTED:GENERIC_SECRET]" {
		t.Fatalf("expected api_key field redacted, got %v", meta["api_key"])
	}
	if meta["ok"] != true {
		t.Fatalf("expected boolean field preserved")
	}
}
