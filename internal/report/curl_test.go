package report

import (
	"bytes"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestCurlGolden(t *testing.T) {
	t.Parallel()

	masker, err := NewEvidenceMasker(t.Context(), uuid.New(), staticSecretSource{
		secrets: []string{"tok-userA-001"},
	})
	if err != nil {
		t.Fatalf("NewEvidenceMasker() error = %v", err)
	}

	req := &HTTPRequest{
		Method: "GET",
		URL:    "https://api.example.com/orders/2",
		Headers: []Header{
			{Name: "Accept", Value: "application/json"},
		},
	}
	authInfo := &AuthContextInfoInput{
		Name:    "userA",
		Kind:    "bearer",
		Headers: []string{"Authorization"},
	}

	got := BuildCurlCommand(req, "userA", authInfo, masker) + "\n"
	wantBytes, err := os.ReadFile(filepath.Join("testdata", "curl_golden.txt"))
	if err != nil {
		t.Fatalf("read golden file: %v", err)
	}
	if got != string(wantBytes) {
		t.Errorf("curl output mismatch:\ngot:\n%s\nwant:\n%s", got, string(wantBytes))
	}
	if strings.Contains(got, "tok-userA-001") {
		t.Errorf("secret leaked in curl command")
	}

	t.Run("head_uses_head_flag", func(t *testing.T) {
		t.Parallel()
		headCmd := BuildCurlCommand(&HTTPRequest{Method: "HEAD", URL: "https://api.example.com/health"}, "anonymous", nil, masker)
		if !strings.Contains(headCmd, "--head") {
			t.Errorf("HEAD curl missing --head: %s", headCmd)
		}
		if strings.Contains(headCmd, "--request 'HEAD'") {
			t.Errorf("HEAD curl should not use --request HEAD: %s", headCmd)
		}
		if strings.Contains(headCmd, "--location") {
			t.Errorf("curl must not follow redirects: %s", headCmd)
		}
	})

	t.Run("anonymous_strips_credential_headers", func(t *testing.T) {
		t.Parallel()
		anonCmd := BuildCurlCommand(&HTTPRequest{
			Method: "GET",
			URL:    "https://api.example.com/public",
			Headers: []Header{
				{Name: "Accept", Value: "application/json"},
				{Name: "Authorization", Value: "****"},
				{Name: "Cookie", Value: "****"},
				{Name: "X-API-Key", Value: "****"},
			},
		}, "anonymous", nil, masker)
		for _, forbidden := range []string{"Authorization", "Cookie", "X-API-Key"} {
			if strings.Contains(anonCmd, forbidden) {
				t.Errorf("anonymous curl should not include %s: %s", forbidden, anonCmd)
			}
		}
	})
}

func TestCurlShellRoundTrip(t *testing.T) {
	t.Parallel()

	stubDir := t.TempDir()
	argvFile := filepath.Join(stubDir, "argv.bin")
	stdinFile := filepath.Join(stubDir, "stdin.bin")
	markerFile := filepath.Join(stubDir, "pwned")

	// POSIX stub curl that records all argv elements NUL-delimited and captures stdin when --data-binary @- is used.
	stubScript := `#!/bin/sh
: > "$WK_STUB_ARGV"
read_stdin=0
prev=""
for arg in "$@"; do
  printf '%s\0' "$arg" >> "$WK_STUB_ARGV"
  if [ "$prev" = "--data-binary" ] && [ "$arg" = "@-" ]; then
    read_stdin=1
  fi
  prev="$arg"
done
if [ "$read_stdin" = "1" ]; then
  cat > "$WK_STUB_STDIN"
fi
`
	stubPath := filepath.Join(stubDir, "curl")
	if err := os.WriteFile(stubPath, []byte(stubScript), 0o700); err != nil { //nolint:gosec // executable stub script in test TempDir.
		t.Fatalf("write stub curl: %v", err)
	}

	runStub := func(t *testing.T, cmdStr string) (args []string, stdinBytes []byte) {
		t.Helper()
		_ = os.Remove(argvFile)
		_ = os.Remove(stdinFile)
		cmd := exec.CommandContext(t.Context(), "sh", "-c", cmdStr) //nolint:gosec // test verifies POSIX shell quoting of generated curl command.
		cmd.Env = append(os.Environ(),
			"PATH="+stubDir+":"+os.Getenv("PATH"),
			"WK_STUB_ARGV="+argvFile,
			"WK_STUB_STDIN="+stdinFile,
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("sh -c failed: %v\noutput: %s\ncmd:\n%s", err, out, cmdStr)
		}
		rawArgv, err := os.ReadFile(argvFile) //nolint:gosec // reads file created in test TempDir.
		if err != nil {
			t.Fatalf("read stub argv: %v", err)
		}
		parts := bytes.Split(rawArgv, []byte{0})
		for _, p := range parts[:len(parts)-1] {
			args = append(args, string(p))
		}
		stdinBytes, _ = os.ReadFile(stdinFile) //nolint:gosec // reads file created in test TempDir.
		return args, stdinBytes
	}

	t.Run("shell_metacharacters_not_executed", func(t *testing.T) {
		rawURL := "https://api.example.com/items?q=' OR '1'='1&a=$(touch " + markerFile + ")"
		rawBody := "$(id)\n`touch " + markerFile + "`\nline2 'quoted' $HOME"
		req := &HTTPRequest{
			Method: "POST",
			URL:    rawURL,
			Headers: []Header{
				{Name: "Content-Type", Value: "text/plain"},
			},
			Body: &Body{
				Encoding: BodyEncodingUTF8,
				Content:  rawBody,
			},
		}
		authInfo := &AuthContextInfoInput{
			Name:    "userA",
			Kind:    "bearer",
			Headers: []string{"Authorization"},
		}
		curlCmd := BuildCurlCommand(req, "userA", authInfo, nil)
		args, _ := runStub(t, curlCmd)

		if _, err := os.Stat(markerFile); !os.IsNotExist(err) {
			t.Fatalf("shell command injection executed: marker file exists")
		}
		if gotMethod := findFlagValue(args, "--request"); gotMethod != "POST" {
			t.Errorf("method = %q, want POST", gotMethod)
		}
		if gotURL := args[len(args)-1]; gotURL != rawURL {
			t.Errorf("url = %q, want %q", gotURL, rawURL)
		}
		if gotBody := findFlagValue(args, "--data-binary"); gotBody != rawBody {
			t.Errorf("body = %q, want %q", gotBody, rawBody)
		}
		if !containsHeaderArg(args, "Authorization: {{auth:userA}}") {
			t.Errorf("missing Authorization placeholder in args: %v", args)
		}
	})

	t.Run("binary_base64_body_round_trip", func(t *testing.T) {
		rawBin := []byte{0x00, 0x01, 0x02, 'A', '\'', 0xff, '\n', 0x7f}
		req := &HTTPRequest{
			Method: "POST",
			URL:    "https://api.example.com/upload",
			Body: &Body{
				Encoding: BodyEncodingBase64,
				Content:  base64.StdEncoding.EncodeToString(rawBin),
			},
		}
		curlCmd := BuildCurlCommand(req, "anonymous", nil, nil)
		args, stdinBytes := runStub(t, curlCmd)

		if gotDataArg := findFlagValue(args, "--data-binary"); gotDataArg != "@-" {
			t.Errorf("--data-binary = %q, want @-", gotDataArg)
		}
		if !bytes.Equal(stdinBytes, rawBin) {
			t.Errorf("decoded binary body = %x, want %x", stdinBytes, rawBin)
		}
	})
}

func TestReproductionSteps(t *testing.T) {
	t.Parallel()

	p0, p1, p2 := 0, 1, 2
	timeoutErr := "timeout"
	exchanges := []Exchange{
		{
			Seq:         1,
			PlanIndex:   &p0,
			AuthContext: "userA",
			DurationMS:  12,
			Request:     &HTTPRequest{Method: "GET", URL: "https://api.example.com/orders/1"},
			Response:    &HTTPResponse{Status: 200},
		},
		{
			Seq:         2,
			PlanIndex:   &p1,
			AuthContext: "userB",
			DurationMS:  25,
			Request: &HTTPRequest{
				Method: "POST",
				URL:    "https://api.example.com/orders/1",
				Body:   &Body{Encoding: BodyEncodingUTF8, Content: "partial", Truncated: true},
			},
			Response: &HTTPResponse{Status: 200},
		},
		{
			Seq:         3,
			PlanIndex:   &p2,
			AuthContext: "anonymous",
			DurationMS:  5000,
			Request:     &HTTPRequest{Method: "GET", URL: "https://api.example.com/orders/1"},
			Response:    nil,
			Error:       &timeoutErr,
		},
	}

	planNotes := []string{"step one note", "step two note", "step three timeout note"}
	authInfos := map[string]AuthContextInfoInput{
		"userA": {Name: "userA", Kind: "bearer", Headers: []string{"Authorization"}},
		"userB": {Name: "userB", Kind: "bearer", Headers: []string{"Authorization"}},
	}

	steps := BuildReproductionSteps(exchanges, planNotes, authInfos, nil)
	if len(steps) != 3 {
		t.Fatalf("len(steps) = %d, want 3", len(steps))
	}
	for i, s := range steps {
		if s.Step != i+1 {
			t.Errorf("steps[%d].Step = %d, want %d", i, s.Step, i+1)
		}
		if s.Description != planNotes[i] {
			t.Errorf("steps[%d].Description = %q, want %q", i, s.Description, planNotes[i])
		}
	}
	if steps[1].Note == nil || !strings.Contains(*steps[1].Note, "切り詰め") {
		t.Errorf("steps[1].Note = %v, want truncation note", steps[1].Note)
	}
	if steps[2].Observed.Status != nil {
		t.Errorf("steps[2].Observed.Status = %v, want nil", steps[2].Observed.Status)
	}
	if steps[2].Observed.Error == nil || *steps[2].Observed.Error != "timeout" {
		t.Errorf("steps[2].Observed.Error = %v, want timeout", steps[2].Observed.Error)
	}
}

func findFlagValue(args []string, flag string) string {
	for i := 0; i < len(args)-1; i++ {
		if args[i] == flag {
			return args[i+1]
		}
	}
	return ""
}

func containsHeaderArg(args []string, want string) bool {
	for i := 0; i < len(args)-1; i++ {
		if args[i] == "--header" && args[i+1] == want {
			return true
		}
	}
	return false
}
