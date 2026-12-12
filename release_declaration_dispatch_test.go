package architecture_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestDeclarationDispatchStopsBeforeGitHubOnRefusal(t *testing.T) {
	script, err := filepath.Abs(".github/scripts/v3-candidate-dispatch.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"check", "dispatch", "dispatch-draft"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			files := map[string]string{
				"tool":    "#!/bin/sh\ncat > \"$CAPTURE\"\nexit 1\n",
				"gh":      "#!/bin/sh\ntouch \"$CALLED\"\nexit 99\n",
				"facts":   `{"candidate":{"mode":"v3"}}`,
				"attempt": `{"schema":"first","schema":"duplicate"}`,
			}
			for name, body := range files {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0700); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command("bash", script, mode, filepath.Join(dir, "tool"), filepath.Join(dir, "facts"), filepath.Join(dir, "attempt"))
			cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "CAPTURE="+filepath.Join(dir, "capture"), "CALLED="+filepath.Join(dir, "called"))
			if out, err := cmd.CombinedOutput(); err == nil {
				t.Fatalf("refusal succeeded: %s", out)
			}
			if _, err := os.Stat(filepath.Join(dir, "called")); !os.IsNotExist(err) {
				t.Fatalf("GitHub called after refusal: %v", err)
			}
			input, err := os.ReadFile(filepath.Join(dir, "capture"))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(input), files["attempt"]) {
				t.Fatalf("declaration normalized before validation: %s", input)
			}
		})
	}
}

func TestDeclarationDispatchUsesValidatedSnapshot(t *testing.T) {
	script, err := filepath.Abs(".github/scripts/v3-candidate-dispatch.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"check", "dispatch", "dispatch-draft", "changed-main", "draft-changed-main"} {
		t.Run(scenario, func(t *testing.T) {
			dir := t.TempDir()
			files := map[string]string{
				"tool":    "#!/bin/sh\ncat > \"$CAPTURE\"\nprintf '{\"outcome\":\"accepted\"}'\n",
				"gh":      "#!/bin/sh\nif [ \"$1\" = api ]; then printf '%s' \"$CURRENT\"; else cat > \"$DISPATCHED\"; fi\n",
				"facts":   `{"candidate":{"b_sequence":132,"b_tag":"v3.1.51","mode":"v3"},"commit":"source","remote_main":"source"}`,
				"attempt": `{"evidence_policy":"mvp-live-v1","schema":"declaration"}`,
			}
			for name, body := range files {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0700); err != nil {
					t.Fatal(err)
				}
			}
			mode, current := "dispatch", "source"
			if scenario == "check" || scenario == "dispatch-draft" {
				mode = scenario
			}
			if scenario == "draft-changed-main" {
				mode = "dispatch-draft"
			}
			if strings.HasSuffix(scenario, "changed-main") {
				current = "other"
			}
			cmd := exec.Command("bash", script, mode, filepath.Join(dir, "tool"), filepath.Join(dir, "facts"), filepath.Join(dir, "attempt"))
			cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "CAPTURE="+filepath.Join(dir, "capture"), "DISPATCHED="+filepath.Join(dir, "dispatched"), "CURRENT="+current, "SECURITY_CUTOFF_UNIX="+strconv.FormatInt(time.Now().Unix()+3600, 10))
			out, err := cmd.CombinedOutput()
			if (err != nil) != (current == "other") {
				t.Fatalf("unexpected result: %v %s", err, out)
			}
			data, err := os.ReadFile(filepath.Join(dir, "dispatched"))
			if scenario != "dispatch" && scenario != "dispatch-draft" {
				if !os.IsNotExist(err) {
					t.Fatalf("unexpected dispatch: %v %s", err, data)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var inputs map[string]string
			if err := json.Unmarshal(data, &inputs); err != nil {
				t.Fatal(err)
			}
			draft, present := inputs["draft_only"]
			if present != (mode == "dispatch-draft") || (present && draft != "true") {
				t.Fatalf("unexpected draft selection: %v %s", err, data)
			}
			if !strings.Contains(string(data), `"b_tag":"v3.1.51"`) || !strings.Contains(string(data), `"b_sequence":"132"`) || !strings.Contains(string(data), `"v3_attempt":"{\"evidence_policy\":\"mvp-live-v1\",\"schema\":\"declaration\"}"`) {
				t.Fatalf("dispatch inputs changed: %s", data)
			}
		})
	}
}

func TestHistoricalDeclarationDispatchIsRetiredBeforeGitHub(t *testing.T) {
	script, err := filepath.Abs(".github/scripts/v3-candidate-dispatch.sh")
	if err != nil {
		t.Fatal(err)
	}
	for name, attempt := range map[string]string{
		"missing-policy": `{}`,
		"empty-policy":   `{"evidence_policy":""}`,
		"v1-policy":      `{"evidence_policy":"repair-issuance-bounded-v1"}`,
		"v2-policy":      `{"evidence_policy":"repair-issuance-bounded-v2"}`,
		"v3-policy":      `{"evidence_policy":"repair-issuance-bounded-v3"}`,
		"v4-policy":      `{"evidence_policy":"repair-issuance-bounded-v4"}`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			files := map[string]string{
				"tool":    "#!/bin/sh\ntouch \"$TOOL_CALLED\"\ncat >/dev/null\nprintf '{\"outcome\":\"accepted\"}'\n",
				"gh":      "#!/bin/sh\ntouch \"$CALLED\"\nexit 99\n",
				"facts":   `{"candidate":{"mode":"v3"}}`,
				"attempt": attempt,
			}
			for name, body := range files {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0700); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command("bash", script, "dispatch", filepath.Join(dir, "tool"), filepath.Join(dir, "facts"), filepath.Join(dir, "attempt"))
			cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "CALLED="+filepath.Join(dir, "called"), "TOOL_CALLED="+filepath.Join(dir, "tool-called"))
			out, err := cmd.CombinedOutput()
			if err == nil || !strings.Contains(string(out), "produces ordinary HTTPS or HTTP MVP evidence") || !strings.Contains(string(out), "0859e96") {
				t.Fatalf("historical producer was not retired clearly: %v %s", err, out)
			}
			if _, err := os.Stat(filepath.Join(dir, "called")); !os.IsNotExist(err) {
				t.Fatalf("GitHub called for retired policy: %v", err)
			}
			if _, err := os.Stat(filepath.Join(dir, "tool-called")); err != nil {
				t.Fatalf("historical declaration was not validated locally before retirement: %v", err)
			}
		})
	}
}

func TestMVPDeclarationDispatchReachesWorkflow(t *testing.T) {
	for _, policy := range []string{"mvp-live-v1", "mvp-recurring-live-v1", "mvp-http-live-v1", "mvp-http-recurring-live-v1"} {
		t.Run(policy, func(t *testing.T) { testMVPDeclarationDispatch(t, policy) })
	}
}

func testMVPDeclarationDispatch(t *testing.T, policy string) {
	script, err := filepath.Abs(".github/scripts/v3-candidate-dispatch.sh")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	files := map[string]string{
		"tool":    "#!/bin/sh\ncat >/dev/null\nprintf '{\"outcome\":\"accepted\"}'\n",
		"gh":      "#!/bin/sh\nif [ \"$1\" = api ]; then printf source; else cat > \"$DISPATCHED\"; fi\n",
		"facts":   `{"candidate":{"b_sequence":149,"b_tag":"v3.1.70","mode":"v3"},"commit":"source","remote_main":"source"}`,
		"attempt": `{"evidence_policy":"` + policy + `"}`,
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0700); err != nil {
			t.Fatal(err)
		}
	}
	command := exec.Command("bash", script, "dispatch", filepath.Join(dir, "tool"), filepath.Join(dir, "facts"), filepath.Join(dir, "attempt"))
	command.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "DISPATCHED="+filepath.Join(dir, "dispatch"), "SECURITY_CUTOFF_UNIX="+strconv.FormatInt(time.Now().Unix()+3600, 10))
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("MVP declaration dispatch: %v\n%s", err, output)
	}
	body, err := os.ReadFile(filepath.Join(dir, "dispatch"))
	if err != nil || !strings.Contains(string(body), policy) {
		t.Fatalf("MVP policy did not reach workflow inputs: %v\n%s", err, body)
	}
}

func TestExplicitCutoffDispatch(t *testing.T) {
	now := time.Now().Unix()
	for _, cutoff := range []string{"", "$(touch injected)", "123;exit 0", "0123", strconv.FormatInt(now-1, 10), strconv.FormatInt(now+22000, 10), strconv.FormatInt(now+1200, 10)} {
		t.Run(cutoff, func(t *testing.T) {
			dir := t.TempDir()
			for name, body := range map[string]string{
				"tool":    "#!/bin/sh\ncat >/dev/null\nprintf '{}'\n",
				"gh":      "#!/bin/sh\ntouch \"$CALLED\"\nif test \"$1\" = api; then printf source; else cat > \"$DISPATCHED\"; fi\n",
				"facts":   `{"candidate":{"mode":"v3","b_tag":"v3.1.143","b_sequence":217},"commit":"source","remote_main":"source"}`,
				"attempt": `{"evidence_policy":"mvp-http-live-v1"}`,
			} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0700); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command("bash", ".github/scripts/v3-candidate-dispatch.sh", "dispatch", filepath.Join(dir, "tool"), filepath.Join(dir, "facts"), filepath.Join(dir, "attempt"))
			cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "SECURITY_CUTOFF_UNIX="+cutoff, "CALLED="+filepath.Join(dir, "called"), "DISPATCHED="+filepath.Join(dir, "dispatch"))
			out, err := cmd.CombinedOutput()
			valid := cutoff == strconv.FormatInt(now+1200, 10)
			if !valid {
				if err == nil {
					t.Fatalf("invalid cutoff dispatched: %s", out)
				}
				if _, err := os.Stat(filepath.Join(dir, "called")); !os.IsNotExist(err) {
					t.Fatal("GitHub called for invalid cutoff")
				}
				return
			}
			if err != nil {
				t.Fatalf("dispatch: %v %s", err, out)
			}
			body, err := os.ReadFile(filepath.Join(dir, "dispatch"))
			if err != nil {
				t.Fatal(err)
			}
			var inputs map[string]string
			if err := json.Unmarshal(body, &inputs); err != nil {
				t.Fatal(err)
			}
			if inputs["security_cutoff_unix"] != cutoff {
				t.Fatalf("cutoff lost: %s", body)
			}
		})
	}
}
