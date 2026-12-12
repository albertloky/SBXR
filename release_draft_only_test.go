package architecture_test

import (
	"os"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestDraftOnlyWorkflow(t *testing.T) {
	data, err := os.ReadFile(".github/workflows/candidate.yml")
	if err != nil {
		t.Fatal(err)
	}
	type step struct {
		ID, If, Run string
		Env         map[string]string
	}
	var workflow struct {
		On struct {
			Dispatch struct{ Inputs map[string]map[string]string } `yaml:"workflow_dispatch"`
		}
		Jobs map[string]struct {
			If, Environment string
			Needs           yaml.Node
			Env             map[string]string
			Steps           []step
		}
	}
	if err := yaml.Unmarshal(data, &workflow); err != nil {
		t.Fatal(err)
	}
	input := workflow.On.Dispatch.Inputs["draft_only"]
	if input["type"] != "boolean" || input["default"] != "false" {
		t.Error("draft-only must be opt-in")
	}
	assertLive89WorkflowPartition(t, string(data))
	if len(workflow.Jobs) != 9 {
		t.Fatal("review new jobs for draft-only effects")
	}
	for name, want := range map[string][]string{
		"preflight": nil, "rust-native": {"preflight"}, "build": {"preflight", "rust-native"},
		"drafts": {"preflight", "build"}, "sign": {"preflight", "drafts"},
		"acceptance-vps": {"preflight", "sign"}, "owner-exception": {"preflight", "sign"}, "live89-correction": {"preflight", "sign"},
	} {
		job, ok := workflow.Jobs[name]
		var needs []string
		if job.Needs.Kind == yaml.ScalarNode {
			needs = []string{job.Needs.Value}
		} else if err := job.Needs.Decode(&needs); err != nil {
			t.Fatal(err)
		}
		if !ok || !slices.Equal(needs, want) {
			t.Fatalf("%s dependencies: %v", name, needs)
		}
		if name == "owner-exception" || name == "live89-correction" || name == "acceptance-vps" {
			if !strings.HasPrefix(job.If, "${{ !inputs.draft_only && ") {
				t.Errorf("%s allows draft-only", name)
			}
			continue
		}
		for key := range job.Env {
			if strings.HasPrefix(key, "ACCEPTANCE_VPS_") {
				t.Fatalf("%s exposes %s", name, key)
			}
		}
		for _, step := range job.Steps {
			if step.ID == "sign-readiness" {
				if step.If != "${{ !inputs.draft_only && !inputs.fresh_window && (!fromJSON(inputs.v3_attempt || '{}').live89_correction_review) }}" || step.Env["ACCEPTANCE_VPS_SSH_PRIVATE_KEY"] == "" {
					t.Error("readiness probe not isolated")
				}
				continue
			}
			for key := range step.Env {
				if strings.HasPrefix(key, "ACCEPTANCE_VPS_") {
					t.Errorf("%s exposes %s", name, key)
				}
			}
			for _, effect := range []string{"ssh ", "scp ", "gh release delete", "gh release edit", "--method DELETE", "--method PATCH", "--draft=false"} {
				if strings.Contains(step.Run, effect) {
					t.Errorf("%s unexpected effect %s", name, effect)
				}
			}
		}
	}
	if workflow.Jobs["preflight"].If != "${{ !inputs.inventory_only && !inputs.fresh_window && (github.ref == 'refs/heads/main') }}" || workflow.Jobs["rust-native"].If != "${{ !inputs.inventory_only }}" || workflow.Jobs["build"].If != "${{ !inputs.inventory_only }}" {
		t.Fatal("drafts must follow ordinary main-only preflight and native builds")
	}
	if !slices.ContainsFunc(workflow.Jobs["drafts"].Steps, func(s step) bool {
		check := strings.Index(s.Run, `.type == "construct-draft" and .draft == true and .prerelease == false`)
		return check >= 0 && strings.Index(s.Run, `gh api --method POST "repos/$repository/releases"`) > check && strings.Contains(s.Run, `-F draft="$(jq -r .draft <<<"$action")"`)
	}) {
		t.Error("require unpublished release before POST")
	}
	if workflow.Jobs["drafts"].If != "${{ !cancelled() && !inputs.inventory_only && github.ref == 'refs/heads/main' && ((!inputs.fresh_window && needs.preflight.result == 'success' && needs.build.result == 'success') || (!inputs.draft_only && inputs.fresh_window && needs.preflight.result == 'skipped' && needs.build.result == 'skipped')) }}" {
		t.Error("drafts must require successful builds and exclude mixed fresh windows")
	}
	sign := workflow.Jobs["sign"]
	if sign.Environment != "acceptance-vps" || sign.If != "${{ !cancelled() && !inputs.inventory_only && needs.drafts.result == 'success' && ((!inputs.fresh_window && needs.preflight.result == 'success') || (inputs.fresh_window && needs.preflight.result == 'skipped')) }}" {
		t.Error("signing gate changed")
	}
	if !slices.ContainsFunc(sign.Steps, func(s step) bool { return s.ID == "sign-readiness" && strings.Contains(s.Run, "ssh -i") }) {
		t.Error("normal signing requires readiness")
	}
	for _, id := range []string{"sign-reservation", "signing-manifest", "sign-manifest-upload", "sign-attestation"} {
		if !slices.ContainsFunc(sign.Steps, func(s step) bool { return s.ID == id && s.If == "${{ !inputs.fresh_window }}" }) {
			t.Errorf("missing normal signing step %s", id)
		}
	}
}
