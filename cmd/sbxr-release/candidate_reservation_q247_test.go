package main

import (
	"reflect"
	"testing"
)

func TestRetiredBuild247IsPinnedAndCannotBeReused(t *testing.T) {
	expected := candidateReservation{
		Tag: "v3.1.173", Sequence: 247, ReleaseID: 479450268,
		Commit: "a7421b11b636754b04022d0df8296d03c926e400", RunID: "48968499788", SigningState: "signed-unqualified",
		ReleaseIndexSHA256:          "8de83fb5b13e8029311d864edf1f345e97432d929a5426e78b45d19d16621874",
		QualificationManifestSHA256: "bc17189d50246272c19ddf2b830f417de5c5c33d2a18b3e279f5d377984f345e",
		Assets: []observedAsset{
			{ID: 870002036, Name: "install.sh", Size: 79191, Digest: "80260905f39e216c24377131e789a617eec28b095ba10115a41d614c82415eba"},
			{ID: 870002035, Name: "release-index.json", Size: 609, Digest: "8de83fb5b13e8029311d864edf1f345e97432d929a5426e78b45d19d16621874"},
			{ID: 870002043, Name: "sbxr-linux-amd64.tar.gz", Size: 6259817, Digest: "ebcbab369e41592560c6bad5689cfe563dd0b6d6691db767e75786b1e99a4c4a"},
			{ID: 870002046, Name: "sbxr-linux-arm64.tar.gz", Size: 5333620, Digest: "cd627117e17de17fd69ca5bb0dede874af1f5458edf2c509293d227a04106aee"},
		},
	}
	policy := approvedCandidateReservations()
	if len(policy) != 45 || !reflect.DeepEqual(policy[44], expected) {
		t.Fatal("exact build 247 reservation is missing")
	}
	if documentSHA256(mustJSON(policy[:44])) != "9bd271561e9067197ed988c85c7631c7f19c201cb6be4778260ceed2bed0d768" {
		t.Fatal("an earlier reservation changed")
	}
	if !reservedCandidate(expected.Tag, 0, 0) ||
		!reservedCandidate("", expected.Sequence, 0) ||
		!reservedCandidate("", 0, expected.ReleaseID) {
		t.Fatal("retired build can be reused by tag, sequence or draft ID")
	}
	observed := reservationFixture()
	if !checkCandidateReservations(observed, nil) ||
		checkCandidateReservations(observed, []string{expected.Tag}) {
		t.Fatal("build 247 must be preserved and unavailable to the current candidate")
	}
	facts := candidateFacts("v3")
	facts.Candidate.ATag, facts.Candidate.ASequence = "", 0
	facts.Candidate.BTag, facts.Candidate.BSequence = "v3.1.174", 248
	facts.ReservedIdentities = policy
	if _, err := evaluateCandidatePreflight(facts, mustJSON(facts)); err != nil {
		t.Fatalf("fresh build 248 refused: %v", err)
	}
	for _, signingState := range []string{"unsigned", "unknown"} {
		facts.ReservedIdentities = approvedCandidateReservations()
		facts.ReservedIdentities[44].SigningState = signingState
		if _, err := evaluateCandidatePreflight(facts, mustJSON(facts)); err == nil {
			t.Fatalf("build 247 signing authority accepted the label %q", signingState)
		}
	}
}
