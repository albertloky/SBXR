package main

import (
	"reflect"
	"testing"
)

func TestRetiredBuild246IsPinnedAndCannotBeReused(t *testing.T) {
	expected := candidateReservation{
		Tag: "v3.1.172", Sequence: 246, ReleaseID: 460145687,
		Commit: "75fba735d07059ee115ccc22b64eb99779a3377e", RunID: "45931403145", SigningState: "signed-unqualified",
		ReleaseIndexSHA256:          "866da6ab7fbf2240764dd2ae116e724ce9eee00a8a496636da110ebc8de636b9",
		QualificationManifestSHA256: "631941efc11f47b30720e043c5f474f999d879351468655b02cf8d14e01a6ae3",
		Assets: []observedAsset{
			{ID: 798866724, Name: "install.sh", Size: 77206, Digest: "8c0ba0cc41c7352eb1a41aff51d9a49529dc94f62c309e8b2b347e4328cd6ecb"},
			{ID: 798866726, Name: "release-index.json", Size: 609, Digest: "866da6ab7fbf2240764dd2ae116e724ce9eee00a8a496636da110ebc8de636b9"},
			{ID: 798866722, Name: "sbxr-linux-amd64.tar.gz", Size: 6259761, Digest: "c3d6882ec5d979d0fca1210073678671940d5341601a2b6f594e840e86bf3fab"},
			{ID: 798866723, Name: "sbxr-linux-arm64.tar.gz", Size: 5333970, Digest: "fb2da9c88fea135a9e03b18eecd9c89bcc8018ca38e518f3eb710c57b3889472"},
		},
	}
	policy := approvedCandidateReservations()
	if len(policy) != 45 || !reflect.DeepEqual(policy[43], expected) {
		t.Fatal("exact build 246 reservation is missing")
	}
	if documentSHA256(mustJSON(policy[:43])) != "3044bc84f4e834d9fd043bed8bf3fa237cea4757df7abf4e8e27ff248e37b429" {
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
		t.Fatal("build 246 must be preserved and unavailable to the current candidate")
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
		facts.ReservedIdentities[43].SigningState = signingState
		if _, err := evaluateCandidatePreflight(facts, mustJSON(facts)); err == nil {
			t.Fatalf("build 246 signing authority accepted the label %q", signingState)
		}
	}
}
