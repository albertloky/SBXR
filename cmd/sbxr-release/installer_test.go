package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"text/template"
	"time"

	hostadapter "github.com/albertloky/SBXR/internal/proxyinstallation/adapter/host"
	"github.com/albertloky/SBXR/internal/softwarelifecycle"
)

func TestGeneratedInstallerRefusesNonRootBeforeMutation(t *testing.T) {
	fixture := newInstallerFixture(t)
	if err := os.WriteFile(filepath.Join(fixture.root, "usr/bin/id"), []byte("#!/bin/bash\nprintf '1000\\n'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	before := installerAuthoritySnapshot(t, fixture.root)
	command := exec.Command("bash", fixture.script)
	command.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	body, err := command.Output()
	if err == nil || strings.TrimSpace(string(body)) != "SOFTWARE-LIFECYCLE-INSTALL-HOST-REFUSED" {
		t.Fatalf("non-root install = %v, %q", err, body)
	}
	if after := installerAuthoritySnapshot(t, fixture.root); !reflect.DeepEqual(before, after) {
		t.Fatal("non-root refusal changed installation authority")
	}
	if _, err := os.Lstat(filepath.Join(fixture.root, "run/lock/sbxr.lock")); !os.IsNotExist(err) {
		t.Fatalf("non-root refusal reached mutation: %v", err)
	}
}

func TestGeneratedInstallerSupportsOnlyFixedUbuntuHosts(t *testing.T) {
	t.Run("standard os-release link", func(t *testing.T) {
		fixture := newInstallerFixture(t)
		if err := os.MkdirAll(filepath.Join(fixture.root, "usr/lib"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(filepath.Join(fixture.root, "etc/os-release"), filepath.Join(fixture.root, "usr/lib/os-release")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../usr/lib/os-release", filepath.Join(fixture.root, "etc/os-release")); err != nil {
			t.Fatal(err)
		}
		body, err := exec.Command("bash", fixture.script).CombinedOutput()
		if err != nil || !strings.Contains(string(body), "SOFTWARE-LIFECYCLE-INSTALL-INSTALLED") {
			t.Fatalf("standard os-release link = %v, %q", err, body)
		}
	})

	t.Run("arm64", func(t *testing.T) {
		fixture := newInstallerFixture(t)
		if err := os.WriteFile(filepath.Join(fixture.root, "fixtures/arm64"), []byte("1"), 0o600); err != nil {
			t.Fatal(err)
		}
		body, err := exec.Command("bash", fixture.script).CombinedOutput()
		if err != nil || !strings.Contains(string(body), "SOFTWARE-LIFECYCLE-INSTALL-INSTALLED") {
			t.Fatalf("arm64 = %v, %q", err, body)
		}
		record, _ := os.ReadFile(filepath.Join(fixture.root, "var/lib/sbxr/installed.json"))
		if !strings.Contains(string(record), `"architecture":"arm64"`) {
			t.Fatalf("arm64 record = %q", record)
		}
	})

	for _, test := range []struct {
		name   string
		change func(t *testing.T, fixture installerFixture)
	}{
		{"architecture", func(t *testing.T, fixture installerFixture) {
			if err := os.WriteFile(filepath.Join(fixture.root, "fixtures/unsupported"), []byte("1"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"release", func(t *testing.T, fixture installerFixture) {
			if err := os.WriteFile(filepath.Join(fixture.root, "etc/os-release"), []byte("ID=ubuntu\nVERSION_ID=22.04\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newInstallerFixture(t)
			test.change(t, fixture)
			before := installerAuthoritySnapshot(t, fixture.root)
			body, err := exec.Command("bash", fixture.script).Output()
			if after := installerAuthoritySnapshot(t, fixture.root); !reflect.DeepEqual(before, after) {
				t.Fatal("refusal changed installation authority")
			}
			if err == nil || strings.TrimSpace(string(body)) != "SOFTWARE-LIFECYCLE-INSTALL-HOST-REFUSED" {
				t.Fatalf("unsupported host = %v, %q", err, body)
			}
			if _, err := os.Lstat(filepath.Join(fixture.root, "run/lock/sbxr.lock")); !os.IsNotExist(err) {
				t.Fatalf("unsupported host reached lifecycle mutation: %v", err)
			}
		})
	}
}

func TestGeneratedInstallerInstallsQualifiedReleaseWithoutATerminal(t *testing.T) {
	fixture := newInstallerFixture(t)

	body, err := exec.Command("bash", fixture.script).CombinedOutput()
	if err != nil {
		t.Fatalf("install = %v, %q", err, body)
	}
	if got := string(body); !strings.Contains(got, "SOFTWARE-LIFECYCLE-INSTALL-INSTALLED") || !strings.Contains(got, "Installed v2.0.0") || !strings.Contains(got, "Run: sudo sbxr") {
		t.Fatalf("install output = %q", body)
	}
	assertInstalledFixture(t, fixture.root, fixture.executable)
}

func renderRustInstaller(t *testing.T, fixture installerFixture, origin string) []byte {
	t.Helper()
	body, err := os.ReadFile("../../tooling/rust-package/templates/install.sh.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	script := strings.ReplaceAll(string(body), "https://127.0.0.1:9443/", origin+"/")
	var rendered bytes.Buffer
	err = template.Must(template.New("installer").Parse(script)).Execute(&rendered, map[string]string{
		"Root": fixture.root, "Repository": softwarelifecycle.Repository, "Tag": "v2.0.0", "Version": "2.0.0",
		"Commit": strings.Repeat("a", 40), "Sequence": "17", "AMD64ExecutableSHA256": fmt.Sprintf("%x", sha256.Sum256(fixture.executable)),
		"ARM64ExecutableSHA256": strings.Repeat("a", 64), "TunnelUnitSHA256": hostadapter.TunnelUnitSHA256(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return rendered.Bytes()
}

func TestRustInstallerFreshRecovery(t *testing.T) {
	fixture := newInstallerFixture(t)
	root := fixture.root
	write := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0700); err != nil {
			t.Fatal(err)
		}
	}
	write(fixture.script, renderRustInstaller(t, fixture, "https://127.0.0.1:9443"))
	buildInstallerSupportIndex(t, fixture, softwarelifecycle.SubscriptionCleanInstallOnly, 0)
	run := func(want string, fail bool) {
		t.Helper()
		out, err := exec.Command("bash", fixture.script).CombinedOutput()
		if (err != nil) != fail || !strings.Contains(string(out), want) {
			t.Fatalf("want %s, got %v %s", want, err, out)
		}
	}
	dir := filepath.Join(root, "var/lib/sbxr")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	run("INSTALL-PATH-REFUSED", true)
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	otherStage := dir + ".install-" + strings.Repeat("0", 64)
	if err := os.Mkdir(otherStage, 0700); err != nil {
		t.Fatal(err)
	}
	run("INSTALL-PATH-REFUSED", true)
	if err := os.Remove(otherStage); err != nil {
		t.Fatal(err)
	}
	// Leave a real short write in the record stage before either final path exists.
	dd := filepath.Join(root, "usr/bin/dd")
	realDD, err := os.Readlink(dd)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(dd); err != nil {
		t.Fatal(err)
	}
	write(dd, []byte(fmt.Sprintf(`#!/bin/bash
case "$2" in of=*/installed.json) %q "$@" bs=1 count=16; exit 1 ;; esac
exec %q "$@"
`, realDD, realDD)))
	run("INSTALL-FAILED", true)
	if _, err := os.Lstat(dir); !os.IsNotExist(err) {
		t.Fatal("published an incomplete record")
	}
	stages, err := filepath.Glob(dir + ".install-*/installed.json")
	if err != nil || len(stages) != 1 {
		t.Fatalf("record stages: %v %v", stages, err)
	}
	prefix, err := os.ReadFile(stages[0])
	if err != nil || len(prefix) != 16 {
		t.Fatalf("short write: %q %v", prefix, err)
	}
	write(dd, []byte(fmt.Sprintf("#!/bin/bash\nexec %q \"$@\"\n", realDD)))
	write(stages[0], []byte("unrelated"))
	run("INSTALL-PATH-REFUSED", true)
	if got, err := os.ReadFile(stages[0]); err != nil || string(got) != "unrelated" {
		t.Fatal("foreign record overwritten")
	}
	write(stages[0], prefix)
	// Interrupt publication at the real rename boundary, leaving prior writes intact.
	mv := filepath.Join(root, "usr/bin/mv")
	if err := os.Remove(mv); err != nil {
		t.Fatal(err)
	}
	write(mv, []byte(`#!/bin/bash
case "$3" in */usr/local/bin/sbxr) echo stopped-before-publication >&2; exit 1 ;; esac
exec /bin/mv "$@"
`))
	run("stopped-before-publication", true)
	write(mv, []byte("#!/bin/bash\nexec /bin/mv \"$@\"\n"))
	binaries, err := filepath.Glob(filepath.Join(root, "usr/local/bin/sbxr.install-*"))
	if err != nil || len(binaries) != 1 {
		t.Fatalf("executable stages: %v %v", binaries, err)
	}
	if err := os.Rename(binaries[0], binaries[0]+".away"); err != nil {
		t.Fatal(err)
	}
	run("INSTALL-PATH-REFUSED", true)
	if err := os.Rename(binaries[0]+".away", binaries[0]); err != nil {
		t.Fatal(err)
	}
	extra := filepath.Join(dir, "unrelated")
	write(extra, []byte("leave alone"))
	run("INSTALL-PATH-REFUSED", true)
	if got, err := os.ReadFile(extra); err != nil || string(got) != "leave alone" {
		t.Fatal("unrelated state changed")
	}
	if err := os.Remove(extra); err != nil {
		t.Fatal(err)
	}
	run("INSTALL-INSTALLED", false)
	assertInstalledFixture(t, root, fixture.executable)
	run("INSTALL-ALREADY-CURRENT", false)
}

// Exercise the shipped Rust installer template with real curl and TLS. Only
// the filesystem root and loopback port are substituted for the test.
func TestRustInstallerDownloadsFromPrivateGateway(t *testing.T) {
	fixture := newInstallerFixture(t)
	server := httptest.NewUnstartedServer(nil)
	defer server.Close()
	origin := "https://" + server.Listener.Addr().String()
	stage := filepath.Join(fixture.root, "root/sbxr-qualification-v3")
	if err := os.MkdirAll(stage, 0700); err != nil {
		t.Fatal(err)
	}
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal(err)
	}
	curlPath := filepath.Join(fixture.root, "usr/bin/curl")
	if err := os.Remove(curlPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(curl, curlPath); err != nil {
		t.Fatal(err)
	}
	rendered := renderRustInstaller(t, fixture, origin)
	write := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	tag := "v2.0.0"
	assetRoot := filepath.Join(stage, "assets")
	if err := os.MkdirAll(filepath.Join(assetRoot, tag), 0700); err != nil {
		t.Fatal(err)
	}
	var assets []decisionAsset
	var indexHash string
	for _, name := range gatewayAssetNames {
		data := rendered
		if name != "install.sh" {
			data, err = os.ReadFile(filepath.Join(fixture.root, "fixtures", name))
			if err != nil {
				t.Fatal(err)
			}
		}
		hash := fmt.Sprintf("%x", sha256.Sum256(data))
		assets = append(assets, decisionAsset{Name: name, Size: int64(len(data)), SHA256: hash})
		if name == "release-index.json" {
			indexHash = hash
		}
		write(filepath.Join(assetRoot, tag, name), data)
	}
	commit := strings.Repeat("a", 40)
	release := map[string]any{"tag": tag, "commit": commit, "sequence": 17, "assets": assets, "release_identity": map[string]string{"repository": softwarelifecycle.Repository, "tag": tag, "commit": commit, "release_index_sha256": indexHash}}
	manifest, err := json.Marshal(map[string]any{"schema": "sbxr-qualification-manifest-v1", "repository": softwarelifecycle.Repository, "releases": []any{release}})
	if err != nil {
		t.Fatal(err)
	}
	gateway, err := newQualificationGateway(manifest, json.RawMessage(`{"bundle":true}`), assetRoot)
	if err != nil {
		t.Fatal(err)
	}
	defer gateway.close()
	server.Config.Handler = gateway
	server.StartTLS()
	write(filepath.Join(stage, "ca.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	write(filepath.Join(stage, "qualification-manifest.json"), manifest)
	write(filepath.Join(stage, "transport-owned"), []byte("test"))
	write(filepath.Join(stage, "runtime-deadline"), []byte(fmt.Sprint(time.Now().Add(2*time.Minute).Unix())))
	driver, err := os.ReadFile("../../.github/scripts/v3-qualification-transport.sh")
	if err != nil {
		t.Fatal(err)
	}
	isolated := strings.NewReplacer("root=/root/sbxr-qualification-v3", "root="+fmt.Sprintf("%q", stage), "https://127.0.0.1:9443/", origin+"/", "/usr/bin/bash", "/bin/bash").Replace(string(driver))
	driverPath := filepath.Join(stage, "v3-qualification-transport.sh")
	write(driverPath, []byte(isolated))
	command := exec.Command("bash", driverPath, "install", tag)
	command.Env = append(os.Environ(), "PATH="+filepath.Join(fixture.root, "usr/bin")+":"+os.Getenv("PATH"), "HTTPS_PROXY=http://127.0.0.1:1", "NO_PROXY=")
	if out, err := command.CombinedOutput(); err != nil {
		t.Fatalf("private HTTPS installer: %v %s", err, out)
	}
	assertInstalledFixture(t, fixture.root, fixture.executable)
	// A separate client must still reject the test certificate.
	if err := exec.Command(curl, "--disable", "--noproxy", "*", "--fail", "--silent", server.URL).Run(); err == nil {
		t.Fatal("ordinary curl trusted the temporary certificate")
	} else if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 60 {
		t.Fatalf("expected a certificate refusal: %v", err)
	}
}

func TestPasteableInstallCommandRestoresOnlyTheReleaseCommittedForRemoval(t *testing.T) {
	for _, variant := range []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15} {
		name := fmt.Sprint(variant)
		legacyPackage := variant == 14
		if legacyPackage {
			name, variant = "sing-box-1.13.19", 3
		}
		schema := variant
		if variant >= 3 {
			schema = 2
		}
		t.Run(name, func(t *testing.T) {
			fixture := newInstallerFixture(t)
			if variant >= 8 {
				// A newer installer must also restore an exact recurring release
				// committed to finish removal, not just a schema-1 release.
				buildInstallerSupportIndex(t, fixture, softwarelifecycle.RecurringSubscriptionUpgrade, 1)
			}
			if body, err := exec.Command("bash", fixture.script).CombinedOutput(); err != nil {
				t.Fatalf("initial install = %v, %q", err, body)
			}
			installedRecord := filepath.Join(fixture.root, "var/lib/sbxr/installed.json")
			installedBefore, err := os.ReadFile(installedRecord)
			if err != nil {
				t.Fatal(err)
			}
			index, err := os.ReadFile(filepath.Join(fixture.root, "fixtures/release-index.json"))
			if err != nil {
				t.Fatal(err)
			}
			indexDigest := sha256.Sum256(index)
			finisherJSON, err := json.Marshal(softwarelifecycle.ReleaseIdentity{Repository: softwarelifecycle.Repository, Tag: "v2.0.0", Commit: strings.Repeat("a", 40), IndexSHA256: hex.EncodeToString(indexDigest[:])})
			if err != nil {
				t.Fatal(err)
			}
			ownership := []byte(fmt.Sprintf(`{"schema":1,"phase":"Removal committed","unfinished_direction":"removal required","release_identity":%s,"proxy_package_identity":"","public_ipv4":"","destination_address":"","destination_server_name":"","configuration_sha256":"","permitted_resources":["/var/lib/sbxr/proxy-ownership.json root:root 0600 one-link schema-1","/var/lib/.sbxr-removal.json root:root 0600 one-link finalization authority","/usr/local/bin/sbxr exact committed Release Identity","/var/lib/sbxr/installed.json exact committed Release Identity"],"cleanup_checkpoint":0,"removal_checkpoint":3}`+"\n", finisherJSON))
			if schema == 2 {
				// Keep canonical field order produced by the removal commitment.
				ownership = []byte(strings.Replace(string(ownership), `"schema":1`, `"schema":2`, 1))
				ownership = []byte(strings.Replace(string(ownership), `one-link schema-1`, `one-link schema-2`, 1))
				creatorJSON, err := json.Marshal(softwarelifecycle.ReleaseIdentity{Repository: softwarelifecycle.Repository, Tag: "v3.0.21", Commit: strings.Repeat("e", 40), IndexSHA256: strings.Repeat("f", 64)})
				if err != nil {
					t.Fatal(err)
				}
				ownership = bytes.Replace(ownership, finisherJSON, creatorJSON, 1)
				ownership = []byte(strings.TrimSuffix(string(ownership), "}\n") + `,"resource_creating_releases":[` + string(creatorJSON) + `,` + string(creatorJSON) + `,` + string(creatorJSON) + `,` + string(creatorJSON) + `],"finishing_release_identity":` + string(finisherJSON) + "}\n")
			}
			if variant >= 3 {
				ownershipFixture := "../../internal/proxyinstallation/testdata/subscription-absent-schema2.json"
				if legacyPackage {
					ownershipFixture = "testdata/subscription-absent-sing-box-1.13.19-schema2.json"
				}
				ownership, err = os.ReadFile(ownershipFixture)
				if err != nil {
					t.Fatal(err)
				}
				ownership = bytes.Replace(ownership, []byte(`"phase":"Running","unfinished_direction":"none"`), []byte(`"phase":"Removal committed","unfinished_direction":"removal required"`), 1)
				ownership = bytes.Replace(ownership, []byte(`"removal_checkpoint":0`), []byte(`"removal_checkpoint":11`), 1)
				ownership = []byte(strings.TrimSuffix(string(ownership), "}\n") + `,"finishing_release_identity":` + string(finisherJSON) + "}\n")
			}
			if variant == 6 || variant >= 8 {
				authority := hostadapter.NewLockProvisioningAuthority()
				resources, _ := json.Marshal(authority.Resources())
				ownership = bytes.Replace(ownership, []byte(`],"cleanup_checkpoint"`), append(append([]byte(","), resources[1:]...), []byte(`,"cleanup_checkpoint"`)...), 1)
				var fields map[string]json.RawMessage
				if json.Unmarshal(ownership, &fields) != nil {
					t.Fatal("lock provisioning authority failed")
				}
				extra := []byte{}
				for range authority.Resources() {
					extra = append(extra, ',')
					extra = append(extra, fields["release_identity"]...)
				}
				extra = append(extra, []byte(`],"finishing_release_identity"`)...)
				ownership = bytes.Replace(ownership, []byte(`],"finishing_release_identity"`), extra, 1)
			}
			if variant >= 4 {
				authority := hostadapter.ServingAuthority{LinkID: strings.Repeat("a", 32), CredentialSHA256: strings.Repeat("b", 64), CertificateGeneration: 1, CertificateSHA256: [4]string{strings.Repeat("c", 64), strings.Repeat("d", 64), strings.Repeat("e", 64), strings.Repeat("f", 64)}}
				if variant == 9 || variant == 10 || variant >= 12 {
					authority.HTTP, authority.CertificateGeneration, authority.CertificateSHA256 = true, 0, [4]string{}
				}
				resources, _ := json.Marshal(authority.Resources())
				ownership = bytes.Replace(ownership, []byte(`],"cleanup_checkpoint"`), append(append([]byte(","), resources[1:]...), []byte(`,"cleanup_checkpoint"`)...), 1)
				var fields map[string]json.RawMessage
				if json.Unmarshal(ownership, &fields) != nil {
					t.Fatal("test authority failed")
				}
				var extra []byte
				for range authority.Resources() {
					extra = append(extra, ',')
					extra = append(extra, fields["release_identity"]...)
				}
				extra = append(extra, []byte(`],"finishing_release_identity"`)...)
				ownership = bytes.Replace(ownership, []byte(`],"finishing_release_identity"`), extra, 1)
				serving, _ := json.Marshal(authority)
				ownership = []byte(strings.TrimSuffix(string(ownership), "}\n") + `,"serving":` + string(serving) + "}\n")
				if variant == 9 || variant == 10 || variant >= 12 {
					subscription := hostadapter.SubscriptionResourcesForEnablement("8.8.8.8", hostadapter.SubscriptionPreflight{HTTP: true})
					additional, _ := json.Marshal(subscription.Resources())
					ownership = bytes.Replace(ownership, []byte(`],"cleanup_checkpoint"`), append(append([]byte(","), additional[1:]...), []byte(`,"cleanup_checkpoint"`)...), 1)
					var fields map[string]json.RawMessage
					if json.Unmarshal(ownership, &fields) != nil {
						t.Fatal("HTTP resource authority failed")
					}
					var extra []byte
					for range subscription.Resources() {
						extra = append(extra, ',')
						extra = append(extra, fields["release_identity"]...)
					}
					extra = append(extra, []byte(`],"finishing_release_identity"`)...)
					ownership = bytes.Replace(ownership, []byte(`],"finishing_release_identity"`), extra, 1)
					if variant == 10 {
						repair := `{"operation_id":"` + strings.Repeat("3", 32) + `","kind":"repair subscription","direction":"forward","correction":"restart owned serving runtime","effects":["restart owned serving runtime"],"completed_effects":["restart owned serving runtime"],"checkpoint":"accepted","source":` + string(serving) + `,"target":` + string(serving) + `}`
						ownership = []byte(strings.TrimSuffix(string(ownership), "}\n") + `,"subscription_repair":` + repair + "}\n")
					}
					subscriptionJSON, _ := json.Marshal(subscription)
					ownership = []byte(strings.TrimSuffix(string(ownership), "}\n") + `,"subscription_resources":` + string(subscriptionJSON) + "}\n")
				}
				if variant == 11 {
					// A normal legacy HTTPS record has no repair journal delimiter.
					renewal := hostadapter.RenewalAuthority{RecorderID: strings.Repeat("1", 32), Lineage: "sbxr-subscription", PublicIPv4: "8.8.8.8", Invocation: hostadapter.OfficialRenewalInvocation}
					subscription := hostadapter.SubscriptionResourceAuthority{PublicIPv4: "8.8.8.8", FirewallSHA256: strings.Repeat("2", 64)}
					additional := append(renewal.Resources(), subscription.Resources()...)
					additionalJSON, _ := json.Marshal(additional)
					ownership = bytes.Replace(ownership, []byte(`],"cleanup_checkpoint"`), append(append([]byte(","), additionalJSON[1:]...), []byte(`,"cleanup_checkpoint"`)...), 1)
					var fields map[string]json.RawMessage
					if json.Unmarshal(ownership, &fields) != nil {
						t.Fatal("normal legacy authority failed")
					}
					var extra []byte
					for range additional {
						extra = append(extra, ',')
						extra = append(extra, fields["release_identity"]...)
					}
					extra = append(extra, []byte(`],"finishing_release_identity"`)...)
					ownership = bytes.Replace(ownership, []byte(`],"finishing_release_identity"`), extra, 1)
					renewalJSON, _ := json.Marshal(renewal)
					subscriptionJSON, _ := json.Marshal(subscription)
					ownership = []byte(strings.TrimSuffix(string(ownership), "}\n") + `,"renewal":` + string(renewalJSON) + `,"subscription_resources":` + string(subscriptionJSON) + "}\n")
				}
				if variant == 5 {
					renewal := hostadapter.RenewalAuthority{RecorderID: strings.Repeat("1", 32), Lineage: "sbxr-subscription", PublicIPv4: "8.8.8.8", Invocation: hostadapter.OfficialRenewalInvocation}
					subscription := hostadapter.SubscriptionResourceAuthority{PublicIPv4: "8.8.8.8", FirewallSHA256: strings.Repeat("2", 64)}
					target := authority
					target.CertificateGeneration = 2
					for index := range target.CertificateSHA256 {
						target.CertificateSHA256[index] = strings.Repeat(string(rune('6'+index)), 64)
					}
					additional := append(renewal.Resources(), subscription.Resources()...)
					for index, resource := range authority.Resources() {
						targetResource := target.Resources()[index]
						if strings.Contains(resource, "/live/") {
							ownership = bytes.Replace(ownership, []byte(resource), []byte(targetResource), 1)
						}
						if strings.HasPrefix(targetResource, "/etc/letsencrypt/archive/") && strings.Contains(targetResource, "2.pem") {
							additional = append(additional, targetResource)
						}
					}
					additionalJSON, _ := json.Marshal(additional)
					ownership = bytes.Replace(ownership, []byte(`],"cleanup_checkpoint"`), append(append([]byte(","), additionalJSON[1:]...), []byte(`,"cleanup_checkpoint"`)...), 1)
					var fields map[string]json.RawMessage
					if json.Unmarshal(ownership, &fields) != nil {
						t.Fatal("repair authority failed")
					}
					var extra []byte
					for range additional {
						extra = append(extra, ',')
						extra = append(extra, fields["release_identity"]...)
					}
					extra = append(extra, []byte(`],"finishing_release_identity"`)...)
					ownership = bytes.Replace(ownership, []byte(`],"finishing_release_identity"`), extra, 1)
					renewalJSON, _ := json.Marshal(renewal)
					subscriptionJSON, _ := json.Marshal(subscription)
					targetJSON, _ := json.Marshal(target)
					repair := `{"operation_id":"` + strings.Repeat("3", 32) + `","kind":"repair subscription","direction":"forward","correction":"renew owned certificate","effects":["renew owned certificate","activate published certificate","resolve renewal evidence"],"completed_effects":["certificate published"],"checkpoint":"committed","source":` + string(serving) + `,"target":` + string(targetJSON) + `}`
					ownership = []byte(strings.TrimSuffix(string(ownership), "}\n") + `,"renewal":` + string(renewalJSON) + `,"subscription_repair":` + repair + `,"subscription_resources":` + string(subscriptionJSON) + "}\n")
				}
			}
			if variant == 7 || variant >= 8 {
				startup := hostadapter.ProxyStartupAuthority{DropInSHA256: strings.Repeat("9", 64), DirectoryCreated: true}
				startupResources, _ := json.Marshal(startup.Resources())
				ownership = bytes.Replace(ownership, []byte(`],"cleanup_checkpoint"`), append(append([]byte(","), startupResources[1:]...), []byte(`,"cleanup_checkpoint"`)...), 1)
				var fields map[string]json.RawMessage
				if json.Unmarshal(ownership, &fields) != nil {
					t.Fatal("startup authority failed")
				}
				creatorCount := len(startup.Resources())
				var extra []byte
				for range creatorCount {
					extra = append(extra, ',')
					extra = append(extra, fields["release_identity"]...)
				}
				extra = append(extra, []byte(`],"finishing_release_identity"`)...)
				ownership = bytes.Replace(ownership, []byte(`],"finishing_release_identity"`), extra, 1)
				startupJSON, _ := json.Marshal(startup)
				ownership = []byte(strings.TrimSuffix(string(ownership), "}\n") + `,"proxy_startup":` + string(startupJSON) + "}\n")
				if variant >= 8 {
					lockJSON, _ := json.Marshal(hostadapter.NewLockProvisioningAuthority())
					ownership = []byte(strings.TrimSuffix(string(ownership), "}\n") + `,"lock_provisioning":` + string(lockJSON) + "}\n")
				}
			} else if variant == 6 {
				authority, _ := json.Marshal(hostadapter.NewLockProvisioningAuthority())
				ownership = []byte(strings.TrimSuffix(string(ownership), "}\n") + `,"lock_provisioning":` + string(authority) + "}\n")
			}
			if variant == 15 {
				tunnel := hostadapter.TunnelAuthority{TunnelID: "12345678-1234-4234-8234-123456789abc", TokenSHA256: strings.Repeat("8", 64), BinarySHA256: strings.Repeat("9", 64)}
				var fields map[string]json.RawMessage
				if json.Unmarshal(ownership, &fields) != nil {
					t.Fatal("tunnel fixture authority")
				}
				var resources []string
				var creators []json.RawMessage
				json.Unmarshal(fields["permitted_resources"], &resources)
				json.Unmarshal(fields["resource_creating_releases"], &creators)
				index := 18 // Original proxy resources followed by boot lock provisioning.
				resources = append(append(append([]string{}, resources[:index]...), tunnel.Resources()...), resources[index:]...)
				for range tunnel.Resources() {
					creators = append(creators, fields["release_identity"])
				}
				resourceJSON, _ := json.Marshal(resources)
				creatorJSON, _ := json.Marshal(creators)
				ownership = bytes.Replace(ownership, fields["permitted_resources"], resourceJSON, 1)
				ownership = bytes.Replace(ownership, fields["resource_creating_releases"], creatorJSON, 1)
				tunnelJSON, _ := json.Marshal(tunnel)
				ownership = []byte(strings.TrimSuffix(string(ownership), "}\n") + `,"tunnel":` + string(tunnelJSON) + "}\n")
			}
			if variant >= 12 {
				retired := hostadapter.HTTPSRetirementAuthority{
					Serving:           hostadapter.ServingAuthority{LinkID: strings.Repeat("a", 32), CredentialSHA256: strings.Repeat("b", 64), CertificateGeneration: 1, CertificateSHA256: [4]string{strings.Repeat("c", 64), strings.Repeat("d", 64), strings.Repeat("e", 64), strings.Repeat("f", 64)}},
					Renewal:           hostadapter.RenewalAuthority{RecorderID: strings.Repeat("1", 32), Lineage: "sbxr-subscription", PublicIPv4: "8.8.8.8", Invocation: hostadapter.OfficialRenewalInvocation},
					Resources:         hostadapter.SubscriptionResourcesForEnablement("8.8.8.8", hostadapter.SubscriptionPreflight{}),
					ConfigurationMode: 0600, ConfigurationSHA256: strings.Repeat("6", 64), EvidenceSHA256: strings.Repeat("7", 64),
				}
				if variant == 13 {
					retired.Resources.RecorderDirectoryCreated = true
					retired.ConfigurationMode = 0644
				}
				var fields map[string]json.RawMessage
				if json.Unmarshal(ownership, &fields) != nil {
					t.Fatal("retained authority fixture")
				}
				// Insert retired resources before startup/lock resources, exactly
				// where the domain's canonical record producer puts them.
				var resources []string
				var creators []json.RawMessage
				if json.Unmarshal(fields["permitted_resources"], &resources) != nil || json.Unmarshal(fields["resource_creating_releases"], &creators) != nil {
					t.Fatal("retained resource fixture")
				}
				for i, resource := range resources {
					if strings.HasPrefix(resource, "/etc/systemd/system/sing-box.service.d") {
						resources = append(append(append([]string{}, resources[:i]...), retired.ResourcesList()...), resources[i:]...)
						for range retired.ResourcesList() {
							creators = append(creators, fields["release_identity"])
						}
						break
					}
				}
				resourceJSON, _ := json.Marshal(resources)
				creatorJSON, _ := json.Marshal(creators)
				ownership = bytes.Replace(ownership, fields["permitted_resources"], resourceJSON, 1)
				ownership = bytes.Replace(ownership, fields["resource_creating_releases"], creatorJSON, 1)
				retirementJSON, _ := json.Marshal(retired)
				ownership = []byte(strings.TrimSuffix(string(ownership), "}\n") + `,"https_retirement":` + string(retirementJSON) + "}\n")
			}
			ownershipPath := filepath.Join(fixture.root, "var/lib/sbxr/proxy-ownership.json")
			if err := os.WriteFile(ownershipPath, ownership, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(fixture.root, "usr/local/bin/sbxr")); err != nil {
				t.Fatal(err)
			}
			restorer := filepath.Join(fixture.root, "restore-newer-latest.sh")
			if err := buildBootstrapFile(bootstrapOptions{
				version: "2.0.1", sequence: 18, tag: "v2.0.1", commit: strings.Repeat("c", 40), output: restorer, root: fixture.root,
				amd64ExecutableSHA256: strings.Repeat("d", 64), arm64ExecutableSHA256: strings.Repeat("e", 64),
			}); err != nil {
				t.Fatal(err)
			}

			invalid := map[string][]byte{
				"unknown schema":             bytes.Replace(ownership, []byte(fmt.Sprintf(`"schema":%d`, schema)), []byte(`"schema":99`), 1),
				"unknown operation":          bytes.Replace(ownership, []byte(`"phase":`), []byte(`"operation":{},"phase":`), 1),
				"conflicting identity alias": bytes.Replace(ownership, []byte(`"Tag":`), []byte(`"tag":"v9.0.0","Tag":`), 1),
				"unknown resource":           bytes.Replace(ownership, []byte(`root:root 0600 one-link`), []byte(`unproved resource`), 1),
			}
			if variant == 15 {
				invalid["unknown tunnel field"] = bytes.Replace(ownership, []byte(`"tunnel_id":`), []byte(`"extra":true,"tunnel_id":`), 1)
				invalid["invalid tunnel id"] = bytes.Replace(ownership, []byte(`"tunnel_id":"12345678-1234-4234-8234-123456789abc"`), []byte(`"tunnel_id":"not-a-tunnel"`), 1)
				invalid["changed tunnel unit digest"] = bytes.Replace(ownership, []byte(hostadapter.TunnelUnitSHA256()), []byte(strings.Repeat("0", 64)), 1)
			}
			if variant >= 3 {
				var fields struct {
					Package string `json:"proxy_package_identity"`
				}
				if json.Unmarshal(ownership, &fields) != nil {
					t.Fatal("package authority fixture")
				}
				otherPackage := "https://deb.sagernet.org/ sing-box 1.13.19 amd64 24597120 fb628b8cedf3e4c7cb32aa9c5103e0457e65ebb35ef510d041118836ef3b33bf"
				if legacyPackage {
					otherPackage = "https://deb.sagernet.org/ sing-box 1.14.3 amd64 32297878 ed7feaa6c2083d58a7195866bf25a2693abc2beaf5c0d192c9370ffa39e0fd6e"
				}
				invalid["mixed package resources"] = bytes.Replace(ownership, []byte(`"proxy_package_identity":"`+fields.Package+`"`), []byte(`"proxy_package_identity":"`+otherPackage+`"`), 1)
			}
			if variant == 7 || variant >= 8 {
				invalid["changed startup authority"] = bytes.Replace(ownership, []byte(`"drop_in_sha256":"`+strings.Repeat("9", 64)+`"`), []byte(`"drop_in_sha256":"`+strings.Repeat("0", 64)+`"`), 1)
				finishing := bytes.Index(ownership, []byte(`],"finishing_release_identity"`))
				if finishing < 0 {
					t.Fatal("missing creator boundary")
				}
				lastCreator := bytes.LastIndex(ownership[:finishing], []byte(`,{"Repository"`))
				if lastCreator < 0 {
					t.Fatal("missing creator")
				}
				invalid["wrong provenance count"] = append(append([]byte{}, ownership[:lastCreator]...), ownership[finishing:]...)
			}
			if variant == 9 || variant == 10 || variant >= 12 {
				invalid["HTTP certificate claim"] = bytes.Replace(ownership, []byte(`"certificate_generation":0`), []byte(`"certificate_generation":1`), 1)
				invalid["HTTP dependency claim"] = bytes.Replace(ownership, []byte(`"certbot_created":false`), []byte(`"certbot_created":true`), 1)
				invalid["HTTP extra CA resource"] = bytes.Replace(ownership, []byte(`tcp/8443 comment=sbxr-subscription exact-owned`), []byte(`tcp/80 comment=sbxr-subscription exact-owned`), 1)
				invalid["HTTP unknown transport"] = bytes.Replace(ownership, []byte(`"http":true`), []byte(`"http":false`), 1)
			}
			if variant >= 12 {
				invalid["retirement missing field"] = bytes.Replace(ownership, []byte(`,"evidence_sha256":"`+strings.Repeat("7", 64)+`"`), nil, 1)
				invalid["retirement wrong mode"] = bytes.Replace(ownership, []byte(`"configuration_mode":`), []byte(`"configuration_mode":1,"unknown_mode":`), 1)
				invalid["retirement wrong nested shape"] = bytes.Replace(ownership, []byte(`"https_retirement":{"serving":{`), []byte(`"https_retirement":{"serving":{"http":true,`), 1)
				invalid["retirement unfinished migration"] = bytes.Replace(ownership, []byte(`,"https_retirement":`), []byte(`,"subscription_transport_migration":true,"https_retirement":`), 1)
			}
			for name, wrong := range invalid {
				t.Run(name, func(t *testing.T) {
					if err := os.WriteFile(ownershipPath, wrong, 0o600); err != nil {
						t.Fatal(err)
					}
					body, err := exec.Command("bash", restorer).CombinedOutput()
					if err == nil || !bytes.Contains(body, []byte("SOFTWARE-LIFECYCLE-INSTALL-PATH-REFUSED")) {
						t.Fatalf("invalid authority accepted: %v", err)
					}
					if _, err := os.Lstat(filepath.Join(fixture.root, "usr/local/bin/sbxr")); !os.IsNotExist(err) {
						t.Fatal("refusal restored an executable")
					}
				})
			}
			if err := os.WriteFile(ownershipPath, ownership, 0o600); err != nil {
				t.Fatal(err)
			}
			wrongInstalled := bytes.Replace(installedBefore, []byte(`"tag":"v2.0.0"`), []byte(`"tag":"v2x0x0"`), 1)
			if err := os.WriteFile(installedRecord, wrongInstalled, 0o600); err != nil {
				t.Fatal(err)
			}
			refused, refusedErr := exec.Command("bash", restorer).CombinedOutput()
			if refusedErr == nil || !bytes.Contains(refused, []byte("SOFTWARE-LIFECYCLE-INSTALL-PATH-REFUSED")) {
				t.Fatal("inexact Installed Record tag accepted")
			}
			if _, err := os.Lstat(filepath.Join(fixture.root, "usr/local/bin/sbxr")); !os.IsNotExist(err) {
				t.Fatal("inexact tag restored executable before refusal")
			}
			if err := os.WriteFile(installedRecord, installedBefore, 0o600); err != nil {
				t.Fatal(err)
			}
			if variant == 1 {
				t.Run("symlink executable parent", func(t *testing.T) {
					parent := filepath.Join(fixture.root, "usr/local/bin")
					if err := os.Rename(parent, parent+"-outside"); err != nil {
						t.Fatal(err)
					}
					if err := os.Symlink(parent+"-outside", parent); err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() {
						_ = os.Remove(filepath.Join(parent, "sbxr"))
						_ = os.Remove(parent)
						_ = os.Rename(parent+"-outside", parent)
					})
					body, err := exec.Command("bash", restorer).CombinedOutput()
					if err == nil || !bytes.Contains(body, []byte("SOFTWARE-LIFECYCLE-INSTALL-PATH-REFUSED")) {
						t.Fatal("restoration followed a symlink parent")
					}
					if _, err := os.Lstat(filepath.Join(parent, "sbxr")); !os.IsNotExist(err) {
						t.Fatal("unsafe restoration created an executable")
					}
				})
			}

			body, err := exec.Command("bash", restorer).CombinedOutput()
			if err != nil || !strings.Contains(string(body), "SOFTWARE-LIFECYCLE-INSTALL-REMOVAL-RESTORED") {
				t.Fatalf("restore = %v, %q", err, body)
			}
			restored, restoredErr := os.ReadFile(filepath.Join(fixture.root, "usr/local/bin/sbxr"))
			installedAfter, installedErr := os.ReadFile(installedRecord)
			ownershipAfter, ownershipErr := os.ReadFile(ownershipPath)
			if restoredErr != nil || !bytes.Equal(restored, fixture.executable) || installedErr != nil || !bytes.Equal(installedAfter, installedBefore) || ownershipErr != nil || !bytes.Equal(ownershipAfter, ownership) {
				t.Fatalf("restored=%v installed=%v ownership=%v", restoredErr, installedErr, ownershipErr)
			}

			finalOwnershipPath := filepath.Join(fixture.root, "var/lib/.sbxr-removal.json")
			if err := os.Rename(ownershipPath, finalOwnershipPath); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(installedRecord); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Dir(installedRecord)); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(fixture.root, "usr/local/bin/sbxr")); err != nil {
				t.Fatal(err)
			}
			body, err = exec.Command("bash", restorer).CombinedOutput()
			if err != nil || !strings.Contains(string(body), "SOFTWARE-LIFECYCLE-INSTALL-REMOVAL-RESTORED") {
				t.Fatalf("finalization restore = %v, %q", err, body)
			}
			finalOwnership, finalOwnershipErr := os.ReadFile(finalOwnershipPath)
			if finalOwnershipErr != nil || !bytes.Equal(finalOwnership, ownership) {
				t.Fatalf("finalization ownership=%v", finalOwnershipErr)
			}
		})
	}
}

func TestGeneratedInstallerRefusesWrongELFArchitectureBeforeMutation(t *testing.T) {
	fixture := newInstallerFixture(t)
	wrong := installerExecutable(t, installerPayload(t, "arm64"), "v2.0.0", strings.Repeat("a", 40), 17, "amd64")
	replaceInstallerArchiveProof(t, fixture.root, "amd64", wrong)

	body, err := exec.Command("bash", fixture.script).Output()
	if err == nil || strings.TrimSpace(string(body)) != "SOFTWARE-LIFECYCLE-INSTALL-RELEASE-REFUSED" {
		t.Fatalf("wrong ELF architecture = %v, %q", err, body)
	}
	if _, err := os.Lstat(filepath.Join(fixture.root, "usr/local/bin/sbxr")); !os.IsNotExist(err) {
		t.Fatalf("wrong ELF architecture changed the executable path: %v", err)
	}
}

func TestGeneratedInstallerRefusesAChangedSelfConsistentExecutable(t *testing.T) {
	fixture := newInstallerFixture(t)
	payload := installerPayload(t, "amd64")
	payload[len(payload)-1] ^= 1
	changed := installerExecutable(t, payload, "v2.0.0", strings.Repeat("a", 40), 17, "amd64")
	replaceInstallerArchiveProof(t, fixture.root, "amd64", changed)

	body, err := exec.Command("bash", fixture.script).Output()
	if err == nil || strings.TrimSpace(string(body)) != "SOFTWARE-LIFECYCLE-INSTALL-RELEASE-REFUSED" {
		t.Fatalf("changed executable = %v, %q", err, body)
	}
	if _, err := os.Lstat(filepath.Join(fixture.root, "usr/local/bin/sbxr")); !os.IsNotExist(err) {
		t.Fatalf("changed executable reached mutation: %v", err)
	}
}

func TestGeneratedInstallerRefusesExtraIndexMaterialBeforeMutation(t *testing.T) {
	fixture := newInstallerFixture(t)
	index := filepath.Join(fixture.root, "fixtures/release-index.json")
	body, err := os.ReadFile(index)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(index, append(body, []byte("{}\n")...), 0o600); err != nil {
		t.Fatal(err)
	}

	command := exec.Command("bash", fixture.script)
	var diagnostic bytes.Buffer
	command.Stderr = &diagnostic
	result, err := command.Output()
	if err == nil || strings.TrimSpace(string(result)) != "SOFTWARE-LIFECYCLE-INSTALL-RELEASE-REFUSED" || diagnostic.String() != "install/index/canonical-contract\n" {
		t.Fatalf("extra index material = %v, stdout=%q stderr=%q", err, result, diagnostic.String())
	}
	if _, err := os.Lstat(filepath.Join(fixture.root, "usr/local/bin/sbxr")); !os.IsNotExist(err) {
		t.Fatalf("extra index material changed the executable path: %v", err)
	}
}

func TestGeneratedInstallerLaunchesTheMenuThroughAControllingTerminal(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("the packaged linux/amd64 executable runs only on its native host")
	}
	fixture := newInstallerFixture(t)
	command := exec.Command("script", "-qec", fmt.Sprintf("bash %q </dev/null", fixture.script), "/dev/null")
	command.Env = append(os.Environ(), "SBXR_INSTALL_TEST_ROOT="+fixture.root)
	if body, err := command.CombinedOutput(); err != nil {
		t.Fatalf("terminal install = %v, %q", err, body)
	}
	if _, err := os.Stat(filepath.Join(fixture.root, "fixtures/launched")); err != nil {
		t.Fatalf("installed menu was not launched: %v", err)
	}
	locale, err := os.ReadFile(filepath.Join(fixture.root, "fixtures/launched-locale"))
	if err != nil || string(locale) != "C.UTF-8" {
		t.Fatalf("installed menu locale = %q, %v", locale, err)
	}
}

func TestGeneratedInstallerLaunchesTheMenuWithAUTF8Locale(t *testing.T) {
	if !strings.Contains(bootstrapBody, `LC_ALL='C.UTF-8' LANG='C.UTF-8' exec "$ROOT/usr/local/bin/sbxr" </dev/tty >/dev/tty 2>/dev/tty`) {
		t.Fatal("installer does not give the launched menu a UTF-8 locale")
	}
}

func TestGeneratedInstallerIsANoopForExactCurrent(t *testing.T) {
	fixture := newInstallerFixture(t)
	if body, err := exec.Command("bash", fixture.script).CombinedOutput(); err != nil {
		t.Fatalf("first install = %v, %q", err, body)
	}
	executable := filepath.Join(fixture.root, "usr/local/bin/sbxr")
	record := filepath.Join(fixture.root, "var/lib/sbxr/installed.json")
	beforeExecutable, _ := os.ReadFile(executable)
	beforeRecord, _ := os.ReadFile(record)
	if err := os.Remove(filepath.Join(fixture.root, "usr/bin/tar")); err != nil {
		t.Fatal(err)
	}
	aptMarker := filepath.Join(fixture.root, "fixtures/apt-called")
	if err := os.WriteFile(filepath.Join(fixture.root, "usr/bin/apt-get"), []byte(fmt.Sprintf("#!/usr/bin/env bash\nprintf called >%q\nexit 1\n", aptMarker)), 0o755); err != nil {
		t.Fatal(err)
	}

	body, err := exec.Command("bash", fixture.script).CombinedOutput()
	if err != nil || !strings.Contains(string(body), "SOFTWARE-LIFECYCLE-INSTALL-ALREADY-CURRENT") {
		t.Fatalf("second install = %v, %q", err, body)
	}
	afterExecutable, _ := os.ReadFile(executable)
	afterRecord, _ := os.ReadFile(record)
	if string(afterExecutable) != string(beforeExecutable) || string(afterRecord) != string(beforeRecord) {
		t.Fatal("exact-current install changed the installed pair")
	}
	if _, err := os.Stat(aptMarker); !os.IsNotExist(err) {
		t.Fatalf("exact-current install changed APT: %v", err)
	}
}

func TestGeneratedInstallerRefusesRemainingInstallationStates(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(t *testing.T, fixture installerFixture)
	}{
		{"older", func(t *testing.T, fixture installerFixture) {
			setInstalledIdentity(t, fixture.root, "v1.9.9", strings.Repeat("d", 40), 16)
		}},
		{"corrupt", func(t *testing.T, fixture installerFixture) {
			if err := os.WriteFile(filepath.Join(fixture.root, "usr/local/bin/sbxr"), []byte("corrupt"), 0o755); err != nil {
				t.Fatal(err)
			}
		}},
		{"contradictory", func(t *testing.T, fixture installerFixture) {
			replaceInstalledRecord(t, fixture.root, `"executable_sha256":"`, `"executable_sha256":"aaaaaaaa`)
		}},
		{"extra record line", func(t *testing.T, fixture installerFixture) {
			name := filepath.Join(fixture.root, "var/lib/sbxr/installed.json")
			body, err := os.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(name, append(body, []byte("{}\n")...), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"interrupted", func(t *testing.T, fixture installerFixture) {
			if err := os.Remove(filepath.Join(fixture.root, "usr/local/bin/sbxr")); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(fixture.root, "var/lib/sbxr/partial"), []byte("partial"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"unrelated", func(t *testing.T, fixture installerFixture) {
			if err := os.RemoveAll(filepath.Join(fixture.root, "usr/local/bin/sbxr")); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(fixture.root, "usr/local/bin/sbxr/data"), 0o755); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newInstallerFixture(t)
			if body, err := exec.Command("bash", fixture.script).CombinedOutput(); err != nil {
				t.Fatalf("initial install = %v, %q", err, body)
			}
			test.change(t, fixture)
			body, err := exec.Command("bash", fixture.script).CombinedOutput()
			if err == nil || !strings.Contains(string(body), "SOFTWARE-LIFECYCLE-INSTALL-PATH-REFUSED") {
				t.Fatalf("replacement = %v, %q", err, body)
			}

		})
	}
}

func TestGeneratedInstallerRefusesAValidHigherSequenceUnchanged(t *testing.T) {
	fixture := newInstallerFixture(t)
	if body, err := exec.Command("bash", fixture.script).CombinedOutput(); err != nil {
		t.Fatalf("initial install = %v, %q", err, body)
	}
	setInstalledIdentity(t, fixture.root, "v2.0.1", strings.Repeat("c", 40), 18)
	record := filepath.Join(fixture.root, "var/lib/sbxr/installed.json")
	before, _ := os.ReadFile(record)

	body, err := exec.Command("bash", fixture.script).CombinedOutput()
	after, _ := os.ReadFile(record)
	if err == nil || strings.TrimSpace(string(body)) != "SOFTWARE-LIFECYCLE-INSTALL-DOWNGRADE-REFUSED" || string(after) != string(before) {
		t.Fatalf("downgrade = %v, %q", err, body)
	}
}

func TestGeneratedInstallerRefusesOccupiedPathsWithoutFollowingLinks(t *testing.T) {
	t.Run("does not follow links", func(t *testing.T) {
		fixture := newInstallerFixture(t)
		outside := filepath.Join(fixture.root, "fixtures/outside")
		if err := os.WriteFile(outside, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(fixture.root, "usr/local/bin/sbxr")); err != nil {
			t.Fatal(err)
		}

		body, err := exec.Command("bash", fixture.script).CombinedOutput()
		kept, _ := os.ReadFile(outside)
		if err == nil || !strings.Contains(string(body), "SOFTWARE-LIFECYCLE-INSTALL-PATH-REFUSED") || string(kept) != "keep" {
			t.Fatalf("linked path = %v, %q, outside %q", err, body, kept)
		}
	})

	t.Run("occupied directory", func(t *testing.T) {
		fixture := newInstallerFixture(t)
		if err := os.MkdirAll(filepath.Join(fixture.root, "usr/local/bin/sbxr"), 0o755); err != nil {
			t.Fatal(err)
		}

		body, err := exec.Command("bash", fixture.script).CombinedOutput()
		if err == nil || strings.TrimSpace(string(body)) != "SOFTWARE-LIFECYCLE-INSTALL-PATH-REFUSED" {
			t.Fatalf("occupied directory = %v, %q", err, body)
		}
	})
}

func TestGeneratedInstallerReportsConcurrencyAndPrerequisite(t *testing.T) {
	for _, test := range []struct {
		name, marker, want string
		prepare            func(t *testing.T, fixture installerFixture)
	}{
		{"concurrency", "locked", "SOFTWARE-LIFECYCLE-INSTALL-CONCURRENT-MUTATION", nil},
		{"prerequisite", "", "SOFTWARE-LIFECYCLE-INSTALL-PREREQUISITE-FAILED", func(t *testing.T, fixture installerFixture) {
			if err := os.Remove(filepath.Join(fixture.root, "usr/bin/tar")); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(fixture.root, "usr/bin/apt-get"), []byte("#!/usr/bin/env bash\nexit 1\n"), 0o755); err != nil {
				t.Fatal(err)
			}
		}},
		{"prerequisite remains absent", "", "SOFTWARE-LIFECYCLE-INSTALL-PREREQUISITE-FAILED", func(t *testing.T, fixture installerFixture) {
			if err := os.Remove(filepath.Join(fixture.root, "usr/bin/tar")); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(fixture.root, "usr/bin/apt-get"), []byte("#!/usr/bin/env bash\nexit 0\n"), 0o755); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newInstallerFixture(t)
			if test.marker != "" {
				if err := os.WriteFile(filepath.Join(fixture.root, "fixtures", test.marker), []byte("1"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if test.prepare != nil {
				test.prepare(t, fixture)
			}
			body, err := exec.Command("bash", fixture.script).CombinedOutput()
			if err == nil || strings.TrimSpace(string(body)) != test.want {
				t.Fatalf("result = %v, %q", err, body)
			}
			if _, err := os.Lstat(filepath.Join(fixture.root, "usr/local/bin/sbxr")); !os.IsNotExist(err) {
				t.Fatalf("refusal changed executable path: %v", err)
			}
			matches, _ := filepath.Glob(filepath.Join(fixture.root, "tmp/sbxr-install.*"))
			if len(matches) != 0 {
				t.Fatalf("temporary material remains: %v", matches)
			}
		})
	}
}

func TestGeneratedInstallerRefusesOccupiedPathBeforeInstallEffects(t *testing.T) {
	fixture := newInstallerFixture(t)
	if err := os.MkdirAll(filepath.Join(fixture.root, "usr/local/bin/sbxr"), 0o755); err != nil {
		t.Fatal(err)
	}
	body, err := exec.Command("bash", fixture.script).CombinedOutput()
	if err == nil || !strings.Contains(string(body), "SOFTWARE-LIFECYCLE-INSTALL-PATH-REFUSED") {
		t.Fatalf("occupied path = %v, %q", err, body)
	}
	if info, err := os.Stat(filepath.Join(fixture.root, "usr/local/bin/sbxr")); err != nil || !info.IsDir() {
		t.Fatal("occupied path changed")
	}
}

func TestGeneratedInstallerRefusesHistoricalFullProductPathUnchanged(t *testing.T) {
	fixture := newInstallerFixture(t)
	commit := strings.Repeat("d", 40)
	payload := strings.Repeat("e", 64)
	body := fmt.Sprintf("#!/usr/bin/env bash\nprintf '%%s\\n' '%s'\n", fmt.Sprintf(`{"build":{"repository":"albertloky/SBXR","tag":"v1.0.15","commit":"%s","payload_sha256":"%s"},"architecture":"amd64","state_schema":2}`, commit, payload))
	indexSHA256 := writeHistoricalReleaseFixture(t, fixture.root, commit, []byte(body))
	target := fmt.Sprintf("/opt/sbxr/releases/v1.0.15-%s-%s/sbxr", commit, indexSHA256)
	physical := fixture.root + target
	if err := os.MkdirAll(filepath.Dir(physical), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(physical, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	active := filepath.Join(fixture.root, "usr/local/bin/sbxr")
	if err := os.Symlink(target, active); err != nil {
		t.Fatal(err)
	}

	result, err := exec.Command("bash", fixture.script).CombinedOutput()
	link, linkErr := os.Readlink(active)
	if err == nil || strings.TrimSpace(string(result)) != "SOFTWARE-LIFECYCLE-INSTALL-PATH-REFUSED" || linkErr != nil || link != target {
		t.Fatalf("legacy = %v, %q, link %q, %v", err, result, link, linkErr)
	}
}

func TestGeneratedInstallerDoesNotTrustAForgedHistoricalSelfReport(t *testing.T) {
	fixture := newInstallerFixture(t)
	commit := strings.Repeat("d", 40)
	body := fmt.Sprintf("#!/usr/bin/env bash\nprintf '%%s\\n' '%s'\n", fmt.Sprintf(`{"build":{"repository":"albertloky/SBXR","tag":"v1.0.15","commit":"%s","payload_sha256":"%s"},"architecture":"amd64","state_schema":2}`, commit, strings.Repeat("e", 64)))
	target := fmt.Sprintf("/opt/sbxr/releases/v1.0.15-%s-%s/sbxr", commit, strings.Repeat("f", 64))
	physical := fixture.root + target
	if err := os.MkdirAll(filepath.Dir(physical), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(physical, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(fixture.root, "usr/local/bin/sbxr")); err != nil {
		t.Fatal(err)
	}

	if result, err := exec.Command("bash", fixture.script).CombinedOutput(); err == nil || !strings.Contains(string(result), "SOFTWARE-LIFECYCLE-INSTALL-PATH-REFUSED") {
		t.Fatalf("install over forged legacy identity = %v, %q", err, result)
	}
	if link, err := os.Readlink(filepath.Join(fixture.root, "usr/local/bin/sbxr")); err != nil || link != target {
		t.Fatal("existing link changed")
	}
}

func writeHistoricalReleaseFixture(t *testing.T, root, commit string, executable []byte) string {
	t.Helper()
	archive := filepath.Join(root, "fixtures/legacy-sbxr-linux-amd64.tar.gz")
	writeInstallerArchive(t, archive, executable)
	body, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(body)
	index := fmt.Sprintf(`{"schema":1,"product":"sbxr","repository":"albertloky/SBXR","version":"1.0.15","sequence":16,"tag":"v1.0.15","commit":"%s","state_schema":2,"minimum_updater_schema":1,"assets":[{"role":"application-linux-amd64","name":"sbxr-linux-amd64.tar.gz","size":%d,"sha256":"%s"}]}`, commit, len(body), hex.EncodeToString(digest[:]))
	if err := os.WriteFile(filepath.Join(root, "fixtures/legacy-release-index.json"), []byte(index), 0o600); err != nil {
		t.Fatal(err)
	}
	indexDigest := sha256.Sum256([]byte(index))
	return hex.EncodeToString(indexDigest[:])
}

func replaceInstalledRecord(t *testing.T, root, old, new string) {
	t.Helper()
	name := filepath.Join(root, "var/lib/sbxr/installed.json")
	body, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	changed := strings.Replace(string(body), old, new, 1)
	if changed == string(body) {
		t.Fatalf("record does not contain %q", old)
	}
	if err := os.WriteFile(name, []byte(changed), 0o600); err != nil {
		t.Fatal(err)
	}
}

func setInstalledIdentity(t *testing.T, root, tag, commit string, sequence uint64) {
	t.Helper()
	executable := installerExecutable(t, installerPayload(t, "amd64"), tag, commit, sequence, "amd64")
	digest := sha256.Sum256(executable)
	if err := os.WriteFile(filepath.Join(root, "usr/local/bin/sbxr"), executable, 0o755); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(root, "var/lib/sbxr/installed.json")
	body, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	var record struct {
		Schema             int    `json:"schema"`
		Repository         string `json:"repository"`
		Tag                string `json:"tag"`
		Commit             string `json:"commit"`
		ReleaseIndexSHA256 string `json:"release_index_sha256"`
		Sequence           uint64 `json:"sequence"`
		Architecture       string `json:"architecture"`
		ExecutableSHA256   string `json:"executable_sha256"`
	}
	if err := json.Unmarshal(body, &record); err != nil {
		t.Fatal(err)
	}
	record.Tag, record.Commit, record.Sequence, record.ExecutableSHA256 = tag, commit, sequence, hex.EncodeToString(digest[:])
	body, err = json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, append(body, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

type installerFixture struct {
	root, script string
	executable   []byte
}

func newInstallerFixture(t *testing.T) installerFixture {
	t.Helper()
	root := t.TempDir()
	for _, directory := range []string{"bin", "etc", "run/lock", "tmp", "usr/bin", "usr/local/bin", "var/lib", "fixtures"} {
		if err := os.MkdirAll(filepath.Join(root, directory), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "etc/os-release"), []byte("ID=ubuntu\nVERSION_ID=24.04\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	payload := installerPayload(t, "amd64")
	executable := installerExecutable(t, payload, "v2.0.0", strings.Repeat("a", 40), 17, "amd64")
	archive := filepath.Join(root, "fixtures/sbxr-linux-amd64.tar.gz")
	writeInstallerArchive(t, archive, executable)
	archiveBody, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	archiveDigest := sha256.Sum256(archiveBody)
	armArchive := filepath.Join(root, "fixtures/sbxr-linux-arm64.tar.gz")
	armExecutable := installerExecutable(t, installerPayload(t, "arm64"), "v2.0.0", strings.Repeat("a", 40), 17, "arm64")
	writeInstallerArchive(t, armArchive, armExecutable)
	armArchiveBody, err := os.ReadFile(armArchive)
	if err != nil {
		t.Fatal(err)
	}
	armArchiveDigest := sha256.Sum256(armArchiveBody)
	indexBody := []byte(fmt.Sprintf(`{"schema":1,"repository":"albertloky/SBXR","tag":"v2.0.0","commit":"%s","sequence":17,"assets":[{"name":"install.sh","size":1,"sha256":"%s"},{"name":"sbxr-linux-amd64.tar.gz","size":%d,"sha256":"%s"},{"name":"sbxr-linux-arm64.tar.gz","size":%d,"sha256":"%s"}]}`, strings.Repeat("a", 40), strings.Repeat("b", 64), len(archiveBody), hex.EncodeToString(archiveDigest[:]), len(armArchiveBody), hex.EncodeToString(armArchiveDigest[:])))
	if err := os.WriteFile(filepath.Join(root, "fixtures/release-index.json"), append(indexBody, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	writeInstallerTools(t, root)
	script := filepath.Join(root, "install.sh")
	executableDigest := sha256.Sum256(executable)
	armExecutableDigest := sha256.Sum256(armExecutable)
	if err := buildBootstrapFile(bootstrapOptions{
		version: "2.0.0", sequence: 17, tag: "v2.0.0", commit: strings.Repeat("a", 40),
		output: script, root: root,
		amd64ExecutableSHA256: hex.EncodeToString(executableDigest[:]), arm64ExecutableSHA256: hex.EncodeToString(armExecutableDigest[:]),
	}); err != nil {
		t.Fatal(err)
	}
	return installerFixture{root: root, script: script, executable: executable}
}

var installerPayloadCache = struct {
	sync.Mutex
	values map[string][]byte
}{values: map[string][]byte{}}

func installerPayload(t *testing.T, architecture string) []byte {
	t.Helper()
	installerPayloadCache.Lock()
	defer installerPayloadCache.Unlock()
	if body := installerPayloadCache.values[architecture]; body != nil {
		return append([]byte(nil), body...)
	}
	directory := t.TempDir()
	source := filepath.Join(directory, "main.go")
	if err := os.WriteFile(source, []byte(`package main
import "os"
func main() {
	if root := os.Getenv("SBXR_INSTALL_TEST_ROOT"); root != "" {
		_ = os.WriteFile(root+"/fixtures/launched", []byte("launched"), 0600)
		_ = os.WriteFile(root+"/fixtures/capabilities", []byte("SBXR-SUBSCRIPTION-HTTP-V1 SBXR-SUBSCRIPTION-HTTPS-RETIREMENT-V1 SBXR-DEDICATED-TUNNEL-V1"), 0600)
		_ = os.WriteFile(root+"/fixtures/launched-locale", []byte(os.Getenv("LC_ALL")), 0600)
	}
}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(directory, "sbxr")
	command := exec.Command("go", "build", "-trimpath", "-ldflags=-s -w", "-o", output, source)
	command.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+architecture)
	if body, err := command.CombinedOutput(); err != nil {
		t.Fatalf("build %s fixture: %v, %s", architecture, err, body)
	}
	body, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	installerPayloadCache.values[architecture] = body
	return append([]byte(nil), body...)
}

func installerExecutable(t *testing.T, payload []byte, tag, commit string, sequence uint64, architecture string) []byte {
	t.Helper()
	digest := sha256.Sum256(payload)
	identity := struct {
		Schema        int    `json:"schema"`
		Repository    string `json:"repository"`
		Tag           string `json:"tag"`
		Commit        string `json:"commit"`
		Sequence      uint64 `json:"sequence"`
		Architecture  string `json:"architecture"`
		PayloadSHA256 string `json:"payload_sha256"`
	}{1, "albertloky/SBXR", tag, commit, sequence, architecture, hex.EncodeToString(digest[:])}
	document, err := json.Marshal(identity)
	if err != nil {
		t.Fatal(err)
	}
	documentDigest := sha256.Sum256(document)
	result := append([]byte(nil), payload...)
	result = append(result, document...)
	result = append(result, documentDigest[:]...)
	result = binary.LittleEndian.AppendUint64(result, uint64(len(document)))
	return append(result, []byte("SBXR-IDENTITY-V1")...)
}

func writeInstallerArchive(t *testing.T, name string, executable []byte) {
	t.Helper()
	file, err := os.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(file)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "sbxr", Mode: 0o755, Size: int64(len(executable))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(executable); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}

func replaceInstallerArchiveProof(t *testing.T, root, architecture string, executable []byte) {
	t.Helper()
	archive := filepath.Join(root, "fixtures/sbxr-linux-"+architecture+".tar.gz")
	oldBody, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	oldDigest := sha256.Sum256(oldBody)
	writeInstallerArchive(t, archive, executable)
	newBody, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	newDigest := sha256.Sum256(newBody)
	index := filepath.Join(root, "fixtures/release-index.json")
	indexBody, err := os.ReadFile(index)
	if err != nil {
		t.Fatal(err)
	}
	name := "sbxr-linux-" + architecture + ".tar.gz"
	oldProof := fmt.Sprintf(`"name":"%s","size":%d,"sha256":"%s"`, name, len(oldBody), hex.EncodeToString(oldDigest[:]))
	newProof := fmt.Sprintf(`"name":"%s","size":%d,"sha256":"%s"`, name, len(newBody), hex.EncodeToString(newDigest[:]))
	if err := os.WriteFile(index, []byte(strings.Replace(string(indexBody), oldProof, newProof, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeInstallerTools(t *testing.T, root string) {
	t.Helper()
	checksumCommand := "/usr/bin/shasum -a 256"
	statCommand := "/usr/bin/stat -f '%d:%i:%Lp:%l:%HT'"
	if runtime.GOOS == "linux" {
		checksumCommand = "/usr/bin/sha256sum"
		statCommand = "/usr/bin/stat -c '%d:%i:%a:%h:%F'"
	}
	write := func(name, body string) {
		path := filepath.Join(root, "usr/bin", name)
		if err := os.WriteFile(path, []byte("#!/usr/bin/env bash\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("id", `printf '0\n'`)
	write("uname", fmt.Sprintf(`case "${1-}" in -s) printf 'Linux\n' ;; -m) if [ -f %q/fixtures/unsupported ]; then printf 'riscv64\n'; elif [ -f %q/fixtures/arm64 ]; then printf 'aarch64\n'; else printf 'x86_64\n'; fi ;; *) exit 1 ;; esac`, root, root))
	write("curl", fmt.Sprintf(`out=''; legacy=''; while [ "$#" -gt 0 ]; do case "$1" in --output) out=$2; shift 2 ;; http*) url=$1; asset=${1##*/}; case "$url" in */v1.0.15/*) legacy='legacy-' ;; esac; shift ;; *) shift ;; esac; done; /bin/cp %q/fixtures/"$legacy$asset" "$out" || exit 1; printf 'https://release-assets.githubusercontent.com/exact\n200'`, root))
	write("sha256sum", fmt.Sprintf(`if [ "$#" -eq 0 ]; then %s; else %s "$1"; fi`, checksumCommand, checksumCommand))
	write("flock", fmt.Sprintf(`[ ! -f %q/fixtures/locked ]`, root))
	write("rm", `args=(); for value in "$@"; do [ "$value" = '--one-file-system' ] || args+=("$value"); done; exec /bin/rm "${args[@]}"`)
	write("sync", `exit 0`)
	write("stat", fmt.Sprintf(`format=$2; path=$3; case "$path" in /proc/*/fd/9) path=%q/run/lock/sbxr.lock ;; esac; facts=$(%s "$path") || exit 1; device=${facts%%%%:*}; rest=${facts#*:}; inode=${rest%%%%:*}; rest=${rest#*:}; mode=${rest%%%%:*}; rest=${rest#*:}; links=${rest%%%%:*}; kind=${rest#*:}; case "$kind" in 'Regular File') kind='regular file' ;; Directory) kind='directory' ;; 'Symbolic Link') kind='symbolic link' ;; esac; if [[ "$path" = */run/lock/sbxr.lock ]] && [ "$kind" = 'regular file' ]; then kind='regular empty file'; fi; case "$format" in '%%u:%%a:%%h:%%F') printf '0:%%s:%%s:%%s\n' "$mode" "$links" "$kind" ;; '%%u:%%a:%%F') printf '0:%%s:%%s\n' "$mode" "$kind" ;; '%%d:%%i:%%F') printf '%%s:%%s:%%s\n' "$device" "$inode" "$kind" ;; '%%d:%%i') printf '%%s:%%s\n' "$device" "$inode" ;; *) exit 1 ;; esac`, root, statCommand))
	for _, name := range []string{"chmod", "cmp", "cut", "dd", "find", "grep", "head", "mkdir", "mktemp", "mv", "od", "readlink", "sed", "tail", "tar", "tr", "wc"} {
		path, err := exec.LookPath(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(path, filepath.Join(root, "usr/bin", name)); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"chmod", "mkdir", "mv", "rm"} {
		if err := os.Symlink(filepath.Join("..", "usr", "bin", name), filepath.Join(root, "bin", name)); err != nil {
			t.Fatal(err)
		}
	}
}

func assertInstalledFixture(t *testing.T, root string, wantExecutable []byte) {
	t.Helper()
	assertInstalledFixtureForArchitecture(t, root, wantExecutable, "amd64")
}

func assertInstalledFixtureForArchitecture(t *testing.T, root string, wantExecutable []byte, architecture string) {
	t.Helper()
	executable := filepath.Join(root, "usr/local/bin/sbxr")
	got, err := os.ReadFile(executable)
	if err != nil || string(got) != string(wantExecutable) {
		t.Fatalf("installed executable = %q, %v", got, err)
	}
	if info, err := os.Stat(executable); err != nil || info.Mode().Perm() != 0o755 {
		t.Fatalf("executable mode = %v, %v", info, err)
	}
	directory := filepath.Join(root, "var/lib/sbxr")
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 1 || entries[0].Name() != "installed.json" {
		t.Fatalf("installed directory = %v, %v", entries, err)
	}
	if info, err := os.Stat(directory); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("installed directory mode = %v, %v", info, err)
	}
	record, err := os.Open(filepath.Join(directory, "installed.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer record.Close()
	var document map[string]any
	index, err := os.ReadFile(filepath.Join(root, "fixtures/release-index.json"))
	if err != nil {
		t.Fatal(err)
	}
	indexDigest, executableDigest := sha256.Sum256(index), sha256.Sum256(wantExecutable)
	wantRecord := map[string]any{
		"schema": float64(1), "repository": softwarelifecycle.Repository,
		"tag": "v2.0.0", "commit": strings.Repeat("a", 40), "sequence": float64(17),
		"architecture": architecture, "release_index_sha256": hex.EncodeToString(indexDigest[:]),
		"executable_sha256": hex.EncodeToString(executableDigest[:]),
	}
	if err := json.NewDecoder(io.LimitReader(record, 4097)).Decode(&document); err != nil || !reflect.DeepEqual(document, wantRecord) {
		t.Fatalf("installed record = %#v, %v", document, err)
	}
	if info, err := record.Stat(); err != nil || info.Mode().Perm() != 0o600 || info.Size() > 4096 {
		t.Fatalf("installed record mode = %v, %v", info, err)
	}
}

func installerAuthoritySnapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	result := map[string]string{}
	for _, name := range []string{"usr/local/bin/sbxr", "var/lib/sbxr"} {
		err := filepath.Walk(filepath.Join(root, name), func(path string, info os.FileInfo, err error) error {
			if os.IsNotExist(err) {
				return nil
			}
			if err != nil {
				return err
			}
			result[path] = info.Mode().String()
			if info.Mode().IsRegular() {
				body, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				result[path] += string(body)
			}
			if info.Mode()&os.ModeSymlink != 0 {
				target, err := os.Readlink(path)
				if err != nil {
					return err
				}
				result[path] += target
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return result
}

func TestGeneratedInstallerRefusesOrphanedProxyResources(t *testing.T) {
	fixture := newInstallerFixture(t)
	name := filepath.Join(fixture.root, "etc/sing-box/config.json")
	if err := os.MkdirAll(filepath.Dir(name), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte("preserve existing resource"), 0600); err != nil {
		t.Fatal(err)
	}
	body, err := exec.Command("bash", fixture.script).CombinedOutput()
	kept, readErr := os.ReadFile(name)
	if err == nil || !strings.Contains(string(body), "SOFTWARE-LIFECYCLE-INSTALL-PATH-REFUSED") || readErr != nil || string(kept) != "preserve existing resource" {
		t.Fatalf("orphaned resource=%v %s", err, body)
	}
}

// Execute only the download boundary, with inert local tools and no installer entry point.
func TestInstallerDownloadDeadlinesAndClassification(t *testing.T) {
	rust, err := os.ReadFile("../../tooling/rust-package/templates/install.sh.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	for name, source := range map[string]string{"go": bootstrapBody, "rust": string(rust)} {
		t.Run(name, func(t *testing.T) {
			start := strings.Index(source, "download() {")
			if start < 0 {
				t.Fatal("download boundary missing")
			}
			end := strings.Index(source[start:], "\nindex=")
			if end < 0 {
				t.Fatal("download boundary missing")
			}
			download := source[start : start+end]
			root := t.TempDir()
			bin := filepath.Join(root, "usr/bin")
			if err := os.MkdirAll(bin, 0o700); err != nil {
				t.Fatal(err)
			}
			sed, err := exec.LookPath("sed")
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(sed, filepath.Join(bin, "sed")); err != nil {
				t.Fatal(err)
			}
			for _, result := range []struct {
				status     int
				http, want string
			}{
				{28, "000", "unavailable"}, {28, "200", "unavailable"},
				{6, "000", "unavailable"}, {7, "000", "unavailable"},
				{35, "000", "unavailable"}, {60, "000", "unavailable"},
				{22, "503", "unavailable"}, {22, "404", "refused"}, {63, "200", "refused"},
			} {
				t.Run(fmt.Sprintf("%d-%s", result.status, result.http), func(t *testing.T) {
					// A stalled peer is simulated locally. The fake has no network capability;
					// it refuses to simulate a timeout unless both fixed deadlines are supplied.
					fake := fmt.Sprintf(`#!/bin/bash
connect=''; total=''
while [ "$#" -gt 0 ]; do
 case "$1" in --connect-timeout) connect=$2; shift 2 ;; --max-time) total=$2; shift 2 ;; *) shift ;; esac
done
[ "$connect:$total" = '10:120' ] || exit 99
/bin/sleep 0.05
printf 'https://github.com/test\n%s'
exit %d
`, result.http, result.status)
					if err := os.WriteFile(filepath.Join(bin, "curl"), []byte(fake), 0o700); err != nil {
						t.Fatal(err)
					}
					script := fmt.Sprintf("ROOT=%q\nREPOSITORY=test\nTAG=v1.0.0\nrelease_unavailable() { echo unavailable; echo \"$1\"; exit 3; }\nrelease_refused() { echo refused; echo \"$1\"; exit 2; }\n", root) + download + "\ndownload_or_finish release-index.json ignored 1048576\n"
					ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
					defer cancel()
					command := exec.CommandContext(ctx, "bash", "-c", script)
					command.WaitDelay = time.Second
					output, err := command.CombinedOutput()
					if err == nil || ctx.Err() != nil || !strings.HasPrefix(string(output), result.want+"\n") || !strings.Contains(string(output), fmt.Sprintf("download/curl asset=release-index.json exit=%d http=%s", result.status, result.http)) {
						t.Fatalf("download = %v, %q", err, output)
					}
				})
			}
		})
	}
}
