package catalogue

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fikua/fikua-ohvea/services/attestation-registry/internal/model"
	"github.com/fikua/fikua-ohvea/services/attestation-registry/internal/sdjwtvc"
)

var publish = flag.Bool("publish", false, "write the schema documents that are not published yet")

const definitions = "../../data/attestations"

// Every version has its documents in published/. Those of the current one are
// what its definition says: a change of a definition needs another version.
func TestTheDocumentsArePublished(t *testing.T) {
	files, _ := filepath.Glob(definitions + "/*.json")
	older, _ := filepath.Glob(definitions + "/previous/*.json")
	for _, file := range append(files, older...) {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var def model.Definition
		if err := json.Unmarshal(raw, &def); err != nil {
			t.Fatal(err)
		}
		for _, schema := range def.Scheme.Schemas {
			name := documentFile(filepath.Base(file), def.Scheme.Version, schema.Format)
			want, err := Render(def, schema.Format)
			if err != nil {
				t.Fatal(err)
			}
			at := filepath.Join(definitions, publishedDir, name)
			got, err := os.ReadFile(at)
			if os.IsNotExist(err) && *publish {
				got, err = want, os.WriteFile(at, want, 0o600)
			}
			if err != nil {
				t.Errorf("%v: run go test ./internal/catalogue -publish", err)
				continue
			}
			if !strings.Contains(file, "/previous/") && !bytes.Equal(got, want) {
				t.Errorf("%s is not what the definition says: give it another version", name)
			}
		}
	}
}

// The hash of every published document. It never changes (ARB_21): it is in the
// catalogue and in issued credentials. A new document adds a line.
func TestWhatWasPublishedDoesNotChange(t *testing.T) {
	hashes := map[string]string{
		"eudi-pid-1.7.type-metadata.json":          "sha256-mBFicOB+bBJ0Dz7oAFWXpbtQPByPjMxwHWywA31T/a0=",
		"padro-barcelona-0.1.type-metadata.json":   "sha256-yFfyL2/WGh8xBE+GYfc8U1UImUHSPavRDMCX0eGDseM=",
		"eudi-pid-1.7.doctype.json":                "sha256-zj6BCgCA2MZc4eutNoX34QYFF1SYFKpf/Q1O+KNBFJ8=",
		"eudi-pid-1.7.1.doctype.json":              "sha256-6i/rTCDKxMevdTARxLlTmAy6g+7oY6aJyLq43YfduzM=",
		"eudi-pid-1.7.1.type-metadata.json":        "sha256-YJxTOraNXgNvUU1qv3YgFJBoth0sYTdM37r1XQsbf6o=",
		"padro-barcelona-0.2.0.type-metadata.json": "sha256-D0/nGnZPSme2XwQ356VRjbHW96+1yY8azY9ry/79ZmE=",
	}
	files, err := os.ReadDir(filepath.Join(definitions, publishedDir))
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if hashes[file.Name()] == "" {
			t.Errorf("%s has no hash here: add it, so that nobody changes the document", file.Name())
		}
	}
	for name, want := range hashes {
		raw, err := os.ReadFile(filepath.Join(definitions, publishedDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if got := sdjwtvc.Integrity(raw); got != want {
			t.Errorf("%s: %s", name, got)
		}
	}
}
