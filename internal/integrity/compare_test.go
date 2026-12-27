package integrity

import (
	"os"
	"reflect"
	"testing"

	"github.com/didierkamteu/watchpost/internal/baseline"
	"github.com/didierkamteu/watchpost/internal/scanner"
)

func TestCompareChanges(t *testing.T) {
	const path = "/srv/objet"
	file := scanner.Entry{Path: path, Type: "file", Mode: 0640, UID: 42, GID: 43, Size: 5, SHA256: "abc"}
	link := scanner.Entry{Path: path, Type: "symlink", Mode: 0777, Target: "../cible"}
	for _, tc := range []struct {
		name   string
		before scanner.Entry
		change func(*scanner.Entry)
		want   []string
	}{
		{"type", file, func(e *scanner.Entry) { e.Type = "directory"; e.SHA256 = "" }, []string{"type"}},
		{"contenu de même taille", file, func(e *scanner.Entry) { e.SHA256 = "def" }, []string{"contenu"}},
		{"taille", file, func(e *scanner.Entry) { e.Size++ }, []string{"contenu"}},
		{"mode", file, func(e *scanner.Entry) { e.Mode = 0600 }, []string{"mode"}},
		{"UID", file, func(e *scanner.Entry) { e.UID++ }, []string{"UID"}},
		{"GID", file, func(e *scanner.Entry) { e.GID++ }, []string{"GID"}},
		{"cible", link, func(e *scanner.Entry) { e.Target = "./cible" }, []string{"cible"}},
		{"changements simultanés", file, func(e *scanner.Entry) {
			e.Mode, e.UID, e.GID, e.SHA256 = 0600, 0, 0, "def"
		}, []string{"contenu", "mode", "UID", "GID"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := tc.before
			expected := baseline.Entry{
				Type: before.Type, Mode: &before.Mode, UID: &before.UID, GID: &before.GID,
				SHA256: before.SHA256, Target: before.Target,
			}
			if before.Type == "file" {
				expected.Size = &before.Size
			}
			ref := baseline.Baseline{Entries: map[string]baseline.Entry{path: expected}}
			after := before
			tc.change(&after)
			got := Compare(ref, scanner.Result{Entries: []scanner.Entry{after}})
			want := Report{Findings: []Finding{{Path: path, Kind: Modified, Fields: tc.want}}}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("rapport obtenu %+v, attendu %+v", got, want)
			}
		})
	}
}

func TestCompareCreatedAndDeleted(t *testing.T) {
	for _, tc := range []struct {
		name string
		kind Kind
	}{
		{"création", Created},
		{"suppression", Deleted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const path = "/srv/objet"
			var ref baseline.Baseline
			var scan scanner.Result
			if tc.kind == Created {
				scan.Entries = []scanner.Entry{{Path: path, Type: "directory"}}
			} else {
				ref.Entries = map[string]baseline.Entry{path: {Type: "directory"}}
			}
			got := Compare(ref, scan)
			want := Report{Findings: []Finding{{Path: path, Kind: tc.kind}}}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("rapport obtenu %+v, attendu %+v", got, want)
			}
		})
	}
}

func TestCompareUnverified(t *testing.T) {
	ref := baseline.Baseline{Entries: map[string]baseline.Entry{
		"/a":            {Type: "directory"},
		"/a/sous/doc":   {Type: "file"},
		"/a-voisin":     {Type: "file"},
		"/illisible":    {Type: "file"},
		"/inaccessible": {Type: "file"},
	}}
	scan := scanner.Result{
		Incomplete: true,
		Entries: []scanner.Entry{
			{Path: "/illisible", Type: "file", Mode: 0},
			{Path: "/a", Type: "directory"},
			{Path: "/a/nouveau", Type: "file"},
		},
		Errors: []*os.PathError{
			{Path: "/inaccessible", Err: os.ErrPermission},
			{Path: "/illisible", Err: os.ErrPermission},
			{Path: "/nouveau", Err: os.ErrPermission},
			{Path: "/a", Err: os.ErrPermission},
		},
	}
	want := Report{Incomplete: true, Findings: []Finding{
		{Path: "/a", Kind: Unverified},
		{Path: "/a-voisin", Kind: Deleted},
		{Path: "/a/nouveau", Kind: Unverified},
		{Path: "/a/sous/doc", Kind: Unverified},
		{Path: "/illisible", Kind: Unverified},
		{Path: "/inaccessible", Kind: Unverified},
		{Path: "/nouveau", Kind: Unverified},
	}}
	if got := Compare(ref, scan); !reflect.DeepEqual(got, want) {
		t.Fatalf("rapport obtenu %+v, attendu %+v", got, want)
	}
}

func TestCompareIncompleteWithoutPaths(t *testing.T) {
	ref := baseline.Baseline{Entries: map[string]baseline.Entry{"/a": {Type: "file"}}}
	got := Compare(ref, scanner.Result{Incomplete: true})
	want := Report{Incomplete: true, Findings: []Finding{{Path: "/a", Kind: Unverified}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("rapport obtenu %+v, attendu %+v", got, want)
	}
}
