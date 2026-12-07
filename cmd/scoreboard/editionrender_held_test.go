package main

// The positive tie of editiontest.WithoutHexIDs to the command's own form (run 47757826377 of CI):
// the one line of a real `edition render` and the record it wrote lose the run id and the
// fingerprint, and keep what names them. A pattern that no longer matched the form would leave
// the ids in, and a short value would be taken for a leak again by chance.

import (
	"strings"
	"testing"

	"github.com/Qfour/falco-ctf-app/internal/edition"
	"github.com/Qfour/falco-ctf-app/internal/edition/editiontest"
)

func TestEditionRender_TheIDsOfItsLineAreTheOnesThatAreScrubbed(t *testing.T) {
	f := newErFix(t)
	out := f.out()
	code, stdout, stderr := runEd(append([]string{"render"}, f.args(out)...)...)
	m := renderOK.FindStringSubmatch(stdout)
	if code != exitAccepted || m == nil {
		t.Fatalf("render: exit %d, stdout %q, stderr %q; want exit 0 and the one line", code, stdout, stderr)
	}
	got := editiontest.WithoutHexIDs(stdout)
	if want := "ok run=<id> seats=3 challenges=1 key-fingerprint=<id>\n"; got != want {
		t.Errorf("the one line without its ids is %q, want %q", got, want)
	}
	for _, id := range m[1:] {
		if strings.Contains(got, id) {
			t.Errorf("the id %q is left in the line without its ids", id)
		}
	}
	record := f.tree.Read(editiontest.RenderOutRel + "/" + edition.EventRenderRecordFileName)
	if gotRecord := editiontest.WithoutHexIDs(record); strings.Contains(gotRecord, m[1]) || strings.Contains(gotRecord, m[2]) ||
		gotRecord != "# falco-ctf render-record v2\nrun-id\t<id>\nkey-fingerprint\t<id>\nscope\t<id>\n" {
		t.Errorf("the record without its ids is %q", gotRecord)
	}
}
