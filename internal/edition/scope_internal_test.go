package edition

// ADR-0056 V96 (A4e-5, amendment 18), the library's side: CheckInput and RenderEventInput take the
// scope as exactly one of a story path and AllChallenges, so an empty path is never "every
// challenge". The four combinations, through scopeArgsErr and through both validate methods.

import (
	"errors"
	"testing"
)

func TestScopeArgs_ExactlyOneOfStoryAndAllChallenges(t *testing.T) {
	for _, c := range []struct {
		name     string
		story string
		all      bool
		ok       bool
	}{
		{"a story alone", "story.gen.yaml", false, true},
		{"every challenge alone", "", true, true},
		{"neither (an empty story is not every challenge)", "", false, false},
		{"both", "story.gen.yaml", true, false},
	} {
		err := scopeArgsErr(c.story, c.all)
		var ie *InputError
		switch {
		case c.ok && err != nil:
			t.Errorf("%s: %v, want no error", c.name, err)
		case !c.ok && !errors.As(err, &ie):
			t.Errorf("%s: %v, want an *InputError", c.name, err)
		}
		if c.ok {
			continue
		}
		// validate refuses it before anything else is looked at.
		if err := (CheckInput{StoryFile: c.story, AllChallenges: c.all}).validate(); !errors.As(err, &ie) {
			t.Errorf("CheckInput, %s: %v, want an *InputError", c.name, err)
		}
		if err := (RenderEventInput{StoryFile: c.story, AllChallenges: c.all}).validate(); !errors.As(err, &ie) {
			t.Errorf("RenderEventInput, %s: %v, want an *InputError", c.name, err)
		}
	}
}
