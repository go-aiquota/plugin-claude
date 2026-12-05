// Copyright (c) the go-aiquota authors.
// SPDX-License-Identifier: BSD-3-Clause

package main

import "testing"

// A malformed plan_display_name costs the name only: the plan is still read,
// so the mismatch check that runs on it does not fall silent (review of
// go-aiquota/proto#16, 2026-12-05).
func TestMalformedDisplayNameKeepsThePlan(t *testing.T) {
	for _, name := range []string{`5`, `{"a":1}`, `["Ultra"]`, `true`, `null`} {
		body := []byte(`{"organization":{"organization_type":"claude_team","plan_display_name":` + name + `}}`)
		plan, display := decodeProfile(body)
		if plan != "team" || display != "" {
			t.Errorf("plan_display_name %s: decodeProfile = (%q, %q), want (\"team\", \"\")", name, plan, display)
		}
	}
}

// Invisible and layout characters a terminal or a status bar would honour are
// refused: each one is a rune unicode.IsPrint rejects (Cf, Cc, Zs other than
// the ASCII space, Zl). They are built from code points so that none sits
// invisibly in this source.
func TestDisplayNameRefusesInvisibleRunes(t *testing.T) {
	for _, cp := range []rune{0x200b, 0x2066, 0x2069, 0x202e, 0x0085, 0x00a0, 0x200d, 0xfeff, 0x2028} {
		in := "Ul" + string(cp) + "tra"
		if got := cleanDisplayName(in); got != "" {
			t.Errorf("cleanDisplayName(%q) = %q, want \"\"", in, got)
		}
	}
}
