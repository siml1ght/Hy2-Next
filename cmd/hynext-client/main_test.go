package main

import (
	"testing"

	"github.com/siml1ght/Hy2-Next/hynext"
)

func TestResolveClientMimicHop(t *testing.T) {
	const cliList = "a.mimic.json,b.mimic.json"

	t.Run("absent preserves CLI list", func(t *testing.T) {
		p, err := hynext.ParseShareURI("hynext://testpsk@example.com:19443")
		if err != nil {
			t.Fatal(err)
		}
		if p.MimicHopSet {
			t.Fatal("expected MimicHopSet=false when parameter is absent")
		}
		if got := resolveClientMimicHop(cliList, p); got != cliList {
			t.Fatalf("got %q, want %q", got, cliList)
		}
		if got := resolveClientMimicHop("", p); got != "" {
			t.Fatalf("got %q, want empty", got)
		}
	})

	t.Run("explicit false clears CLI list", func(t *testing.T) {
		p, err := hynext.ParseShareURI("hynext://testpsk@example.com:19443?mimic_hop=0")
		if err != nil {
			t.Fatal(err)
		}
		if !p.MimicHopSet || p.MimicHop {
			t.Fatalf("expected MimicHopSet=true MimicHop=false, got set=%v hop=%v", p.MimicHopSet, p.MimicHop)
		}
		if got := resolveClientMimicHop(cliList, p); got != "" {
			t.Fatalf("got %q, want empty string", got)
		}
	})

	t.Run("explicit true permits CLI list or defaults to builtin", func(t *testing.T) {
		p, err := hynext.ParseShareURI("hynext://testpsk@example.com:19443?mimic_hop=1")
		if err != nil {
			t.Fatal(err)
		}
		if !p.MimicHopSet || !p.MimicHop {
			t.Fatalf("expected MimicHopSet=true MimicHop=true, got set=%v hop=%v", p.MimicHopSet, p.MimicHop)
		}
		if got := resolveClientMimicHop(cliList, p); got != cliList {
			t.Fatalf("got %q, want %q", got, cliList)
		}
		if got := resolveClientMimicHop("", p); got != "builtin" {
			t.Fatalf("got %q, want \"builtin\"", got)
		}
	})
}
