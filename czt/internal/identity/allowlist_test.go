package identity

import (
	"strings"
	"testing"
)

func TestAllowlistDenyByDefault(t *testing.T) {
	k, _ := Generate()
	pub := Encode(k.PublicKey())
	a, err := ParseAllowlist(strings.NewReader("\n# comment only\n" + pub + " # laptop\n"))
	if err != nil {
		t.Fatal(err)
	}
	e, ok := a.Lookup(k.PublicKey())
	if !ok || e.Label != "laptop" {
		t.Fatalf("lookup = %+v, %v", e, ok)
	}
	if e.AllowsCommand("/bin/true") {
		t.Fatal("key without cmd= allowed a command")
	}
}

func TestAllowlistCommands(t *testing.T) {
	k, _ := Generate()
	pub := Encode(k.PublicKey())
	a, err := ParseAllowlist(strings.NewReader(pub + " cmd=/usr/bin/uptime,/bin/ls\n"))
	if err != nil {
		t.Fatal(err)
	}
	e, _ := a.Lookup(k.PublicKey())
	if !e.AllowsCommand("/bin/ls") || e.AllowsCommand("/bin/sh") {
		t.Fatalf("command policy wrong: %+v", e)
	}
}

func TestAllowlistFailsClosed(t *testing.T) {
	k, _ := Generate()
	pub := Encode(k.PublicKey())
	for _, bad := range []string{
		pub + " shell=yes",
		pub + " cmd=bin/ls",
		pub + " cmd=/bin/../bin/ls",
		"notbase64!!! cmd=*",
		pub + "\n" + pub,
	} {
		if _, err := ParseAllowlist(strings.NewReader(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
