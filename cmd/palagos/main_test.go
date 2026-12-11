package main

import "testing"

func TestPrintable(t *testing.T) {
	got := printable("hi\x1b[2J\r‮evil\nyou: fake")
	if want := "hi�[2J��evil\n    you: fake"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}
