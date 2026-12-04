package secmem

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"
	"unsafe"
)

func vmFlags(t *testing.T, addr uintptr) string {
	t.Helper()
	f, err := os.Open("/proc/self/smaps")
	if err != nil {
		t.Skip("no smaps:", err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	inside := false
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "VmFlags:") {
			if inside {
				return line
			}
			continue
		}
		var lo, hi uintptr
		if _, err := fmt.Sscanf(line, "%x-%x ", &lo, &hi); err == nil {
			inside = lo <= addr && addr < hi
		}
	}
	t.Fatalf("mapping for %#x not found", addr)
	return ""
}

func TestProtectedMapping(t *testing.T) {
	b, err := New(64)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Destroy()
	copy(b.Bytes(), bytes.Repeat([]byte{0xAA}, 64))
	flags := vmFlags(t, uintptr(unsafe.Pointer(&b.Bytes()[0])))
	t.Logf("mode=%s %s", b.Mode(), flags)
	switch b.Mode() {
	case ModeMlock:
		for _, want := range []string{" lo ", " dd ", " wf "} {
			if !strings.Contains(flags+" ", want) {
				t.Errorf("fallback mapping lacks %q", strings.TrimSpace(want))
			}
		}
	case ModeMemfdSecret:
		if !strings.Contains(flags+" ", " lo ") {
			t.Errorf("secretmem mapping not locked")
		}
	default:
		t.Fatal("no protection")
	}
}

func TestDestroyIsIdempotent(t *testing.T) {
	b, err := New(16)
	if err != nil {
		t.Fatal(err)
	}
	b.Destroy()
	b.Destroy()
	if b.Bytes() != nil {
		t.Fatal("Bytes non-nil after Destroy")
	}
}

func TestFallbackMappingFlags(t *testing.T) {
	b, err := locked(64)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Destroy()
	flags := vmFlags(t, uintptr(unsafe.Pointer(&b.Bytes()[0])))
	for _, want := range []string{" lo ", " dd ", " wf "} {
		if !strings.Contains(flags+" ", want) {
			t.Errorf("fallback mapping lacks %q: %s", strings.TrimSpace(want), flags)
		}
	}
}
