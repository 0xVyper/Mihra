// Package secmem holds long-lived secrets in memory the kernel will not
// hand to other processes.
//
// Preferred: memfd_secret (Linux >= 5.14, boot param secretmem.enable=1).
// Pages are removed from the kernel direct map, so /proc/pid/mem, ptrace
// PEEKDATA and most kernel-side readers fail; they are never swapped or
// dumped. Fallback: anonymous mmap + mlock + MADV_DONTDUMP + MADV_WIPEONFORK,
// which keeps the secret out of swap, core dumps and forked children but
// not out of ptrace.
//
// Neither protects against code running inside this process, nor against
// root reading registers at the moment of use. Transient copies made by
// crypto/tls during a handshake live on the ordinary heap.
package secmem

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// Buffer is a fixed-size secret region. Bytes aliases the mapping directly;
// callers must not let it escape beyond Destroy.
type Buffer struct {
	b    []byte
	mode Mode
}

// New allocates n bytes of protected memory.
func New(n int) (*Buffer, error) {
	if n <= 0 {
		return nil, fmt.Errorf("secmem: size %d", n)
	}
	if b, err := memfdSecret(n); err == nil {
		return b, nil
	}
	return locked(n)
}

func memfdSecret(n int) (*Buffer, error) {
	fd, err := unix.MemfdSecret(unix.O_CLOEXEC)
	if err != nil {
		return nil, err // ENOSYS: kernel or boot param; EMFILE etc.
	}
	defer unix.Close(fd)
	if err := unix.Ftruncate(fd, int64(n)); err != nil {
		return nil, err
	}
	b, err := unix.Mmap(fd, 0, n, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return nil, err
	}
	// secretmem pages are already unevictable; mlock keeps the accounting
	// explicit and is a no-op otherwise.
	unix.Mlock(b)
	return &Buffer{b: b, mode: ModeMemfdSecret}, nil
}

func locked(n int) (*Buffer, error) {
	b, err := unix.Mmap(-1, 0, n, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		return nil, fmt.Errorf("secmem: mmap: %w", err)
	}
	if err := unix.Mlock(b); err != nil {
		unix.Munmap(b)
		return nil, fmt.Errorf("secmem: mlock: %w (raise RLIMIT_MEMLOCK)", err)
	}
	if err := unix.Madvise(b, unix.MADV_DONTDUMP); err != nil {
		unix.Munmap(b)
		return nil, fmt.Errorf("secmem: MADV_DONTDUMP: %w", err)
	}
	if err := unix.Madvise(b, unix.MADV_WIPEONFORK); err != nil {
		unix.Munmap(b)
		return nil, fmt.Errorf("secmem: MADV_WIPEONFORK: %w", err)
	}
	return &Buffer{b: b, mode: ModeMlock}, nil
}

func (b *Buffer) Bytes() []byte { return b.b }
func (b *Buffer) Mode() Mode    { return b.mode }

// Destroy zeroes and unmaps. The slice from Bytes becomes invalid.
func (b *Buffer) Destroy() {
	if b.b == nil {
		return
	}
	clear(b.b)
	unix.Munmap(b.b)
	b.b = nil
}

// Harden applies process-wide controls: PR_SET_DUMPABLE=0 blocks core dumps
// and ptrace attach from same-uid non-root processes and makes /proc/self
// root-owned.
func Harden() error {
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("prctl(PR_SET_DUMPABLE, 0): %w", err)
	}
	return nil
}
