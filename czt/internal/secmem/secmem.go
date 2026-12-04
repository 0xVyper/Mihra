package secmem

type Mode uint8

const (
	ModeNone  Mode = iota
	ModeMlock      // anonymous mapping, locked, excluded from dumps
	ModeMemfdSecret
)

func (m Mode) String() string {
	switch m {
	case ModeMemfdSecret:
		return "memfd_secret"
	case ModeMlock:
		return "mlock"
	}
	return "none"
}

// Zero wipes a heap slice that held secret material (PEM/DER buffers).
func Zero(b []byte) { clear(b) }
