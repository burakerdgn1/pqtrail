package rescan

// Signer signs already-built statement bytes. Implementations live with the
// caller because this package does not hold keys.
type Signer interface {
	Sign(statement []byte) ([]byte, error)
}

// Appender appends an already-built envelope to a log.
type Appender interface {
	Append(envelope []byte) error
}

// Sign asks s to sign statement. It does not rebuild or inspect the bytes.
func Sign(statement []byte, s Signer) ([]byte, error) {
	if s == nil {
		return nil, ErrNilSigner
	}
	if len(statement) == 0 {
		return nil, ErrMalformed
	}
	return s.Sign(statement)
}

// Append asks a to append envelope.
func Append(envelope []byte, a Appender) error {
	if a == nil {
		return ErrNilSigner
	}
	if len(envelope) == 0 {
		return ErrMalformed
	}
	return a.Append(envelope)
}
