// Package runner manages immutable GitHub Actions runner archives on one host.
package runner

import (
	"context"
	"errors"
)

// Target is the OS and architecture in an official runner asset name.
type Target string

// Archive identifies one release. Path is local to the host and never persisted.
type Archive struct {
	Path    string `json:"-"`
	SHA256  string `json:"sha256"`
	Version string `json:"version"`
	Size    int64  `json:"size"`
}

type archiveKey struct{}

// WithArchive binds one selection from guest creation through listener startup.
func WithArchive(ctx context.Context, a Archive) context.Context {
	return context.WithValue(ctx, archiveKey{}, a)
}

func FromContext(ctx context.Context) (Archive, bool) {
	a, ok := ctx.Value(archiveKey{}).(Archive)
	return a, ok
}

type invalidArchive struct{ error }

// IncompatibleHelper requires an operator to refresh the prepared Linux guest.
type IncompatibleHelper struct{}

func (IncompatibleHelper) Error() string {
	return "Linux guest helper cannot install runners. Update the helper and rebuild the prepared image if required, then run bivouac runner update"
}

func (e invalidArchive) Unwrap() error { return e.error }

// Invalid marks an archive-specific failure, as distinct from a guest boot failure.
func Invalid(err error) error {
	if err == nil {
		return nil
	}
	return invalidArchive{err}
}

func IsInvalid(err error) bool {
	var invalid invalidArchive
	return errors.As(err, &invalid)
}
