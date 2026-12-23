package quark

import "errors"

// Error is a failed call. Status is the HTTP status that describes the failure, a code of
// the Quark API, or 0.
type Error struct {
	Message string
	Status  int
}

func (e *Error) Error() string { return e.Message }

// StatusOf returns the status of an Error inside err, or 0.
func StatusOf(err error) int {
	var qe *Error
	if errors.As(err, &qe) {
		return qe.Status
	}
	return 0
}
