package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// Error is a failure whose message is meant for the user. Any layer may return it; WriteFailure
// answers it.
type Error struct {
	Status  int
	Code    string
	Message string
}

func (e *Error) Error() string { return e.Message }

// Fail builds an Error with the usual code of the status.
func Fail(status int, format string, args ...any) *Error {
	return &Error{Status: status, Code: errorCode(status), Message: fmt.Sprintf(format, args...)}
}

// Invalid reports wrong input: 400 INVALID_ARGUMENT.
func Invalid(format string, args ...any) *Error {
	return Fail(http.StatusBadRequest, format, args...)
}

// NotFound reports that something does not exist: 404 NOT_FOUND.
func NotFound(format string, args ...any) *Error {
	return Fail(http.StatusNotFound, format, args...)
}

// Conflict reports that the current state does not allow it: 409 DATA_CONFLICT.
func Conflict(format string, args ...any) *Error {
	return Fail(http.StatusConflict, format, args...)
}

// errorCode uses the same codes as luix-spring-boot.
func errorCode(status int) string {
	switch status {
	case http.StatusBadRequest:
		return "INVALID_ARGUMENT"
	case http.StatusForbidden:
		return "ACCESS_DENIED"
	case http.StatusConflict:
		return "DATA_CONFLICT"
	case http.StatusInternalServerError:
		return "INTERNAL_ERROR"
	}
	return strings.ToUpper(strings.ReplaceAll(http.StatusText(status), " ", "_"))
}

// WriteFailure answers an Error with its message. Any other error is logged and answered with
// HTTP 500 without its details.
func WriteFailure(w http.ResponseWriter, r *http.Request, err error) {
	var known *Error
	if errors.As(err, &known) {
		WriteError(w, known.Status, known.Code, known.Message)
		return
	}
	WriteInternalError(w, r, err)
}

// ReadJSON decodes the request body into dst, whose current values are the defaults. A body that
// is missing or wrong is an Invalid error.
func ReadJSON(r *http.Request, dst any) error {
	return InvalidBody(DecodeJSON(r, dst))
}

// ReadOptionalJSON is ReadJSON for bodies that may be left out.
func ReadOptionalJSON(r *http.Request, dst any) error {
	return InvalidBody(DecodeOptionalJSON(r, dst))
}

// InvalidBody turns an error of DecodeJSON into an Invalid error.
func InvalidBody(err error) error {
	if err == nil {
		return nil
	}
	var wrongType *json.UnmarshalTypeError
	if errors.As(err, &wrongType) && wrongType.Field != "" {
		return Invalid("%s has the wrong type", wrongType.Field)
	}
	return Invalid("The request body is not valid JSON")
}
