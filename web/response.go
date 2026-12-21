package web

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

// ApiError matches Java com.luixtech.boot.web.ApiError ({error, message}).
type ApiError struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

// WriteJSON encodes v as UTF-8 JSON with the given HTTP status code.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// WriteError writes a standardized ApiError JSON payload.
func WriteError(w http.ResponseWriter, status int, code, message string) {
	WriteJSON(w, status, ApiError{
		Error:   code,
		Message: message,
	})
}

// WriteNoContent writes HTTP 204 No Content.
func WriteNoContent(w http.ResponseWriter) {
	w.WriteHeader(http.StatusNoContent)
}

// WriteOK writes HTTP 200 OK with an empty body.
func WriteOK(w http.ResponseWriter) {
	w.WriteHeader(http.StatusOK)
}

// DecodeJSON decodes a JSON request body into dst.
// Returns io.EOF if the body is empty.
func DecodeJSON(r *http.Request, dst any) error {
	if r.Body == nil {
		return io.EOF
	}
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, 4<<20))
	if err := dec.Decode(dst); err != nil {
		return err
	}
	return nil
}

// DecodeOptionalJSON decodes a JSON body when present; empty bodies leave dst untouched.
func DecodeOptionalJSON(r *http.Request, dst any) error {
	err := DecodeJSON(r, dst)
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}
