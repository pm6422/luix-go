package account

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/go-chi/chi/v5"
	"github.com/pm6422/luix-go/tz"
	"github.com/pm6422/luix-go/web"
)

// UserResolver extracts the live authenticated AppUser from a request.
type UserResolver func(r *http.Request) *AppUser

// Handler exposes /open-api/accounts/*, /api/accounts/*, and /api/users/*.
type Handler struct {
	svc          *Service
	userResolver UserResolver
}

// NewHandler creates an account & user management HTTP Handler.
func NewHandler(svc *Service, userResolver UserResolver) *Handler {
	return &Handler{
		svc:          svc,
		userResolver: userResolver,
	}
}

// RegisterPublicRoutes registers endpoints readable without authentication.
func (h *Handler) RegisterPublicRoutes(r chi.Router) {
	r.Get("/open-api/accounts/user", h.getCurrentUser)
}

// RegisterAuthenticatedRoutes registers account endpoints requiring any authenticated user.
func (h *Handler) RegisterAuthenticatedRoutes(r chi.Router) {
	r.Put("/api/accounts/user", h.updatePreferences)
	r.Get("/api/accounts/all-supported-time-zones", h.listTimezones)
}

// RegisterAdminRoutes registers user management endpoints requiring ROLE_ADMIN.
func (h *Handler) RegisterAdminRoutes(r chi.Router) {
	r.Route("/api/users", func(r chi.Router) {
		r.Get("/", h.listUsers)
		r.Get("/available-roles", h.availableRoles)
		r.Put("/", h.updateUserFromBody)
		r.Put("/batch/status", h.batchUpdateStatus)
		r.Post("/batch/delete", h.batchDelete)
		r.Get("/{identifier}", h.getUserByIdentifier)
		r.Put("/{identifier}", h.updateUserByIdentifier)
		r.Delete("/{identifier}", h.deleteUser)
	})
}

// getCurrentUser always answers with isAuthenticated, so that a client can tell a guest from a failed request.
func (h *Handler) getCurrentUser(w http.ResponseWriter, r *http.Request) {
	user := h.userResolver(r)
	if user == nil {
		web.WriteJSON(w, http.StatusOK, map[string]any{"isAuthenticated": false})
		return
	}
	roles := make([]string, len(user.Roles))
	copy(roles, user.Roles)
	display := user.EffectiveDisplayName()
	var tzPtr *string
	if user.TimeZoneID != nil && strings.TrimSpace(*user.TimeZoneID) != "" {
		tzPtr = user.TimeZoneID
	}
	payload := map[string]any{
		"id":              user.ID,
		"username":        display,
		"email":           user.Email,
		"name":            display,
		"picture":         user.PictureURL,
		"timeZoneId":      tzPtr,
		"timeFormatId":    NormalizeTimeFormat(user.TimeFormatID),
		"enabled":         user.Enabled,
		"roleIds":         roles,
		"isAuthenticated": true,
		"isAdmin":         user.HasRole(h.svc.Properties().AdminRole),
	}
	web.WriteJSON(w, http.StatusOK, payload)
}

type accountPreferencesRequest struct {
	TimeZoneID   *string `json:"timeZoneId"`
	TimeFormatID string  `json:"timeFormatId"`
}

func (h *Handler) updatePreferences(w http.ResponseWriter, r *http.Request) {
	user := h.userResolver(r)
	if user == nil {
		web.WriteError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
		return
	}
	var req accountPreferencesRequest
	if err := web.DecodeJSON(r, &req); err != nil {
		web.WriteError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "Invalid request body")
		return
	}
	tzID := ""
	if req.TimeZoneID != nil {
		tzID = *req.TimeZoneID
	}
	saved, err := h.svc.UpdatePreferences(r.Context(), user.OIDCSub, tzID, req.TimeFormatID)
	if err != nil {
		writeAccountError(w, err)
		return
	}
	web.WriteJSON(w, http.StatusOK, saved)
}

func (h *Handler) listTimezones(w http.ResponseWriter, r *http.Request) {
	opts := tz.ListSupportedTimeZones(time.Now())
	resp := make([]map[string]string, 0, len(opts))
	for _, opt := range opts {
		resp = append(resp, map[string]string{
			"dictCode": opt.ID,
			"dictName": opt.Label,
		})
	}
	web.WriteJSON(w, http.StatusOK, resp)
}

func (h *Handler) listUsers(w http.ResponseWriter, r *http.Request) {
	users, err := h.svc.ListUsers(r.Context())
	if err != nil {
		web.WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	search := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("search")))
	rawRoleFilter := strings.TrimSpace(r.URL.Query().Get("roleIds"))
	if rawRoleFilter == "" {
		rawRoleFilter = strings.TrimSpace(r.URL.Query().Get("role"))
	}
	filterRoles := parseRoleFilter(rawRoleFilter)

	var enabledFilter *bool
	if rawEnabled := strings.TrimSpace(r.URL.Query().Get("enabled")); rawEnabled != "" {
		if b, err := strconv.ParseBool(rawEnabled); err == nil {
			enabledFilter = &b
		}
	}

	out := make([]UserSummary, 0, len(users))
	for _, u := range users {
		if search != "" {
			if !strings.Contains(strings.ToLower(u.Email), search) &&
				!strings.Contains(strings.ToLower(u.DisplayName), search) {
				continue
			}
		}
		if len(filterRoles) > 0 {
			matched := false
			for _, role := range u.Roles {
				if slices.Contains(filterRoles, role) {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		if enabledFilter != nil && u.Enabled != *enabledFilter {
			continue
		}
		out = append(out, toUserSummary(u))
	}
	web.WriteJSON(w, http.StatusOK, out)
}

func (h *Handler) availableRoles(w http.ResponseWriter, r *http.Request) {
	avail := h.svc.Properties().AvailableRoles
	roles := make([]RoleOption, 0, len(avail))
	for _, raw := range avail {
		norm := normalizeRoleToken(raw)
		short := strings.TrimPrefix(norm, "ROLE_")
		roles = append(roles, RoleOption{
			ID:    norm,
			Name:  short,
			Label: formatRoleLabel(short),
		})
	}
	web.WriteJSON(w, http.StatusOK, AvailableRolesResponse{
		Roles:      roles,
		SingleRole: h.svc.Properties().SingleRole,
	})
}

func (h *Handler) getUserByIdentifier(w http.ResponseWriter, r *http.Request) {
	identifier := chi.URLParam(r, "identifier")
	u, err := h.svc.FindByIDOrEmail(r.Context(), identifier)
	if err != nil {
		web.WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	if u == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	web.WriteJSON(w, http.StatusOK, toUserSummary(u))
}

type updateUserRequest struct {
	ID      string   `json:"id"`
	Email   string   `json:"email"`
	Role    string   `json:"role"`
	RoleIds []string `json:"roleIds"`
	Roles   []string `json:"roles"`
	Enabled *bool    `json:"enabled"`
}

func (h *Handler) updateUserFromBody(w http.ResponseWriter, r *http.Request) {
	var req updateUserRequest
	if err := web.DecodeJSON(r, &req); err != nil {
		web.WriteError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "Request body is required")
		return
	}
	identifier := req.ID
	if strings.TrimSpace(identifier) == "" {
		identifier = req.Email
	}
	h.doUpdateUser(w, r, identifier, req)
}

func (h *Handler) updateUserByIdentifier(w http.ResponseWriter, r *http.Request) {
	var req updateUserRequest
	if err := web.DecodeJSON(r, &req); err != nil {
		web.WriteError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "Request body is required")
		return
	}
	h.doUpdateUser(w, r, chi.URLParam(r, "identifier"), req)
}

func (h *Handler) doUpdateUser(w http.ResponseWriter, r *http.Request, identifier string, req updateUserRequest) {
	actor := h.userResolver(r)
	actingSub := ""
	if actor != nil {
		actingSub = actor.OIDCSub
	}
	targetRoles := resolveTargetRoles(req)
	updated, err := h.svc.UpdateUser(r.Context(), actingSub, identifier, targetRoles, req.Enabled)
	if err != nil {
		writeAccountError(w, err)
		return
	}
	web.WriteJSON(w, http.StatusOK, toUserSummary(updated))
}

func (h *Handler) batchUpdateStatus(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IDs     []string `json:"ids"`
		Enabled *bool    `json:"enabled"`
	}
	if err := web.DecodeJSON(r, &req); err != nil || req.Enabled == nil {
		web.WriteError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "Request body with ids and enabled is required")
		return
	}
	actor := h.userResolver(r)
	actingSub := ""
	if actor != nil {
		actingSub = actor.OIDCSub
	}
	affected, err := h.svc.BatchUpdateEnabled(r.Context(), actingSub, req.IDs, *req.Enabled)
	if err != nil {
		writeAccountError(w, err)
		return
	}
	web.WriteJSON(w, http.StatusOK, BatchOperationResult{AffectedCount: affected})
}

func (h *Handler) batchDelete(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IDs []string `json:"ids"`
	}
	if err := web.DecodeJSON(r, &req); err != nil {
		web.WriteError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "Request body with ids is required")
		return
	}
	actor := h.userResolver(r)
	actingSub := ""
	if actor != nil {
		actingSub = actor.OIDCSub
	}
	affected, err := h.svc.BatchDeleteUsers(r.Context(), actingSub, req.IDs)
	if err != nil {
		writeAccountError(w, err)
		return
	}
	web.WriteJSON(w, http.StatusOK, BatchOperationResult{AffectedCount: affected})
}

func (h *Handler) deleteUser(w http.ResponseWriter, r *http.Request) {
	actor := h.userResolver(r)
	actingSub := ""
	if actor != nil {
		actingSub = actor.OIDCSub
	}
	if err := h.svc.DeleteUser(r.Context(), actingSub, chi.URLParam(r, "identifier")); err != nil {
		writeAccountError(w, err)
		return
	}
	web.WriteNoContent(w)
}

func writeAccountError(w http.ResponseWriter, err error) {
	var guardErr *GuardError
	if errors.As(err, &guardErr) {
		web.WriteError(w, http.StatusBadRequest, string(guardErr.Reason), guardErr.Message)
		return
	}
	var valErr *ValidationError
	if errors.As(err, &valErr) {
		web.WriteError(w, http.StatusBadRequest, "INVALID_ARGUMENT", valErr.Message)
		return
	}
	web.WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
}

func resolveTargetRoles(req updateUserRequest) []string {
	if req.RoleIds != nil {
		return req.RoleIds
	}
	if req.Roles != nil {
		return req.Roles
	}
	if strings.TrimSpace(req.Role) != "" {
		return []string{req.Role}
	}
	return nil
}

func parseRoleFilter(raw string) []string {
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if norm := normalizeRoleToken(p); norm != "" && !slices.Contains(out, norm) {
			out = append(out, norm)
		}
	}
	return out
}

func formatRoleLabel(short string) string {
	parts := strings.Split(strings.ToLower(short), "_")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			continue
		}
		runes := []rune(p)
		runes[0] = unicode.ToUpper(runes[0])
		out = append(out, string(runes))
	}
	return strings.Join(out, " ")
}
