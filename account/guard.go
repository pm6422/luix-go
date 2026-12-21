package account

import (
	"fmt"
	"slices"
	"strings"
)

// GuardReason classifies admin safety guard rejections.
type GuardReason string

const (
	ReasonInvalidRole       GuardReason = "INVALID_ROLE"
	ReasonCannotDemoteSelf  GuardReason = "CANNOT_DEMOTE_SELF"
	ReasonCannotDisableSelf GuardReason = "CANNOT_DISABLE_SELF"
	ReasonCannotDeleteSelf  GuardReason = "CANNOT_DELETE_SELF"
	ReasonLastActiveAdmin   GuardReason = "LAST_ACTIVE_ADMIN"
)

// GuardError is returned when an admin operation violates self-lockout or last-admin safety rules.
type GuardError struct {
	Reason  GuardReason
	Message string
}

func (e *GuardError) Error() string {
	return fmt.Sprintf("%s: %s", e.Reason, e.Message)
}

// AssertCanUpdateRoles verifies role update safety constraints.
func AssertCanUpdateRoles(target *AppUser, targetRoles []string, actingSubject, adminRole string, activeAdminCount func() (int64, error)) error {
	hasNonBlank := false
	for _, r := range targetRoles {
		if strings.TrimSpace(r) != "" {
			hasNonBlank = true
			break
		}
	}
	if !hasNonBlank {
		return &GuardError{Reason: ReasonInvalidRole, Message: "At least one valid role is required"}
	}

	willHaveAdmin := slices.Contains(targetRoles, adminRole)
	if isSameUser(target, actingSubject) && !willHaveAdmin {
		return &GuardError{Reason: ReasonCannotDemoteSelf, Message: "You cannot remove your own administrator role"}
	}

	if target.Enabled && target.HasRole(adminRole) && !willHaveAdmin {
		count, err := activeAdminCount()
		if err != nil {
			return err
		}
		if count <= 1 {
			return &GuardError{Reason: ReasonLastActiveAdmin, Message: "At least one enabled administrator account must remain"}
		}
	}
	return nil
}

// AssertCanSetEnabled verifies enabled-state toggle safety constraints.
func AssertCanSetEnabled(target *AppUser, targetEnabled bool, actingSubject, adminRole string, activeAdminCount func() (int64, error)) error {
	if !target.Enabled || targetEnabled {
		return nil
	}
	if isSameUser(target, actingSubject) {
		return &GuardError{Reason: ReasonCannotDisableSelf, Message: "You cannot disable your own account"}
	}
	if target.HasRole(adminRole) {
		count, err := activeAdminCount()
		if err != nil {
			return err
		}
		if count <= 1 {
			return &GuardError{Reason: ReasonLastActiveAdmin, Message: "At least one enabled administrator account must remain"}
		}
	}
	return nil
}

// AssertCanDelete verifies deletion safety constraints.
func AssertCanDelete(target *AppUser, actingSubject, adminRole string, activeAdminCount func() (int64, error)) error {
	if isSameUser(target, actingSubject) {
		return &GuardError{Reason: ReasonCannotDeleteSelf, Message: "You cannot delete your own account"}
	}
	if target.Enabled && target.HasRole(adminRole) {
		count, err := activeAdminCount()
		if err != nil {
			return err
		}
		if count <= 1 {
			return &GuardError{Reason: ReasonLastActiveAdmin, Message: "At least one enabled administrator account must remain"}
		}
	}
	return nil
}

func isSameUser(target *AppUser, actingSubject string) bool {
	return target != nil && strings.TrimSpace(actingSubject) != "" && target.OIDCSub == actingSubject
}
