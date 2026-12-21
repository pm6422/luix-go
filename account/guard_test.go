package account

import (
	"errors"
	"testing"
)

func TestAdminUserGuard(t *testing.T) {
	admin := &AppUser{ID: "1", OIDCSub: "sub-admin", Enabled: true, Roles: []string{"ROLE_ADMIN"}}
	viewer := &AppUser{ID: "2", OIDCSub: "sub-viewer", Enabled: true, Roles: []string{"ROLE_VIEWER"}}
	oneAdmin := func() (int64, error) { return 1, nil }
	twoAdmins := func() (int64, error) { return 2, nil }

	// Cannot demote self
	err := AssertCanUpdateRoles(admin, []string{"ROLE_VIEWER"}, "sub-admin", "ROLE_ADMIN", twoAdmins)
	var ge *GuardError
	if !errors.As(err, &ge) || ge.Reason != ReasonCannotDemoteSelf {
		t.Fatalf("expected CANNOT_DEMOTE_SELF, got %v", err)
	}

	// Cannot demote last active admin
	err = AssertCanUpdateRoles(admin, []string{"ROLE_VIEWER"}, "sub-other", "ROLE_ADMIN", oneAdmin)
	if !errors.As(err, &ge) || ge.Reason != ReasonLastActiveAdmin {
		t.Fatalf("expected LAST_ACTIVE_ADMIN on demote, got %v", err)
	}

	// Can demote another admin when >= 2 exist
	if err := AssertCanUpdateRoles(admin, []string{"ROLE_VIEWER"}, "sub-other", "ROLE_ADMIN", twoAdmins); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Cannot disable self
	err = AssertCanSetEnabled(admin, false, "sub-admin", "ROLE_ADMIN", twoAdmins)
	if !errors.As(err, &ge) || ge.Reason != ReasonCannotDisableSelf {
		t.Fatalf("expected CANNOT_DISABLE_SELF, got %v", err)
	}

	// Cannot disable last active admin
	err = AssertCanSetEnabled(admin, false, "sub-other", "ROLE_ADMIN", oneAdmin)
	if !errors.As(err, &ge) || ge.Reason != ReasonLastActiveAdmin {
		t.Fatalf("expected LAST_ACTIVE_ADMIN on disable, got %v", err)
	}

	// Cannot delete self
	err = AssertCanDelete(admin, "sub-admin", "ROLE_ADMIN", twoAdmins)
	if !errors.As(err, &ge) || ge.Reason != ReasonCannotDeleteSelf {
		t.Fatalf("expected CANNOT_DELETE_SELF, got %v", err)
	}

	// Can delete viewer freely
	if err := AssertCanDelete(viewer, "sub-admin", "ROLE_ADMIN", oneAdmin); err != nil {
		t.Fatalf("unexpected error deleting viewer: %v", err)
	}
}
