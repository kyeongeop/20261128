package httpapi

import (
	"errors"
	"net/http"
	"strings"
)

type Permission string

const (
	PermissionPublish        Permission = "packages.publish"
	PermissionQuarantine     Permission = "packages.quarantine"
	PermissionUnquarantine   Permission = "packages.unquarantine"
	PermissionExportEvidence Permission = "packages.evidence.export"
	PermissionAdminOverride  Permission = "packages.admin.override"
)

const (
	RolePublisher      = "publisher"
	RoleSecurity       = "security"
	RoleReleaseManager = "release-manager"
	RoleAdministrator  = "administrator"
)

var (
	ErrUnauthenticated = errors.New("authentication is required")
	ErrForbidden       = errors.New("permission denied")
)

type Principal struct {
	ID   string
	Role string
}

type Authorizer interface {
	Authorize(request *http.Request, permission Permission) (Principal, error)
}

type RoleAuthorizer struct {
	roles map[string]map[Permission]struct{}
}

func NewRoleAuthorizer() *RoleAuthorizer {
	return &RoleAuthorizer{roles: map[string]map[Permission]struct{}{
		RolePublisher: {
			PermissionPublish: {},
		},
		RoleSecurity: {
			PermissionQuarantine:     {},
			PermissionExportEvidence: {},
		},
		RoleReleaseManager: {
			PermissionUnquarantine: {},
		},
		RoleAdministrator: {
			PermissionAdminOverride: {},
		},
	}}
}

func (a *RoleAuthorizer) Authorize(request *http.Request, permission Permission) (Principal, error) {
	actor := strings.TrimSpace(request.Header.Get("X-Actor"))
	role := strings.TrimSpace(request.Header.Get("X-Role"))
	if actor == "" || role == "" {
		return Principal{}, ErrUnauthenticated
	}

	permissions, knownRole := a.roles[role]
	if !knownRole {
		return Principal{}, ErrUnauthenticated
	}
	if _, allowed := permissions[permission]; !allowed {
		return Principal{}, ErrForbidden
	}
	return Principal{ID: actor, Role: role}, nil
}
