// Package scope implements token scope validation and matching:
// explicit actions, namespace-prefix containment and optional package globs.
package scope

import (
	"errors"
	"path"
	"regexp"
	"strings"
)

// Actions that a token may be allowed to perform.
const (
	ActionRead    = "read"
	ActionPublish = "publish"
	ActionRevoke  = "revoke"
)

// Purposes are presets over the explicit action set.
const (
	PurposeReadonly = "readonly"
	PurposePublish  = "publish"
	PurposeRevoke   = "revoke"
	PurposeCustom   = "custom"
)

var (
	ErrInvalidPrefix  = errors.New("invalid namespace prefix")
	ErrInvalidPattern = errors.New("invalid package pattern")
	ErrInvalidAction  = errors.New("invalid action")
	ErrInvalidPurpose = errors.New("invalid token purpose")
)

var validActions = map[string]bool{
	ActionRead:    true,
	ActionPublish: true,
	ActionRevoke:  true,
}

// segmentRe matches one lowercase namespace/name segment. Requiring an
// alphanumeric first character rules out ".", ".." and hidden traversal.
var segmentRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)

// versionRe matches a single package version segment.
var versionRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._+-]*$`)

// ValidateNamespace checks a fully qualified namespace such as "acme/team-a".
func ValidateNamespace(namespace string) error {
	if namespace == "" || strings.HasPrefix(namespace, "/") || strings.HasSuffix(namespace, "/") {
		return ErrInvalidPrefix
	}
	for _, segment := range strings.Split(namespace, "/") {
		if !segmentRe.MatchString(segment) {
			return ErrInvalidPrefix
		}
	}
	return nil
}

// ValidatePrefix checks the namespace prefix embedded in a token.
func ValidatePrefix(prefix string) error {
	return ValidateNamespace(prefix)
}

// ValidateName checks a package name segment.
func ValidateName(name string) error {
	if !segmentRe.MatchString(name) {
		return errors.New("invalid package name")
	}
	return nil
}

// ValidateVersion checks a package version segment.
func ValidateVersion(version string) error {
	if !versionRe.MatchString(version) {
		return errors.New("invalid package version")
	}
	return nil
}

// ValidatePattern checks an optional package glob. An empty pattern is valid
// and means "every package inside the namespace prefix".
func ValidatePattern(pattern string) error {
	if pattern == "" {
		return nil
	}
	if _, err := path.Match(pattern, ""); err != nil {
		return ErrInvalidPattern
	}
	return nil
}

// ValidateAction checks a single explicit action.
func ValidateAction(action string) error {
	if !validActions[action] {
		return ErrInvalidAction
	}
	return nil
}

// PurposeActions maps a purpose to its fixed set of explicit actions.
func PurposeActions(purpose string) ([]string, error) {
	switch purpose {
	case PurposeReadonly:
		return []string{ActionRead}, nil
	case PurposePublish:
		return []string{ActionRead, ActionPublish}, nil
	case PurposeRevoke:
		return []string{ActionRead, ActionRevoke}, nil
	default:
		return nil, ErrInvalidPurpose
	}
}

// HasAction reports whether actions contain action.
func HasAction(actions []string, action string) bool {
	for _, allowed := range actions {
		if allowed == action {
			return true
		}
	}
	return false
}

// PrefixMatches reports whether namespace is the prefix itself or a strict
// descendant of it. Prefix "acme/team-a" matches "acme/team-a" and
// "acme/team-a/web" but never "acme/team-ab".
func PrefixMatches(prefix, namespace string) bool {
	if namespace == prefix {
		return true
	}
	return strings.HasPrefix(namespace, prefix+"/")
}

// PatternMatches applies the optional glob. A pattern without a slash is
// matched against the package name only; a pattern containing a slash is
// matched against the full "namespace/name" coordinate.
func PatternMatches(pattern, namespace, name string) (bool, error) {
	if pattern == "" {
		return true, nil
	}
	target := name
	if strings.Contains(pattern, "/") {
		target = namespace + "/" + name
	}
	ok, err := path.Match(pattern, target)
	if err != nil {
		return false, err
	}
	return ok, nil
}
