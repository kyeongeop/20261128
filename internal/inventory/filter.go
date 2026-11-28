package inventory

import (
	"errors"
	"time"

	"localtls/gateway/internal/certstore"
)

// Filter restricts inventory entries by expiry date.
//
// ExpiringBefore keeps entries whose NotAfter is at or before the given
// date; ExpiringWithinDays keeps entries that are still valid but expire
// within the given number of days; IncludeExpired decides whether already
// expired entries are shown.
type Filter struct {
	ExpiringBefore     time.Time
	HasExpiringBefore  bool
	ExpiringWithinDays int
	IncludeExpired     bool
}

// ParseFilter builds a Filter from HTTP query parameters. now anchors "days"
// calculations and is truncated to the local day boundary.
func ParseFilter(expiringBefore string, expiringWithinDays int, includeExpired bool, now time.Time) (Filter, error) {
	filter := Filter{
		ExpiringWithinDays: expiringWithinDays,
		IncludeExpired:     includeExpired,
	}
	if expiringBefore != "" {
		deadline, err := time.ParseInLocation("2006-01-02", expiringBefore, now.Location())
		if err != nil {
			return Filter{}, errors.New("到期日参数格式应为 YYYY-MM-DD")
		}
		// Include the whole deadline day, not just its first instant.
		filter.ExpiringBefore = deadline.Add(24*time.Hour - time.Nanosecond)
		filter.HasExpiringBefore = true
	}
	return filter, nil
}

// Apply returns the entries matching the filter.
func (f Filter) Apply(entries []certstore.Entry) []certstore.Entry {
	now := time.Now()
	out := make([]certstore.Entry, 0, len(entries))
	for _, entry := range entries {
		expired := entry.Expired(now)
		if expired {
			if !f.IncludeExpired {
				continue
			}
			// 已过期项只受 includeExpired 与到期日边界控制，
			// 不再参与“N 天内到期”窗口判断。
			if f.HasExpiringBefore && entry.NotAfter.After(f.ExpiringBefore) {
				continue
			}
			out = append(out, entry)
			continue
		}
		if f.HasExpiringBefore && entry.NotAfter.After(f.ExpiringBefore) {
			continue
		}
		if f.ExpiringWithinDays > 0 &&
			!entry.ExpiresWithin(time.Duration(f.ExpiringWithinDays)*24*time.Hour, now) {
			continue
		}
		out = append(out, entry)
	}
	return out
}
