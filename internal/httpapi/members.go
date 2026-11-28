package httpapi

import (
	"encoding/json"
	"fmt"
	"os"
)

// Member 是可以发出邀请的正式团队成员。
type Member struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Token string `json:"token"`
}

type memberFile struct {
	Members []Member `json:"members"`
}

// LoadMembers 从本地 JSON 夹具加载正式成员账号。
func LoadMembers(path string) (map[string]Member, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read members fixture: %w", err)
	}
	var file memberFile
	if err := json.Unmarshal(raw, &file); err != nil {
		return nil, fmt.Errorf("parse members fixture: %w", err)
	}
	members := make(map[string]Member, len(file.Members))
	for _, member := range file.Members {
		if member.Token == "" {
			continue
		}
		members[member.Token] = member
	}
	if len(members) == 0 {
		return nil, fmt.Errorf("members fixture %q contains no member", path)
	}
	return members, nil
}
