package identity

import (
	"encoding/json"
	"fmt"
	"os"
)

// Fixture 是本地 JSON 夹具的顶层结构。
type Fixture struct {
	Actions []Action `json:"actions"`
	Roles   []Role   `json:"roles"`
}

// LoadFixture 从 JSON 文件加载动作目录与角色定义。
func LoadFixture(path string) (*Store, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read fixture: %w", err)
	}
	var fx Fixture
	if err := json.Unmarshal(data, &fx); err != nil {
		return nil, fmt.Errorf("parse fixture %s: %w", path, err)
	}
	store := NewStore()
	for _, a := range fx.Actions {
		if err := store.AddAction(a); err != nil {
			return nil, err
		}
	}
	for _, r := range fx.Roles {
		if err := store.PutRole(r); err != nil {
			return nil, err
		}
	}
	return store, nil
}
