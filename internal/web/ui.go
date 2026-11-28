package web

import (
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"sharedfolders/internal/store"
)

type indexPageData struct {
	Title string
	Tree  *store.TreeNode
	Users []store.User
}

type permissionPageData struct {
	Title           string
	Permissions     store.Permissions
	Users           []store.User
	UserByID        map[string]store.User
	EffectiveByUser map[string]store.ResolvedPermission
	DeniedByUser    map[string]store.ResolvedPermission
	ExplicitByUser  map[string]string
	MoveTargets     []store.NodeView
	Error           string
	Notice          string
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	data := indexPageData{
		Title: "共享空间",
		Tree:  s.store.Tree(),
		Users: s.store.Users(),
	}
	s.render(w, http.StatusOK, "index.html", data)
}

func (s *Server) handlePermissionPage(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("id")
	permissions, err := s.store.ResolvePermissions(nodeID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	data := s.permissionPageData(permissions)
	data.Notice = r.URL.Query().Get("notice")
	data.Error = r.URL.Query().Get("error")
	s.render(w, http.StatusOK, "permissions.html", data)
}

func (s *Server) permissionPageData(permissions store.Permissions) permissionPageData {
	users := s.store.Users()
	data := permissionPageData{
		Title:           "权限 · " + permissions.Node.Name,
		Permissions:     permissions,
		Users:           users,
		UserByID:        make(map[string]store.User, len(users)),
		EffectiveByUser: make(map[string]store.ResolvedPermission),
		DeniedByUser:    make(map[string]store.ResolvedPermission),
		ExplicitByUser:  make(map[string]string),
	}
	for _, user := range users {
		data.UserByID[user.ID] = user
	}
	for _, entry := range permissions.Effective {
		data.EffectiveByUser[entry.User.ID] = entry
	}
	for _, entry := range permissions.Denied {
		data.DeniedByUser[entry.User.ID] = entry
	}
	for _, entry := range permissions.Explicit {
		data.ExplicitByUser[entry.User.ID] = entry.Role
	}
	for _, node := range s.store.Nodes() {
		if node.Type != store.NodeFolder || node.ID == permissions.Node.ID {
			continue
		}
		if strings.HasPrefix(node.Path, permissions.Node.Path+"/") {
			continue
		}
		data.MoveTargets = append(data.MoveTargets, node)
	}
	sort.Slice(data.MoveTargets, func(i, j int) bool {
		return data.MoveTargets[i].Path < data.MoveTargets[j].Path
	})
	return data
}

func (s *Server) handlePermissionForm(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("id")
	if err := r.ParseForm(); err != nil {
		s.redirectPermission(w, r, nodeID, "", "表单格式错误")
		return
	}
	userID := r.FormValue("user_id")
	role := r.FormValue("role")
	var err error
	if role == "" || role == "inherit" {
		_, err = s.store.DeletePermission(nodeID, userID)
	} else {
		_, err = s.store.SetPermission(nodeID, userID, role)
	}
	if err != nil {
		s.redirectPermission(w, r, nodeID, "", err.Error())
		return
	}
	s.redirectPermission(w, r, nodeID, "权限已更新，继承范围与来源已重新计算", "")
}

func (s *Server) handleMoveForm(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("id")
	if err := r.ParseForm(); err != nil {
		s.redirectPermission(w, r, nodeID, "", "表单格式错误")
		return
	}
	if _, err := s.store.MoveNode(nodeID, r.FormValue("parent_id")); err != nil {
		s.redirectPermission(w, r, nodeID, "", err.Error())
		return
	}
	s.redirectPermission(w, r, nodeID, "移动完成，权限已按新目录重算", "")
}

func (s *Server) redirectPermission(w http.ResponseWriter, r *http.Request, nodeID, notice, failure string) {
	values := url.Values{}
	if notice != "" {
		values.Set("notice", notice)
	}
	if failure != "" {
		values.Set("error", failure)
	}
	target := "/nodes/" + url.PathEscape(nodeID) + "/permissions"
	if encoded := values.Encode(); encoded != "" {
		target += "?" + encoded
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func (s *Server) render(w http.ResponseWriter, status int, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := s.templates.ExecuteTemplate(w, name, data); err != nil {
		fmt.Printf("render %s: %v\n", name, err)
	}
}

func roleLabel(role string) string {
	switch role {
	case store.RoleViewer:
		return "查看者"
	case store.RoleEditor:
		return "编辑者"
	case store.RoleManager:
		return "管理者"
	case store.RoleNone:
		return "禁止访问（阻断继承）"
	default:
		return role
	}
}

func sourceLabel(source store.PermissionSource) string {
	if source.Kind == "override" {
		return "当前节点覆盖"
	}
	return fmt.Sprintf("继承自第 %d 级", source.Level)
}
