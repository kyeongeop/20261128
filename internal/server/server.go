// Package server 提供企业身份管理控制台的 JSON API。
package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"sort"

	"identityconsole/internal/identity"
)

// Server 暴露角色差异审批的 HTTP 接口。
type Server struct {
	store   *identity.Store
	changes *identity.ChangeService
	mux     *http.ServeMux
}

// New 构建服务器并注册路由。
func New(store *identity.Store, changes *identity.ChangeService) *Server {
	s := &Server{store: store, changes: changes, mux: http.NewServeMux()}
	s.mux.HandleFunc("GET /api/roles", s.listRoles)
	s.mux.HandleFunc("GET /api/roles/{id}", s.getRole)
	s.mux.HandleFunc("POST /api/roles/{id}/changes", s.proposeChange)
	s.mux.HandleFunc("GET /api/changes/{id}", s.getChange)
	s.mux.HandleFunc("POST /api/changes/{id}/approve", s.approveChange)
	s.mux.HandleFunc("POST /api/changes/{id}/reject", s.rejectChange)
	s.mux.HandleFunc("POST /api/changes/{id}/apply", s.applyChange)
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

type roleView struct {
	identity.Role
	EffectiveActions []string `json:"effective_actions"`
}

func (s *Server) roleView(r identity.Role) (roleView, error) {
	eff, err := s.store.EffectiveActions(r.ID)
	if err != nil {
		return roleView{}, err
	}
	return roleView{Role: r, EffectiveActions: sortedKeys(eff)}, nil
}

func (s *Server) listRoles(w http.ResponseWriter, r *http.Request) {
	views := make([]roleView, 0)
	for _, role := range s.store.Roles() {
		v, err := s.roleView(role)
		if err != nil {
			writeError(w, err)
			return
		}
		views = append(views, v)
	}
	writeJSON(w, http.StatusOK, map[string]any{"roles": views})
}

func (s *Server) getRole(w http.ResponseWriter, r *http.Request) {
	role, err := s.store.Role(r.PathValue("id"))
	if err != nil {
		writeError(w, err)
		return
	}
	v, err := s.roleView(role)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

type proposeRequest struct {
	Requester string   `json:"requester"`
	Actions   []string `json:"actions"`
}

// proposeChange 保存前生成差异视图；含敏感动作时进入待审批状态。
func (s *Server) proposeChange(w http.ResponseWriter, r *http.Request) {
	var req proposeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, errBadRequest("invalid JSON body"))
		return
	}
	cr, err := s.changes.Propose(req.Requester, r.PathValue("id"), req.Actions)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, cr)
}

func (s *Server) getChange(w http.ResponseWriter, r *http.Request) {
	cr, err := s.changes.Get(r.PathValue("id"))
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, cr)
}

type approveRequest struct {
	Approver string   `json:"approver"`
	Actions  []string `json:"actions"` // 部分批准：仅批准列出的动作；缺省表示全部批准
}

func (s *Server) approveChange(w http.ResponseWriter, r *http.Request) {
	var req approveRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, errBadRequest("invalid JSON body"))
		return
	}
	cr, err := s.changes.Approve(r.PathValue("id"), req.Approver, req.Actions)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, cr)
}

type rejectRequest struct {
	Approver string `json:"approver"`
}

func (s *Server) rejectChange(w http.ResponseWriter, r *http.Request) {
	var req rejectRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, errBadRequest("invalid JSON body"))
		return
	}
	cr, err := s.changes.Reject(r.PathValue("id"), req.Approver)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, cr)
}

func (s *Server) applyChange(w http.ResponseWriter, r *http.Request) {
	cr, err := s.changes.Apply(r.PathValue("id"))
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, cr)
}

type httpError struct {
	status int
	msg    string
}

func (e *httpError) Error() string { return e.msg }

func errBadRequest(msg string) error { return &httpError{status: http.StatusBadRequest, msg: msg} }

func writeError(w http.ResponseWriter, err error) {
	status := http.StatusInternalServerError
	var he *httpError
	var ua *identity.UnknownActionError
	switch {
	case errors.As(err, &he):
		status = he.status
	case errors.Is(err, identity.ErrNotFound):
		status = http.StatusNotFound
	case errors.Is(err, identity.ErrSelfApproval):
		status = http.StatusForbidden
	case errors.Is(err, identity.ErrBadState), errors.Is(err, identity.ErrStaleHash):
		status = http.StatusConflict
	case errors.As(err, &ua):
		status = http.StatusBadRequest
	}
	writeJSON(w, status, map[string]string{"error": err.Error()})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
