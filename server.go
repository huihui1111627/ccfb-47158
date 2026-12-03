package main

import (
	"encoding/json"
	"net/http"
	"strings"
)

// Server 是仓库服务的 HTTP 前端。
type Server struct {
	st *Store
}

func NewServer(st *Store) *Server { return &Server{st: st} }

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]string{"code": code, "message": msg},
	})
}

// errCode 从响应体里解析错误码(自测对照用)。
func errCode(body []byte) string {
	var v struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &v) != nil {
		return ""
	}
	return v.Error.Code
}

// parseAccept 解析客户端能读的清单写法列表;空表示任意。
func parseAccept(h string) []string {
	if strings.TrimSpace(h) == "" {
		return []string{"*/*"}
	}
	var out []string
	for _, p := range strings.Split(h, ",") {
		p = strings.TrimSpace(p)
		if i := strings.Index(p, ";"); i >= 0 {
			p = strings.TrimSpace(p[:i])
		}
		if p != "" {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		out = []string{"*/*"}
	}
	return out
}

func (s *Server) auth(r *http.Request) *Token {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		return nil
	}
	return s.st.tokens[strings.TrimPrefix(h, "Bearer ")]
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case p == "/api/repos" && r.Method == http.MethodPost:
		s.handleCreateRepo(w, r)
	case p == "/api/repos" && r.Method == http.MethodGet:
		s.handleListRepos(w, r)
	case strings.HasPrefix(p, "/api/repos/"):
		s.handleRepoScoped(w, r)
	case p == "/api/promote" && r.Method == http.MethodPost:
		s.handlePromote(w, r)
	case p == "/api/annotations/query" && r.Method == http.MethodGet:
		s.handleAnnotationQuery(w, r)
	case p == "/api/events" && r.Method == http.MethodGet:
		s.handleEvents(w, r)
	case p == "/api/promotions" && r.Method == http.MethodGet:
		s.handlePromotions(w, r)
	case p == "/" || p == "/repo" || p == "/manifest" || p == "/events" || p == "/promotions":
		s.handleWeb(w, r)
	default:
		writeErr(w, http.StatusNotFound, "NOT_FOUND", "no such route")
	}
}

// handleRepoScoped 解析 /api/repos/{项目/仓库}/... 这样的多级路径。
func (s *Server) handleRepoScoped(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/repos/")
	if i := strings.Index(rest, "/manifests/"); i >= 0 {
		repo, ref := rest[:i], rest[i+len("/manifests/"):]
		switch r.Method {
		case http.MethodPut:
			s.putManifest(w, r, repo, ref)
		case http.MethodGet:
			s.getManifest(w, r, repo, ref)
		default:
			writeErr(w, http.StatusMethodNotAllowed, "METHOD", "method not allowed")
		}
		return
	}
	if i := strings.Index(rest, "/blobs/uploads/"); i >= 0 && r.Method == http.MethodPut {
		repo, id := rest[:i], rest[i+len("/blobs/uploads/"):]
		s.putBlobUpload(w, r, repo, id)
		return
	}
	if strings.HasSuffix(rest, "/blobs/uploads") && r.Method == http.MethodPost {
		repo := strings.TrimSuffix(rest, "/blobs/uploads")
		s.postBlobUpload(w, r, repo)
		return
	}
	if i := strings.Index(rest, "/blobs/"); i >= 0 && r.Method == http.MethodGet {
		repo, dg := rest[:i], rest[i+len("/blobs/"):]
		s.getBlob(w, r, repo, dg)
		return
	}
	if i := strings.Index(rest, "/referrers/"); i >= 0 && r.Method == http.MethodGet {
		repo, dg := rest[:i], rest[i+len("/referrers/"):]
		s.getReferrers(w, r, repo, dg)
		return
	}
	writeErr(w, http.StatusNotFound, "NOT_FOUND", "no such route")
}
