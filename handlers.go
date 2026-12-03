package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ---------- 仓库管理 ----------

func (s *Server) handleCreateRepo(w http.ResponseWriter, r *http.Request) {
	tok := s.auth(r)
	if tok == nil {
		writeErr(w, 401, "UNAUTHORIZED", "missing or invalid token")
		return
	}
	var req struct {
		Name      string         `json:"name"`
		Admission *AdmissionRule `json:"admission"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil || req.Name == "" {
		writeErr(w, 400, "BAD_REQUEST", "need {name, admission?}")
		return
	}
	s.st.mu.Lock()
	defer s.st.mu.Unlock()
	if !tok.Can("*", "admin") {
		writeErr(w, 403, "FORBIDDEN", "admin required")
		return
	}
	if _, ok := s.st.repos[req.Name]; ok {
		writeErr(w, 400, "REPO_EXISTS", "repository already exists")
		return
	}
	s.st.repos[req.Name] = &Repo{
		Name:      req.Name,
		Blobs:     map[string]bool{},
		Manifests: map[string]*ManifestRec{},
		Tags:      map[string]string{},
		Referrers: map[string][]string{},
		Rule:      req.Admission,
	}
	s.st.repoOrder = append(s.st.repoOrder, req.Name)
	writeJSON(w, 201, map[string]any{"name": req.Name})
}

func (s *Server) handleListRepos(w http.ResponseWriter, r *http.Request) {
	if s.auth(r) == nil {
		writeErr(w, 401, "UNAUTHORIZED", "missing or invalid token")
		return
	}
	s.st.mu.Lock()
	defer s.st.mu.Unlock()
	var out []map[string]any
	for _, name := range s.st.repoOrder {
		rp := s.st.repos[name]
		out = append(out, map[string]any{
			"name":      name,
			"manifests": len(rp.Manifests),
			"tags":      len(rp.Tags),
			"blobs":     len(rp.Blobs),
			"admission": rp.Rule,
		})
	}
	writeJSON(w, 200, map[string]any{"repos": out})
}

// ---------- 层(块)上传 / 跨仓库引用 / 拉取 ----------

func (s *Server) postBlobUpload(w http.ResponseWriter, r *http.Request, repo string) {
	tok := s.auth(r)
	if tok == nil {
		writeErr(w, 401, "UNAUTHORIZED", "missing or invalid token")
		return
	}
	s.st.mu.Lock()
	defer s.st.mu.Unlock()
	rp := s.st.repos[repo]
	if rp == nil {
		writeErr(w, 404, "REPO_NOT_FOUND", "no such repository")
		return
	}
	if !tok.Can(repo, "push") {
		writeErr(w, 403, "FORBIDDEN", "push permission required")
		return
	}
	// 跨仓库引用:同一个仓库服务的另一个仓库里已有这一层时,可直接引用,省掉上传。
	// 只有对来源仓库有读权限才能这样做;否则当作这一层不存在,让客户端正常传,
	// 回应与层不存在时完全一样,不透露来源仓库里有没有这一层。
	mount := r.URL.Query().Get("mount")
	from := r.URL.Query().Get("from")
	if mount != "" && from != "" {
		if d, err := ParseDigest(mount); err == nil {
			if src := s.st.repos[from]; src != nil && tok.Can(from, "pull") {
				if canon, ok := s.st.lookupDigest(d); ok && src.Blobs[canon] {
					rp.Blobs[canon] = true
					writeJSON(w, 201, map[string]any{"digest": mount, "mounted": true})
					return
				}
			}
		}
	}
	s.st.uploadSeq++
	id := fmt.Sprintf("u%d", s.st.uploadSeq)
	s.st.uploads[id] = &uploadSession{Repo: repo}
	writeJSON(w, 202, map[string]any{"session": id})
}

func (s *Server) putBlobUpload(w http.ResponseWriter, r *http.Request, repo, id string) {
	tok := s.auth(r)
	if tok == nil {
		writeErr(w, 401, "UNAUTHORIZED", "missing or invalid token")
		return
	}
	s.st.mu.Lock()
	defer s.st.mu.Unlock()
	sess := s.st.uploads[id]
	if sess == nil || sess.Repo != repo {
		writeErr(w, 404, "NOT_FOUND", "no such upload session")
		return
	}
	rp := s.st.repos[repo]
	if rp == nil {
		writeErr(w, 404, "REPO_NOT_FOUND", "no such repository")
		return
	}
	if !tok.Can(repo, "push") {
		writeErr(w, 403, "FORBIDDEN", "push permission required")
		return
	}
	d, err := ParseDigest(r.URL.Query().Get("digest"))
	if err != nil {
		writeErr(w, 400, "BAD_DIGEST", err.Error())
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<30))
	if err != nil {
		writeErr(w, 400, "BAD_REQUEST", "cannot read body")
		return
	}
	// 客户端声明的摘要必须和实际内容对得上,否则拒收。
	if Hash(d.Algo, body).Hex != d.Hex {
		writeErr(w, 400, "DIGEST_MISMATCH", "content does not match declared digest")
		return
	}
	canon := s.st.addContent(body)
	rp.Blobs[canon] = true
	delete(s.st.uploads, id)
	ce := s.st.contents[canon]
	writeJSON(w, 201, map[string]any{
		"digest": d.String(),
		"sha256": ce.d256.String(),
		"sha512": ce.d512.String(),
	})
}

func (s *Server) getBlob(w http.ResponseWriter, r *http.Request, repo, dg string) {
	tok := s.auth(r)
	if tok == nil {
		writeErr(w, 401, "UNAUTHORIZED", "missing or invalid token")
		return
	}
	s.st.mu.Lock()
	defer s.st.mu.Unlock()
	rp := s.st.repos[repo]
	if rp == nil {
		writeErr(w, 404, "REPO_NOT_FOUND", "no such repository")
		return
	}
	if !tok.Can(repo, "pull") {
		writeErr(w, 403, "FORBIDDEN", "pull permission required")
		return
	}
	d, err := ParseDigest(dg)
	if err != nil {
		writeErr(w, 400, "BAD_DIGEST", err.Error())
		return
	}
	canon, ok := s.st.lookupDigest(d)
	if !ok || !rp.Blobs[canon] {
		writeErr(w, 404, "NOT_FOUND", "blob not in repository")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(200)
	_, _ = w.Write(s.st.contents[canon].data)
}

// ---------- 清单推送 / 拉取 ----------

type descriptorJSON struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
}

type manifestJSON struct {
	SchemaVersion int               `json:"schemaVersion"`
	MediaType     string            `json:"mediaType"`
	ArtifactType  string            `json:"artifactType,omitempty"`
	Config        *descriptorJSON   `json:"config,omitempty"`
	Layers        []descriptorJSON  `json:"layers,omitempty"`
	Subject       *descriptorJSON   `json:"subject,omitempty"`
	Annotations   map[string]string `json:"annotations,omitempty"`
}

func (s *Server) putManifest(w http.ResponseWriter, r *http.Request, repo, ref string) {
	tok := s.auth(r)
	if tok == nil {
		writeErr(w, 401, "UNAUTHORIZED", "missing or invalid token")
		return
	}
	s.st.mu.Lock()
	defer s.st.mu.Unlock()
	rp := s.st.repos[repo]
	if rp == nil {
		writeErr(w, 404, "REPO_NOT_FOUND", "no such repository")
		return
	}
	if !tok.Can(repo, "push") {
		writeErr(w, 403, "FORBIDDEN", "push permission required")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<30))
	if err != nil {
		writeErr(w, 400, "BAD_REQUEST", "cannot read body")
		return
	}
	var mj manifestJSON
	if err := json.Unmarshal(body, &mj); err != nil {
		writeErr(w, 400, "BAD_MANIFEST", "manifest is not valid JSON")
		return
	}
	if mj.MediaType != MTNewImage && mj.MediaType != MTOldImage {
		writeErr(w, 400, "BAD_MANIFEST", "unsupported manifest mediaType")
		return
	}
	isReferrer := mj.Subject != nil
	if !isReferrer && mj.Config == nil {
		writeErr(w, 400, "BAD_MANIFEST", "image manifest requires config")
		return
	}
	// 清单里引用的摘要必须能在本仓库找到对应内容,对不上的一律拒收。
	var blobCanons []string
	configCanon := ""
	checkBlob := func(desc *descriptorJSON) (string, bool) {
		d, err := ParseDigest(desc.Digest)
		if err != nil {
			return "", false
		}
		canon, ok := s.st.lookupDigest(d)
		if !ok || !rp.Blobs[canon] {
			return "", false
		}
		return canon, true
	}
	if mj.Config != nil {
		c, ok := checkBlob(mj.Config)
		if !ok {
			writeErr(w, 400, "MISSING_BLOB", "config digest not present in repository")
			return
		}
		configCanon = c
		blobCanons = append(blobCanons, c)
	}
	for i := range mj.Layers {
		c, ok := checkBlob(&mj.Layers[i])
		if !ok {
			writeErr(w, 400, "MISSING_BLOB", "layer digest not present in repository")
			return
		}
		blobCanons = append(blobCanons, c)
	}
	subjectCanon := ""
	if isReferrer {
		d, err := ParseDigest(mj.Subject.Digest)
		if err != nil {
			writeErr(w, 400, "BAD_DIGEST", "bad subject digest")
			return
		}
		c, ok := s.st.lookupDigest(d)
		if !ok || rp.Manifests[c] == nil {
			writeErr(w, 400, "UNKNOWN_SUBJECT", "subject manifest not in repository")
			return
		}
		subjectCanon = c
	}
	// 客户端用哪种散列算法推,就按哪种认。
	var primary Digest
	if strings.Contains(ref, ":") {
		d, err := ParseDigest(ref)
		if err != nil {
			writeErr(w, 400, "BAD_DIGEST", err.Error())
			return
		}
		if Hash(d.Algo, body).Hex != d.Hex {
			writeErr(w, 400, "DIGEST_MISMATCH", "manifest content does not match reference digest")
			return
		}
		primary = d
	} else {
		algo := r.Header.Get("X-Digest-Algo")
		if algo == "" {
			algo = AlgoSHA256
		}
		if !validAlgo(algo) {
			writeErr(w, 400, "BAD_DIGEST", "unsupported X-Digest-Algo")
			return
		}
		primary = Hash(algo, body)
	}
	canon := s.st.addContent(body)
	if rp.Manifests[canon] == nil {
		rp.Manifests[canon] = &ManifestRec{
			Canon:        canon,
			Raw:          body,
			Primary:      primary,
			MediaType:    mj.MediaType,
			ArtifactType: mj.ArtifactType,
			SubjectCanon: subjectCanon,
			Annotations:  mj.Annotations,
			ConfigCanon:  configCanon,
			BlobCanons:   blobCanons,
			Seq:          s.st.nextSeq(),
			PushedAt:     time.Now(),
		}
		if isReferrer {
			rp.Referrers[subjectCanon] = append(rp.Referrers[subjectCanon], canon)
		}
	}
	if !strings.Contains(ref, ":") {
		rp.Tags[ref] = canon
	}
	ce := s.st.contents[canon]
	writeJSON(w, 201, map[string]any{
		"digest": primary.String(),
		"sha256": ce.d256.String(),
		"sha512": ce.d512.String(),
	})
}

// checkAdmission 检查镜像上是否挂着名单内处室的签名。调用方须持锁。
func checkAdmission(rp *Repo, canon string) (bool, string, string) {
	req := rp.Rule.RequiredDepartments
	var found []string
	for _, rc := range rp.Referrers[canon] {
		m := rp.Manifests[rc]
		if m.ArtifactType != ATSignature {
			continue
		}
		dept := m.Annotations[AnnDepartment]
		found = append(found, dept)
		for _, want := range req {
			if dept == want {
				return true, "OK", "signature from " + dept
			}
		}
	}
	if len(found) > 0 {
		return false, "SIGNER_NOT_ALLOWED",
			fmt.Sprintf("signatures present from %v, require one of %v", found, req)
	}
	// 名单内处室的签名挂在别的摘要上,也不算数。
	for subj, refs := range rp.Referrers {
		if subj == canon {
			continue
		}
		for _, rc := range refs {
			m := rp.Manifests[rc]
			if m.ArtifactType == ATSignature && containsStr(req, m.Annotations[AnnDepartment]) {
				return false, "WRONG_SUBJECT",
					"required-department signatures exist, but attached to other digests"
			}
		}
	}
	return false, "NO_SIGNATURE", "no signature attached to this image"
}

func containsStr(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func (s *Server) getManifest(w http.ResponseWriter, r *http.Request, repo, ref string) {
	tok := s.auth(r)
	s.st.mu.Lock()
	defer s.st.mu.Unlock()
	s.st.eventSeq++
	ev := PullEvent{Seq: s.st.eventSeq, Time: time.Now(), Repo: repo, Ref: ref}
	if tok != nil {
		ev.TokenID = tok.ID
	}
	fail := func(status int, code, msg string) {
		ev.Allowed = false
		ev.Code = code
		ev.Detail = msg
		s.st.events = append(s.st.events, ev)
		writeErr(w, status, code, msg)
	}
	if tok == nil {
		fail(401, "UNAUTHORIZED", "missing or invalid token")
		return
	}
	rp := s.st.repos[repo]
	if rp == nil {
		fail(404, "REPO_NOT_FOUND", "no such repository")
		return
	}
	if !tok.Can(repo, "pull") {
		fail(403, "FORBIDDEN", "pull permission required")
		return
	}
	// 解析候选清单:按摘要拉就是这一条;按标签拉时,同一份镜像(同一配置)
	// 的其他写法也作为候选,仓库从中挑一种客户端能读的返回。
	var cands []*ManifestRec
	if strings.Contains(ref, ":") {
		d, err := ParseDigest(ref)
		if err != nil {
			fail(400, "BAD_DIGEST", err.Error())
			return
		}
		canon, ok := s.st.lookupDigest(d)
		if !ok || rp.Manifests[canon] == nil {
			fail(404, "NOT_FOUND", "manifest not found")
			return
		}
		ev.Canon = canon
		cands = []*ManifestRec{rp.Manifests[canon]}
	} else {
		canon, ok := rp.Tags[ref]
		if !ok {
			fail(404, "NOT_FOUND", "tag not found")
			return
		}
		ev.Canon = canon
		m := rp.Manifests[canon]
		cands = []*ManifestRec{m}
		if m.SubjectCanon == "" && m.ConfigCanon != "" {
			var sibs []*ManifestRec
			for _, sib := range rp.Manifests {
				if sib.Canon != m.Canon && sib.SubjectCanon == "" && sib.ConfigCanon == m.ConfigCanon {
					sibs = append(sibs, sib)
				}
			}
			sort.Slice(sibs, func(i, j int) bool { return sibs[i].Seq > sibs[j].Seq })
			cands = append(cands, sibs...)
		}
	}
	accept := parseAccept(r.Header.Get("Accept"))
	var chosen *ManifestRec
outer:
	for _, a := range accept {
		for _, c := range cands {
			if a == "*/*" || a == c.MediaType {
				chosen = c
				break outer
			}
		}
	}
	if chosen == nil {
		fail(406, "UNSUPPORTED_FORMAT", "no stored manifest format is acceptable to the client")
		return
	}
	// 准入规则:有规则的仓库,拉镜像时必须有名单内处室的签名挂在这个镜像上。
	if rp.Rule != nil && chosen.SubjectCanon == "" {
		ok, code, detail := checkAdmission(rp, chosen.Canon)
		if !ok {
			ev.Canon = chosen.Canon
			fail(403, code, detail)
			return
		}
		ev.Canon = chosen.Canon
		ev.Allowed = true
		ev.Code = "OK"
		ev.Detail = detail
		s.st.events = append(s.st.events, ev)
	} else {
		ev.Canon = chosen.Canon
		ev.Allowed = true
		if rp.Rule == nil {
			ev.Code = "NO_RULE"
			ev.Detail = "repository has no admission rule"
		} else {
			ev.Code = "NOT_IMAGE"
			ev.Detail = "attachment manifest, admission not applied"
		}
		s.st.events = append(s.st.events, ev)
	}
	// 按摘要拉取返回的字节必须和推送时一模一样,不做任何改写。
	w.Header().Set("Content-Type", chosen.MediaType)
	w.Header().Set("Docker-Content-Digest", chosen.Primary.String())
	w.WriteHeader(200)
	_, _ = w.Write(chosen.Raw)
}

// ---------- 说明(签名 / 软件清单)索引 ----------

func (s *Server) getReferrers(w http.ResponseWriter, r *http.Request, repo, dg string) {
	tok := s.auth(r)
	if tok == nil {
		writeErr(w, 401, "UNAUTHORIZED", "missing or invalid token")
		return
	}
	s.st.mu.Lock()
	defer s.st.mu.Unlock()
	rp := s.st.repos[repo]
	if rp == nil {
		writeErr(w, 404, "REPO_NOT_FOUND", "no such repository")
		return
	}
	if !tok.Can(repo, "pull") {
		writeErr(w, 403, "FORBIDDEN", "pull permission required")
		return
	}
	d, err := ParseDigest(dg)
	if err != nil {
		writeErr(w, 400, "BAD_DIGEST", err.Error())
		return
	}
	canon, ok := s.st.lookupDigest(d)
	if !ok || rp.Manifests[canon] == nil {
		writeErr(w, 404, "NOT_FOUND", "subject not found")
		return
	}
	filter := r.URL.Query().Get("artifactType")
	var out []map[string]any
	for _, rc := range rp.Referrers[canon] {
		m := rp.Manifests[rc]
		if filter != "" && m.ArtifactType != filter {
			continue
		}
		out = append(out, map[string]any{
			"digest":       m.Primary.String(),
			"mediaType":    m.MediaType,
			"artifactType": m.ArtifactType,
			"annotations":  m.Annotations,
			"seq":          m.Seq,
		})
	}
	if out == nil {
		out = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"referrers": out})
}

// ---------- 注解查询 ----------

func (s *Server) handleAnnotationQuery(w http.ResponseWriter, r *http.Request) {
	tok := s.auth(r)
	if tok == nil {
		writeErr(w, 401, "UNAUTHORIZED", "missing or invalid token")
		return
	}
	q := r.URL.Query()
	key := q.Get("key")
	if key == "" {
		writeErr(w, 400, "BAD_REQUEST", "key is required")
		return
	}
	value, hasValue := q["value"]
	repoFilter := q.Get("repo")
	offset, _ := strconv.Atoi(q.Get("offset"))
	limit, err := strconv.Atoi(q.Get("limit"))
	if q.Get("limit") == "" {
		limit = 50
	} else if err != nil || limit < 1 || limit > 200 {
		writeErr(w, 400, "BAD_REQUEST", "limit must be 1..200")
		return
	}
	if offset < 0 {
		writeErr(w, 400, "BAD_REQUEST", "offset must be >= 0")
		return
	}
	s.st.mu.Lock()
	defer s.st.mu.Unlock()
	type item struct {
		rec  *ManifestRec
		repo string
	}
	var items []item
	for _, name := range s.st.repoOrder {
		if repoFilter != "" && name != repoFilter {
			continue
		}
		rp := s.st.repos[name]
		for _, m := range rp.Manifests {
			if v, ok := m.Annotations[key]; ok && (!hasValue || v == value[0]) {
				items = append(items, item{m, name})
			}
		}
	}
	// 按推送时间排序(新的在前),分页返回。
	sort.Slice(items, func(i, j int) bool { return items[i].rec.Seq > items[j].rec.Seq })
	total := len(items)
	if offset > total {
		offset = total
	}
	end := offset + limit
	if end > total {
		end = total
	}
	var out []map[string]any
	for _, it := range items[offset:end] {
		out = append(out, map[string]any{
			"repo":         it.repo,
			"digest":       it.rec.Primary.String(),
			"mediaType":    it.rec.MediaType,
			"artifactType": it.rec.ArtifactType,
			"annotations":  it.rec.Annotations,
			"seq":          it.rec.Seq,
			"pushedAt":     it.rec.PushedAt,
		})
	}
	if out == nil {
		out = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"total": total, "offset": offset, "limit": limit, "items": out})
}

// ---------- 提升 ----------

type promoteReq struct {
	Source    string   `json:"source"`
	Target    string   `json:"target"`
	Digest    string   `json:"digest"`
	Tags      []string `json:"tags"`
	Referrers struct {
		Mode    string   `json:"mode"` // none | all | types | selected
		Types   []string `json:"types"`
		Digests []string `json:"digests"`
	} `json:"referrers"`
}

// copyManifestLocked 把清单记录复制到目标仓库(字节不动,不重新上传任何层)。调用方须持锁。
func copyManifestLocked(dst *Repo, src *ManifestRec, st *Store) {
	if dst.Manifests[src.Canon] != nil {
		return
	}
	dst.Manifests[src.Canon] = &ManifestRec{
		Canon:        src.Canon,
		Raw:          src.Raw,
		Primary:      src.Primary,
		MediaType:    src.MediaType,
		ArtifactType: src.ArtifactType,
		SubjectCanon: src.SubjectCanon,
		Annotations:  src.Annotations,
		ConfigCanon:  src.ConfigCanon,
		BlobCanons:   src.BlobCanons,
		Seq:          st.nextSeq(),
		PushedAt:     time.Now(),
	}
	for _, bc := range src.BlobCanons {
		dst.Blobs[bc] = true
	}
}

func (s *Server) handlePromote(w http.ResponseWriter, r *http.Request) {
	tok := s.auth(r)
	if tok == nil {
		writeErr(w, 401, "UNAUTHORIZED", "missing or invalid token")
		return
	}
	var req promoteReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, 400, "BAD_REQUEST", "bad promote request")
		return
	}
	s.st.mu.Lock()
	defer s.st.mu.Unlock()
	src := s.st.repos[req.Source]
	if src == nil {
		writeErr(w, 404, "REPO_NOT_FOUND", "source repository not found")
		return
	}
	dst := s.st.repos[req.Target]
	if dst == nil {
		writeErr(w, 404, "REPO_NOT_FOUND", "target repository not found")
		return
	}
	// 提升本身要有对两边仓库的相应权限:读源仓库、写目标仓库。
	if !tok.Can(req.Source, "pull") {
		writeErr(w, 403, "NO_SOURCE_PERM", "pull permission on source repository required")
		return
	}
	if !tok.Can(req.Target, "push") {
		writeErr(w, 403, "NO_TARGET_PERM", "push permission on target repository required")
		return
	}
	d, err := ParseDigest(req.Digest)
	if err != nil {
		writeErr(w, 400, "BAD_DIGEST", err.Error())
		return
	}
	canon, ok := s.st.lookupDigest(d)
	if !ok || src.Manifests[canon] == nil {
		writeErr(w, 404, "NOT_FOUND", "manifest not in source repository")
		return
	}
	srcM := src.Manifests[canon]
	// 按选择挑出要一起带过去的签名和清单附件。
	var sel []string
	switch req.Referrers.Mode {
	case "", "none":
	case "all":
		sel = append(sel, src.Referrers[canon]...)
	case "types":
		for _, rc := range src.Referrers[canon] {
			if containsStr(req.Referrers.Types, src.Manifests[rc].ArtifactType) {
				sel = append(sel, rc)
			}
		}
	case "selected":
		for _, ds := range req.Referrers.Digests {
			rd, err := ParseDigest(ds)
			if err != nil {
				writeErr(w, 400, "BAD_DIGEST", err.Error())
				return
			}
			rc, ok := s.st.lookupDigest(rd)
			if !ok || !containsStr(src.Referrers[canon], rc) {
				writeErr(w, 400, "BAD_REFERRER", ds+" is not a referrer of the promoted manifest")
				return
			}
			sel = append(sel, rc)
		}
	default:
		writeErr(w, 400, "BAD_REQUEST", "unknown referrers mode")
		return
	}
	copyManifestLocked(dst, srcM, s.st)
	var copied []string
	for _, rc := range sel {
		rm := src.Manifests[rc]
		copyManifestLocked(dst, rm, s.st)
		if !containsStr(dst.Referrers[canon], rc) {
			dst.Referrers[canon] = toAppend(dst.Referrers[canon], rc)
		}
		copied = append(copied, rm.Primary.String())
	}
	for _, t := range req.Tags {
		dst.Tags[t] = canon
	}
	s.st.eventSeq++
	s.st.promotions = append(s.st.promotions, Promotion{
		Seq:             s.st.eventSeq,
		Time:            time.Now(),
		Source:          req.Source,
		Target:          req.Target,
		Canon:           canon,
		Primary:         srcM.Primary,
		Tags:            req.Tags,
		ReferrersCopied: copied,
		ByToken:         tok.ID,
	})
	writeJSON(w, 201, map[string]any{
		"digest":          srcM.Primary.String(),
		"tags":            req.Tags,
		"referrersCopied": copied,
	})
}

func toAppend(list []string, v string) []string { return append(list, v) }

// ---------- 审计接口(网页与自测用) ----------

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	s.st.mu.Lock()
	defer s.st.mu.Unlock()
	out := make([]PullEvent, len(s.st.events))
	copy(out, s.st.events)
	writeJSON(w, 200, map[string]any{"events": out})
}

func (s *Server) handlePromotions(w http.ResponseWriter, r *http.Request) {
	s.st.mu.Lock()
	defer s.st.mu.Unlock()
	out := make([]Promotion, len(s.st.promotions))
	copy(out, s.st.promotions)
	writeJSON(w, 200, map[string]any{"promotions": out})
}
