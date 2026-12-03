package main

import (
	"encoding/json"
	"sort"
	"strings"
)

// 本文件是自测用的参照模型:不看服务端的任何内部状态,
// 按需求规则逐条独立判断每个请求应有的结果,再和服务端实际响应对照。

type mManifest struct {
	canon        string
	raw          []byte
	primary      Digest
	mediaType    string
	artifactType string
	subjectCanon string
	annotations  map[string]string
	configCanon  string
	blobCanons   []string
	seq          int64
}

type mRepo struct {
	blobs     map[string]bool
	manifests map[string]*mManifest
	tags      map[string]string
	referrers map[string][]string
	rule      *AdmissionRule
}

type model struct {
	contents   map[string][]byte
	byDigest   map[Digest]string
	repos      map[string]*mRepo
	repoOrder  []string
	tokens     map[string]*Token
	events     []PullEvent
	promotions []Promotion
	seq        int64
	eventSeq   int64
}

func newModel() *model {
	return &model{
		contents: map[string][]byte{},
		byDigest: map[Digest]string{},
		repos:    map[string]*mRepo{},
		tokens:   map[string]*Token{},
	}
}

func (m *model) addContent(b []byte) string {
	d256, d512 := BothDigests(b)
	canon := d256.Hex
	if _, ok := m.contents[canon]; !ok {
		m.contents[canon] = b
	}
	m.byDigest[d256] = canon
	m.byDigest[d512] = canon
	return canon
}

func (m *model) nextSeq() int64 { m.seq++; return m.seq }

// ---- 仓库创建 ----

func (m *model) createRepo(name string, rule *AdmissionRule, tok *Token) (int, string) {
	if tok == nil {
		return 401, "UNAUTHORIZED"
	}
	if name == "" {
		return 400, "BAD_REQUEST"
	}
	if !tok.Can("*", "admin") {
		return 403, "FORBIDDEN"
	}
	if _, ok := m.repos[name]; ok {
		return 400, "REPO_EXISTS"
	}
	m.repos[name] = &mRepo{
		blobs:     map[string]bool{},
		manifests: map[string]*mManifest{},
		tags:      map[string]string{},
		referrers: map[string][]string{},
		rule:      rule,
	}
	m.repoOrder = append(m.repoOrder, name)
	return 201, ""
}

// ---- 层上传 / 跨仓库引用 ----

func (m *model) postUpload(repo, mount, from string, tok *Token) (status int, code string, mounted bool) {
	if tok == nil {
		return 401, "UNAUTHORIZED", false
	}
	rp := m.repos[repo]
	if rp == nil {
		return 404, "REPO_NOT_FOUND", false
	}
	if !tok.Can(repo, "push") {
		return 403, "FORBIDDEN", false
	}
	if mount != "" && from != "" {
		if d, err := ParseDigest(mount); err == nil {
			if src := m.repos[from]; src != nil && tok.Can(from, "pull") {
				if canon, ok := m.byDigest[d]; ok && src.blobs[canon] {
					rp.blobs[canon] = true
					return 201, "", true
				}
			}
		}
	}
	return 202, "", false
}

func (m *model) putUpload(repo string, data []byte, digestStr string, tok *Token) (int, string) {
	if tok == nil {
		return 401, "UNAUTHORIZED"
	}
	rp := m.repos[repo]
	if rp == nil {
		return 404, "REPO_NOT_FOUND"
	}
	if !tok.Can(repo, "push") {
		return 403, "FORBIDDEN"
	}
	d, err := ParseDigest(digestStr)
	if err != nil {
		return 400, "BAD_DIGEST"
	}
	if Hash(d.Algo, data).Hex != d.Hex {
		return 400, "DIGEST_MISMATCH"
	}
	canon := m.addContent(data)
	rp.blobs[canon] = true
	return 201, ""
}

func (m *model) getBlob(repo, digestStr string, tok *Token) (int, string, []byte) {
	if tok == nil {
		return 401, "UNAUTHORIZED", nil
	}
	rp := m.repos[repo]
	if rp == nil {
		return 404, "REPO_NOT_FOUND", nil
	}
	if !tok.Can(repo, "pull") {
		return 403, "FORBIDDEN", nil
	}
	d, err := ParseDigest(digestStr)
	if err != nil {
		return 400, "BAD_DIGEST", nil
	}
	canon, ok := m.byDigest[d]
	if !ok || !rp.blobs[canon] {
		return 404, "NOT_FOUND", nil
	}
	return 200, "", m.contents[canon]
}

// ---- 清单推送 ----

func (m *model) putManifest(repo, ref string, raw []byte, algo string, tok *Token) (int, string, Digest) {
	if tok == nil {
		return 401, "UNAUTHORIZED", Digest{}
	}
	rp := m.repos[repo]
	if rp == nil {
		return 404, "REPO_NOT_FOUND", Digest{}
	}
	if !tok.Can(repo, "push") {
		return 403, "FORBIDDEN", Digest{}
	}
	var mj manifestJSON
	if err := json.Unmarshal(raw, &mj); err != nil {
		return 400, "BAD_MANIFEST", Digest{}
	}
	if mj.MediaType != MTNewImage && mj.MediaType != MTOldImage {
		return 400, "BAD_MANIFEST", Digest{}
	}
	isReferrer := mj.Subject != nil
	if !isReferrer && mj.Config == nil {
		return 400, "BAD_MANIFEST", Digest{}
	}
	var blobCanons []string
	configCanon := ""
	checkBlob := func(desc *descriptorJSON) (string, bool) {
		d, err := ParseDigest(desc.Digest)
		if err != nil {
			return "", false
		}
		canon, ok := m.byDigest[d]
		if !ok || !rp.blobs[canon] {
			return "", false
		}
		return canon, true
	}
	if mj.Config != nil {
		c, ok := checkBlob(mj.Config)
		if !ok {
			return 400, "MISSING_BLOB", Digest{}
		}
		configCanon = c
		blobCanons = append(blobCanons, c)
	}
	for i := range mj.Layers {
		c, ok := checkBlob(&mj.Layers[i])
		if !ok {
			return 400, "MISSING_BLOB", Digest{}
		}
		blobCanons = append(blobCanons, c)
	}
	subjectCanon := ""
	if isReferrer {
		d, err := ParseDigest(mj.Subject.Digest)
		if err != nil {
			return 400, "BAD_DIGEST", Digest{}
		}
		c, ok := m.byDigest[d]
		if !ok || rp.manifests[c] == nil {
			return 400, "UNKNOWN_SUBJECT", Digest{}
		}
		subjectCanon = c
	}
	var primary Digest
	if strings.Contains(ref, ":") {
		d, err := ParseDigest(ref)
		if err != nil {
			return 400, "BAD_DIGEST", Digest{}
		}
		if Hash(d.Algo, raw).Hex != d.Hex {
			return 400, "DIGEST_MISMATCH", Digest{}
		}
		primary = d
	} else {
		a := algo
		if a == "" {
			a = AlgoSHA256
		}
		if !validAlgo(a) {
			return 400, "BAD_DIGEST", Digest{}
		}
		primary = Hash(a, raw)
	}
	canon := m.addContent(raw)
	if rp.manifests[canon] == nil {
		rp.manifests[canon] = &mManifest{
			canon:        canon,
			raw:          raw,
			primary:      primary,
			mediaType:    mj.MediaType,
			artifactType: mj.ArtifactType,
			subjectCanon: subjectCanon,
			annotations:  mj.Annotations,
			configCanon:  configCanon,
			blobCanons:   blobCanons,
			seq:          m.nextSeq(),
		}
		if isReferrer {
			rp.referrers[subjectCanon] = append(rp.referrers[subjectCanon], canon)
		}
	}
	if !strings.Contains(ref, ":") {
		rp.tags[ref] = canon
	}
	return 201, "", primary
}

// ---- 清单拉取 ----

type mPullResult struct {
	status    int
	code      string
	body      []byte
	mediaType string
	dcd       string
}

func (m *model) getManifest(repo, ref string, accept []string, tok *Token) mPullResult {
	m.eventSeq++
	ev := PullEvent{Seq: m.eventSeq, Repo: repo, Ref: ref}
	if tok != nil {
		ev.TokenID = tok.ID
	}
	fail := func(status int, code string) mPullResult {
		ev.Allowed = false
		ev.Code = code
		m.events = append(m.events, ev)
		return mPullResult{status: status, code: code}
	}
	if tok == nil {
		return fail(401, "UNAUTHORIZED")
	}
	rp := m.repos[repo]
	if rp == nil {
		return fail(404, "REPO_NOT_FOUND")
	}
	if !tok.Can(repo, "pull") {
		return fail(403, "FORBIDDEN")
	}
	var cands []*mManifest
	if strings.Contains(ref, ":") {
		d, err := ParseDigest(ref)
		if err != nil {
			return fail(400, "BAD_DIGEST")
		}
		canon, ok := m.byDigest[d]
		if !ok || rp.manifests[canon] == nil {
			return fail(404, "NOT_FOUND")
		}
		ev.Canon = canon
		cands = []*mManifest{rp.manifests[canon]}
	} else {
		canon, ok := rp.tags[ref]
		if !ok {
			return fail(404, "NOT_FOUND")
		}
		ev.Canon = canon
		mm := rp.manifests[canon]
		cands = []*mManifest{mm}
		if mm.subjectCanon == "" && mm.configCanon != "" {
			var sibs []*mManifest
			for _, sib := range rp.manifests {
				if sib.canon != mm.canon && sib.subjectCanon == "" && sib.configCanon == mm.configCanon {
					sibs = append(sibs, sib)
				}
			}
			sort.Slice(sibs, func(i, j int) bool { return sibs[i].seq > sibs[j].seq })
			cands = append(cands, sibs...)
		}
	}
	if accept == nil {
		accept = []string{"*/*"}
	}
	var chosen *mManifest
outer:
	for _, a := range accept {
		for _, c := range cands {
			if a == "*/*" || a == c.mediaType {
				chosen = c
				break outer
			}
		}
	}
	if chosen == nil {
		return fail(406, "UNSUPPORTED_FORMAT")
	}
	ev.Canon = chosen.canon
	if rp.rule != nil && chosen.subjectCanon == "" {
		ok, code := mCheckAdmission(rp, chosen.canon)
		if !ok {
			return fail(403, code)
		}
		ev.Allowed = true
		ev.Code = "OK"
		m.events = append(m.events, ev)
	} else {
		ev.Allowed = true
		if rp.rule == nil {
			ev.Code = "NO_RULE"
		} else {
			ev.Code = "NOT_IMAGE"
		}
		m.events = append(m.events, ev)
	}
	return mPullResult{status: 200, body: chosen.raw, mediaType: chosen.mediaType, dcd: chosen.primary.String()}
}

func mCheckAdmission(rp *mRepo, canon string) (bool, string) {
	req := rp.rule.RequiredDepartments
	var found []string
	for _, rc := range rp.referrers[canon] {
		mm := rp.manifests[rc]
		if mm.artifactType != ATSignature {
			continue
		}
		dept := mm.annotations[AnnDepartment]
		found = append(found, dept)
		for _, want := range req {
			if dept == want {
				return true, "OK"
			}
		}
	}
	if len(found) > 0 {
		return false, "SIGNER_NOT_ALLOWED"
	}
	for subj, refs := range rp.referrers {
		if subj == canon {
			continue
		}
		for _, rc := range refs {
			mm := rp.manifests[rc]
			if mm.artifactType == ATSignature && containsStr(req, mm.annotations[AnnDepartment]) {
				return false, "WRONG_SUBJECT"
			}
		}
	}
	return false, "NO_SIGNATURE"
}

// ---- 说明索引 ----

type mReferrer struct {
	Digest       string
	ArtifactType string
}

func (m *model) referrers(repo, digestStr, filter string, tok *Token) (int, string, []mReferrer) {
	if tok == nil {
		return 401, "UNAUTHORIZED", nil
	}
	rp := m.repos[repo]
	if rp == nil {
		return 404, "REPO_NOT_FOUND", nil
	}
	if !tok.Can(repo, "pull") {
		return 403, "FORBIDDEN", nil
	}
	d, err := ParseDigest(digestStr)
	if err != nil {
		return 400, "BAD_DIGEST", nil
	}
	canon, ok := m.byDigest[d]
	if !ok || rp.manifests[canon] == nil {
		return 404, "NOT_FOUND", nil
	}
	var out []mReferrer
	for _, rc := range rp.referrers[canon] {
		mm := rp.manifests[rc]
		if filter != "" && mm.artifactType != filter {
			continue
		}
		out = append(out, mReferrer{Digest: mm.primary.String(), ArtifactType: mm.artifactType})
	}
	return 200, "", out
}

// ---- 注解查询 ----

type mAnnotItem struct {
	Repo   string
	Digest string
	Seq    int64
}

func (m *model) queryAnnotations(key string, value *string, repoFilter string, tok *Token) (int, string, []mAnnotItem) {
	if tok == nil {
		return 401, "UNAUTHORIZED", nil
	}
	if key == "" {
		return 400, "BAD_REQUEST", nil
	}
	var items []mAnnotItem
	for _, name := range m.repoOrder {
		if repoFilter != "" && name != repoFilter {
			continue
		}
		rp := m.repos[name]
		for _, mm := range rp.manifests {
			if v, ok := mm.annotations[key]; ok && (value == nil || v == *value) {
				items = append(items, mAnnotItem{Repo: name, Digest: mm.primary.String(), Seq: mm.seq})
			}
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Seq > items[j].Seq })
	return 200, "", items
}

// ---- 提升 ----

func (m *model) promote(req promoteReq, tok *Token) (int, string, []string) {
	if tok == nil {
		return 401, "UNAUTHORIZED", nil
	}
	src := m.repos[req.Source]
	if src == nil {
		return 404, "REPO_NOT_FOUND", nil
	}
	dst := m.repos[req.Target]
	if dst == nil {
		return 404, "REPO_NOT_FOUND", nil
	}
	if !tok.Can(req.Source, "pull") {
		return 403, "NO_SOURCE_PERM", nil
	}
	if !tok.Can(req.Target, "push") {
		return 403, "NO_TARGET_PERM", nil
	}
	d, err := ParseDigest(req.Digest)
	if err != nil {
		return 400, "BAD_DIGEST", nil
	}
	canon, ok := m.byDigest[d]
	if !ok || src.manifests[canon] == nil {
		return 404, "NOT_FOUND", nil
	}
	srcM := src.manifests[canon]
	var sel []string
	switch req.Referrers.Mode {
	case "", "none":
	case "all":
		sel = append(sel, src.referrers[canon]...)
	case "types":
		for _, rc := range src.referrers[canon] {
			if containsStr(req.Referrers.Types, src.manifests[rc].artifactType) {
				sel = append(sel, rc)
			}
		}
	case "selected":
		for _, ds := range req.Referrers.Digests {
			rd, err := ParseDigest(ds)
			if err != nil {
				return 400, "BAD_DIGEST", nil
			}
			rc, ok := m.byDigest[rd]
			if !ok || !containsStr(src.referrers[canon], rc) {
				return 400, "BAD_REFERRER", nil
			}
			sel = append(sel, rc)
		}
	default:
		return 400, "BAD_REQUEST", nil
	}
	mCopyManifest(dst, srcM, m)
	var copied []string
	for _, rc := range sel {
		rm := src.manifests[rc]
		mCopyManifest(dst, rm, m)
		if !containsStr(dst.referrers[canon], rc) {
			dst.referrers[canon] = append(dst.referrers[canon], rc)
		}
		copied = append(copied, rm.primary.String())
	}
	for _, t := range req.Tags {
		dst.tags[t] = canon
	}
	m.eventSeq++
	m.promotions = append(m.promotions, Promotion{
		Seq:             m.eventSeq,
		Source:          req.Source,
		Target:          req.Target,
		Canon:           canon,
		Primary:         srcM.primary,
		Tags:            req.Tags,
		ReferrersCopied: copied,
		ByToken:         tok.ID,
	})
	return 201, "", copied
}

func mCopyManifest(dst *mRepo, src *mManifest, m *model) {
	if dst.manifests[src.canon] != nil {
		return
	}
	dst.manifests[src.canon] = &mManifest{
		canon:        src.canon,
		raw:          src.raw,
		primary:      src.primary,
		mediaType:    src.mediaType,
		artifactType: src.artifactType,
		subjectCanon: src.subjectCanon,
		annotations:  src.annotations,
		configCanon:  src.configCanon,
		blobCanons:   src.blobCanons,
		seq:          m.nextSeq(),
	}
	for _, bc := range src.blobCanons {
		dst.blobs[bc] = true
	}
}
