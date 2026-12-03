package main

import (
	"fmt"
	"math/rand"
	"net/http/httptest"
	"reflect"
	"sort"
)

// 自测:固定种子随机生成项目、镜像、标签、附属物、签名和不同权限的令牌,
// 随机发起推送、拉取、提升、跨仓库挂层请求,每个请求的结果都和参照模型对照。

var departments = []string{"security", "forecast", "network", "data"}
var schemaVersions = []string{"v1", "v2", "v3"}

type gen struct {
	rng    *rand.Rand
	m      *model
	base   string
	tokens []*Token
	admin  *Token
	repos  []string
	pool   [][]byte
	clis   map[string]*Client
	ops    int
}

func (g *gen) cli(tok *Token) *Client {
	id := ""
	if tok != nil {
		id = tok.ID
	}
	if g.clis == nil {
		g.clis = map[string]*Client{}
	}
	if g.clis[id] == nil {
		g.clis[id] = NewClient(g.base, id)
	}
	return g.clis[id]
}

func (g *gen) randToken() *Token {
	// 大多数请求用普通令牌,少数用 admin,偶尔用 nil(未认证)。
	r := g.rng.Intn(100)
	if r < 5 {
		return nil
	}
	if r < 10 {
		return g.admin
	}
	return g.tokens[g.rng.Intn(len(g.tokens))]
}

func (g *gen) randRepo() string { return g.repos[g.rng.Intn(len(g.repos))] }

func (g *gen) randAlgo() string {
	if g.rng.Intn(2) == 0 {
		return AlgoSHA256
	}
	return AlgoSHA512
}

func (g *gen) randomBytes() []byte {
	n := 16 + g.rng.Intn(240)
	b := make([]byte, n)
	g.rng.Read(b)
	return b
}

func (g *gen) newContent() []byte {
	b := g.randomBytes()
	g.pool = append(g.pool, b)
	return b
}

func (g *gen) repoManifests(repo string) []*mManifest {
	rp := g.m.repos[repo]
	var out []*mManifest
	for _, mm := range rp.manifests {
		out = append(out, mm)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].seq < out[j].seq })
	return out
}

func (g *gen) imageManifests(repo string) []*mManifest {
	var out []*mManifest
	for _, mm := range g.repoManifests(repo) {
		if mm.subjectCanon == "" {
			out = append(out, mm)
		}
	}
	return out
}

func (g *gen) repoTags(repo string) []string {
	var out []string
	for t := range g.m.repos[repo].tags {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

func (g *gen) repoBlobCanons(repo string) []string {
	var out []string
	for c := range g.m.repos[repo].blobs {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

func canonOf(b []byte) string { return Hash(AlgoSHA256, b).Hex }

// ---- 对照辅助 ----

func expectStatus(op string, resp Resp, wantStatus int, wantCode string) error {
	if resp.Status != wantStatus {
		return fmt.Errorf("%s: status got %d want %d (body: %s)", op, resp.Status, wantStatus, resp.Body)
	}
	if wantStatus >= 400 {
		if got := resp.ErrCode(); got != wantCode {
			return fmt.Errorf("%s: error code got %q want %q", op, got, wantCode)
		}
	}
	return nil
}

// checkedBlobPush 走完整的两段式层上传,两边都对对照。
func (g *gen) checkedBlobPush(repo string, content []byte, digestStr string, tok *Token) error {
	st1, code1, _ := g.m.postUpload(repo, "", "", tok)
	r1, err := g.cli(tok).StartUpload(repo, "", "")
	if err != nil {
		return err
	}
	if err := expectStatus("blob-post", r1, st1, code1); err != nil {
		return err
	}
	if st1 != 202 {
		return nil
	}
	var v struct {
		Session string `json:"session"`
	}
	if err := r1.JSON(&v); err != nil {
		return fmt.Errorf("blob-post: bad session body: %v", err)
	}
	st2, code2 := g.m.putUpload(repo, content, digestStr, tok)
	r2, err := g.cli(tok).FinishUpload(repo, v.Session, digestStr, content)
	if err != nil {
		return err
	}
	return expectStatus("blob-put", r2, st2, code2)
}

// checkedPull 拉取清单并和参照模型逐项对照。
func (g *gen) checkedPull(repo, ref string, accept []string, tok *Token) error {
	want := g.m.getManifest(repo, ref, accept, tok)
	resp, err := g.cli(tok).GetManifest(repo, ref, accept)
	if err != nil {
		return err
	}
	if err := expectStatus("pull", resp, want.status, want.code); err != nil {
		return fmt.Errorf("%w (repo=%s ref=%s accept=%v tok=%s)", err, repo, ref, accept, tokID(tok))
	}
	if want.status == 200 {
		if !reflect.DeepEqual(resp.Body, want.body) {
			return fmt.Errorf("pull %s/%s: body bytes differ from reference", repo, ref)
		}
		if ct := resp.Header.Get("Content-Type"); ct != want.mediaType {
			return fmt.Errorf("pull %s/%s: content-type got %q want %q", repo, ref, ct, want.mediaType)
		}
		if d := resp.Header.Get("Docker-Content-Digest"); d != want.dcd {
			return fmt.Errorf("pull %s/%s: content-digest got %q want %q", repo, ref, d, want.dcd)
		}
	}
	return nil
}

func tokID(t *Token) string {
	if t == nil {
		return "<none>"
	}
	return t.ID
}

// ---- 清单构造 ----

type imageSpec struct {
	config []byte
	layers [][]byte
}

func (g *gen) buildImageManifest(mt string, spec imageSpec, ann map[string]string) []byte {
	mj := manifestJSON{
		SchemaVersion: 2,
		MediaType:     mt,
		Config: &descriptorJSON{
			MediaType: "application/vnd.meteo.config.v1+json",
			Digest:    Hash(g.randAlgo(), spec.config).String(),
			Size:      int64(len(spec.config)),
		},
		Annotations: ann,
	}
	for _, l := range spec.layers {
		mj.Layers = append(mj.Layers, descriptorJSON{
			MediaType: "application/vnd.meteo.layer.v1.bin",
			Digest:    Hash(g.randAlgo(), l).String(),
			Size:      int64(len(l)),
		})
	}
	raw, _ := jsonMarshal(mj)
	return raw
}

func (g *gen) buildReferrerManifest(at, subjectDigest string, ann map[string]string) []byte {
	mj := manifestJSON{
		SchemaVersion: 2,
		MediaType:     MTNewImage,
		ArtifactType:  at,
		Subject: &descriptorJSON{
			MediaType: MTNewImage,
			Digest:    subjectDigest,
		},
		Annotations: ann,
	}
	raw, _ := jsonMarshal(mj)
	return raw
}

// ---- 随机操作 ----

func (g *gen) opPushBlob() error {
	repo := g.randRepo()
	tok := g.randToken()
	var content []byte
	if len(g.pool) > 0 && g.rng.Intn(100) < 60 {
		content = g.pool[g.rng.Intn(len(g.pool))]
	} else {
		content = g.newContent()
	}
	algo := g.randAlgo()
	digestStr := Hash(algo, content).String()
	if g.rng.Intn(100) < 10 { // 摘要和内容对不上,应拒收
		digestStr = Hash(algo, g.randomBytes()).String()
	}
	return g.checkedBlobPush(repo, content, digestStr, tok)
}

func (g *gen) opMount() error {
	target := g.randRepo()
	from := g.randRepo()
	tok := g.randToken()
	var digestStr string
	cans := g.repoBlobCanons(from)
	if len(cans) > 0 && g.rng.Intn(100) < 60 {
		content := g.m.contents[cans[g.rng.Intn(len(cans))]]
		digestStr = Hash(g.randAlgo(), content).String()
	} else if len(g.pool) > 0 && g.rng.Intn(2) == 0 {
		digestStr = Hash(g.randAlgo(), g.pool[g.rng.Intn(len(g.pool))]).String()
	} else {
		digestStr = Hash(g.randAlgo(), g.randomBytes()).String()
	}
	st, code, mounted := g.m.postUpload(target, digestStr, from, tok)
	resp, err := g.cli(tok).StartUpload(target, digestStr, from)
	if err != nil {
		return err
	}
	if err := expectStatus("mount", resp, st, code); err != nil {
		return fmt.Errorf("%w (target=%s from=%s tok=%s)", err, target, from, tokID(tok))
	}
	if mounted {
		var v struct {
			Mounted bool `json:"mounted"`
		}
		if err := resp.JSON(&v); err != nil || !v.Mounted {
			return fmt.Errorf("mount: expected mounted=true, body=%s", resp.Body)
		}
		// 引用成功后这一层应能从目标仓库拉下来。
		wst, wcode, wbody := g.m.getBlob(target, digestStr, g.admin)
		gr, err := g.cli(g.admin).GetBlob(target, digestStr)
		if err != nil {
			return err
		}
		if err := expectStatus("mount-verify", gr, wst, wcode); err != nil {
			return err
		}
		if wst == 200 && !reflect.DeepEqual(gr.Body, wbody) {
			return fmt.Errorf("mount-verify: blob bytes differ")
		}
	}
	return nil
}

func (g *gen) opPushManifest() error {
	repo := g.randRepo()
	tok := g.randToken()
	var spec imageSpec
	mt := MTNewImage
	if g.rng.Intn(2) == 0 {
		mt = MTOldImage
	}
	if ims := g.imageManifests(repo); len(ims) > 0 && g.rng.Intn(100) < 40 {
		// 同一份镜像的另一种写法:复用配置和层,可能换格式。
		src := ims[g.rng.Intn(len(ims))]
		spec.config = g.m.contents[src.configCanon]
		for _, bc := range src.blobCanons[1:] {
			spec.layers = append(spec.layers, g.m.contents[bc])
		}
		if g.rng.Intn(2) == 0 {
			if src.mediaType == MTNewImage {
				mt = MTOldImage
			} else {
				mt = MTNewImage
			}
		} else {
			mt = src.mediaType
		}
	} else {
		spec.config = g.newContent()
		for i, n := 0, 1+g.rng.Intn(3); i < n; i++ {
			spec.layers = append(spec.layers, g.newContent())
		}
	}
	// 先把层补齐(用 admin,保证不因权限卡住),这些上传本身也参与对照。
	for _, c := range append([][]byte{spec.config}, spec.layers...) {
		if !g.m.repos[repo].blobs[canonOf(c)] {
			if err := g.checkedBlobPush(repo, c, Hash(g.randAlgo(), c).String(), g.admin); err != nil {
				return err
			}
		}
	}
	ann := map[string]string{
		"builder.schema": schemaVersions[g.rng.Intn(len(schemaVersions))],
		"team":           departments[g.rng.Intn(len(departments))],
	}
	if g.rng.Intn(100) < 30 {
		ann["pipeline"] = fmt.Sprintf("p%d", g.rng.Intn(4))
	}
	raw := g.buildImageManifest(mt, spec, ann)
	if g.rng.Intn(100) < 10 {
		// 引用一个仓库里不存在的层,应拒收。
		var mj manifestJSON
		_ = jsonUnmarshal(raw, &mj)
		mj.Layers = append(mj.Layers, descriptorJSON{
			MediaType: "application/vnd.meteo.layer.v1.bin",
			Digest:    Hash(g.randAlgo(), g.randomBytes()).String(),
		})
		raw, _ = jsonMarshal(mj)
	}
	// 引用方式:标签或摘要;摘要推送时客户端选定算法。
	var ref, algo string
	switch r := g.rng.Intn(100); {
	case r < 55:
		ref = []string{"v1", "v2", "latest", "beta", "rc1", fmt.Sprintf("build-%d", g.rng.Intn(50))}[g.rng.Intn(6)]
		algo = g.randAlgo()
	case r < 90:
		ref = Hash(g.randAlgo(), raw).String()
	default:
		ref = Hash(g.randAlgo(), g.randomBytes()).String() // 摘要对不上,应拒收
	}
	st, code, primary := g.m.putManifest(repo, ref, raw, algo, tok)
	resp, err := g.cli(tok).PutManifest(repo, ref, raw, algo)
	if err != nil {
		return err
	}
	if err := expectStatus("manifest-put", resp, st, code); err != nil {
		return fmt.Errorf("%w (repo=%s ref=%s tok=%s)", err, repo, ref, tokID(tok))
	}
	if st == 201 {
		var v struct {
			Digest string `json:"digest"`
		}
		if err := resp.JSON(&v); err != nil || v.Digest != primary.String() {
			return fmt.Errorf("manifest-put: digest got %q want %q", v.Digest, primary)
		}
	}
	return nil
}

func (g *gen) opPushReferrer() error {
	repo := g.randRepo()
	mans := g.repoManifests(repo)
	if len(mans) == 0 {
		return g.opPushManifest()
	}
	tok := g.randToken()
	var subjectDigest string
	if g.rng.Intn(100) < 85 {
		subj := mans[g.rng.Intn(len(mans))] // 说明也可以再被说明(链式)
		subjectDigest = Hash(g.randAlgo(), subj.raw).String()
	} else {
		subjectDigest = Hash(g.randAlgo(), g.randomBytes()).String() // 被说明者不存在,应拒收
	}
	at := ATSignature
	ann := map[string]string{}
	if g.rng.Intn(2) == 0 {
		ann[AnnDepartment] = departments[g.rng.Intn(len(departments))]
	} else {
		at = ATSBOM
		ann["sbom.format"] = "spdx"
	}
	raw := g.buildReferrerManifest(at, subjectDigest, ann)
	var ref, algo string
	if g.rng.Intn(2) == 0 {
		ref = Hash(g.randAlgo(), raw).String()
	} else {
		ref = fmt.Sprintf("att-%d", g.rng.Intn(1000))
		algo = g.randAlgo()
	}
	st, code, _ := g.m.putManifest(repo, ref, raw, algo, tok)
	resp, err := g.cli(tok).PutManifest(repo, ref, raw, algo)
	if err != nil {
		return err
	}
	return expectStatus("referrer-put", resp, st, code)
}

func (g *gen) randAccept() []string {
	switch g.rng.Intn(7) {
	case 0:
		return nil
	case 1:
		return []string{MTNewImage}
	case 2:
		return []string{MTOldImage}
	case 3:
		return []string{MTNewImage, MTOldImage}
	case 4:
		return []string{MTOldImage, MTNewImage}
	case 5:
		return []string{"*/*"}
	default:
		return []string{MTNewImage}
	}
}

func (g *gen) opPull() error {
	repo := g.randRepo()
	tok := g.randToken()
	var ref string
	switch r := g.rng.Intn(100); {
	case r < 50:
		if tags := g.repoTags(repo); len(tags) > 0 {
			ref = tags[g.rng.Intn(len(tags))]
		} else {
			ref = "nosuch-tag"
		}
	case r < 80:
		if mans := g.repoManifests(repo); len(mans) > 0 {
			mm := mans[g.rng.Intn(len(mans))]
			ref = Hash(g.randAlgo(), mm.raw).String()
		} else {
			ref = Hash(g.randAlgo(), g.randomBytes()).String()
		}
	default:
		if g.rng.Intn(2) == 0 {
			ref = fmt.Sprintf("nosuch-%d", g.rng.Intn(1000))
		} else {
			ref = Hash(g.randAlgo(), g.randomBytes()).String()
		}
	}
	return g.checkedPull(repo, ref, g.randAccept(), tok)
}

func (g *gen) opPullBlob() error {
	repo := g.randRepo()
	tok := g.randToken()
	var digestStr string
	if cans := g.repoBlobCanons(repo); len(cans) > 0 && g.rng.Intn(100) < 60 {
		digestStr = Hash(g.randAlgo(), g.m.contents[cans[g.rng.Intn(len(cans))]]).String()
	} else {
		digestStr = Hash(g.randAlgo(), g.randomBytes()).String()
	}
	st, code, body := g.m.getBlob(repo, digestStr, tok)
	resp, err := g.cli(tok).GetBlob(repo, digestStr)
	if err != nil {
		return err
	}
	if err := expectStatus("blob-get", resp, st, code); err != nil {
		return err
	}
	if st == 200 && !reflect.DeepEqual(resp.Body, body) {
		return fmt.Errorf("blob-get: bytes differ")
	}
	return nil
}

func (g *gen) opPromote() error {
	src := g.randRepo()
	dst := g.randRepo()
	for dst == src {
		dst = g.randRepo()
	}
	mans := g.repoManifests(src)
	if len(mans) == 0 {
		return g.opPushManifest()
	}
	tok := g.randToken()
	mm := mans[g.rng.Intn(len(mans))]
	req := promoteReq{
		Source: src,
		Target: dst,
		Digest: Hash(g.randAlgo(), mm.raw).String(),
	}
	if n := g.rng.Intn(3); n > 0 {
		pool := []string{"v1", "v2", "latest", "stable", "release-1"}
		for i := 0; i < n; i++ {
			req.Tags = append(req.Tags, pool[g.rng.Intn(len(pool))])
		}
	}
	switch g.rng.Intn(4) {
	case 0:
		req.Referrers.Mode = "none"
	case 1:
		req.Referrers.Mode = "all"
	case 2:
		req.Referrers.Mode = "types"
		if g.rng.Intn(2) == 0 {
			req.Referrers.Types = append(req.Referrers.Types, ATSignature)
		}
		if g.rng.Intn(2) == 0 {
			req.Referrers.Types = append(req.Referrers.Types, ATSBOM)
		}
	default:
		req.Referrers.Mode = "selected"
		refs := append([]string{}, g.m.repos[src].referrers[mm.canon]...)
		g.rng.Shuffle(len(refs), func(i, j int) { refs[i], refs[j] = refs[j], refs[i] })
		for _, rc := range refs {
			if g.rng.Intn(2) == 0 {
				req.Referrers.Digests = append(req.Referrers.Digests, Hash(g.randAlgo(), g.m.repos[src].manifests[rc].raw).String())
			}
		}
		if g.rng.Intn(100) < 15 {
			req.Referrers.Digests = append(req.Referrers.Digests, Hash(g.randAlgo(), g.randomBytes()).String())
		}
	}
	st, code, copied := g.m.promote(req, tok)
	resp, err := g.cli(tok).Promote(req)
	if err != nil {
		return err
	}
	if err := expectStatus("promote", resp, st, code); err != nil {
		return fmt.Errorf("%w (src=%s dst=%s tok=%s mode=%s)", err, src, dst, tokID(tok), req.Referrers.Mode)
	}
	if st == 201 {
		var v struct {
			Digest          string   `json:"digest"`
			ReferrersCopied []string `json:"referrersCopied"`
		}
		if err := resp.JSON(&v); err != nil {
			return fmt.Errorf("promote: bad body: %v", err)
		}
		if !reflect.DeepEqual(v.ReferrersCopied, copied) && !(len(v.ReferrersCopied) == 0 && len(copied) == 0) {
			return fmt.Errorf("promote: referrersCopied got %v want %v", v.ReferrersCopied, copied)
		}
		// 提升前后按摘要拉到的内容必须一字不差;两种算法的摘要都要能找到。
		for _, algo := range []string{AlgoSHA256, AlgoSHA512} {
			if err := g.checkedPull(dst, Hash(algo, mm.raw).String(), []string{mm.mediaType}, g.admin); err != nil {
				return err
			}
		}
	}
	return nil
}

func (g *gen) opQueryAnnotations() error {
	var key string
	switch g.rng.Intn(10) {
	case 0, 1, 2, 3, 4, 5, 6:
		key = "builder.schema"
	case 7, 8:
		key = "team"
	default:
		key = "nonexistent-key"
	}
	var value *string
	if g.rng.Intn(100) < 70 {
		var v string
		if key == "builder.schema" {
			v = schemaVersions[g.rng.Intn(len(schemaVersions))]
		} else {
			v = departments[g.rng.Intn(len(departments))]
		}
		value = &v
	}
	repoFilter := ""
	if g.rng.Intn(100) < 30 {
		repoFilter = g.randRepo()
	}
	tok := g.randToken()
	st, code, wantItems := g.m.queryAnnotations(key, value, repoFilter, tok)
	const page = 7
	var got []mAnnotItem
	offset := 0
	total := -1
	for {
		resp, err := g.cli(tok).QueryAnnotations(key, value, repoFilter, offset, page)
		if err != nil {
			return err
		}
		if err := expectStatus("annot-query", resp, st, code); err != nil {
			return err
		}
		if st != 200 {
			return nil
		}
		var v struct {
			Total int `json:"total"`
			Items []struct {
				Repo   string `json:"repo"`
				Digest string `json:"digest"`
				Seq    int64  `json:"seq"`
			} `json:"items"`
		}
		if err := resp.JSON(&v); err != nil {
			return fmt.Errorf("annot-query: bad body: %v", err)
		}
		if total < 0 {
			total = v.Total
		} else if v.Total != total {
			return fmt.Errorf("annot-query: total changed between pages")
		}
		for _, it := range v.Items {
			got = append(got, mAnnotItem{Repo: it.Repo, Digest: it.Digest, Seq: it.Seq})
		}
		if len(v.Items) < page {
			break
		}
		offset += page
	}
	if total != len(wantItems) {
		return fmt.Errorf("annot-query: total got %d want %d", total, len(wantItems))
	}
	if !reflect.DeepEqual(got, wantItems) {
		return fmt.Errorf("annot-query: items differ\n got: %v\nwant: %v", got, wantItems)
	}
	return nil
}

func (g *gen) opListReferrers() error {
	repo := g.randRepo()
	tok := g.randToken()
	var digestStr string
	if mans := g.repoManifests(repo); len(mans) > 0 && g.rng.Intn(100) < 80 {
		digestStr = Hash(g.randAlgo(), mans[g.rng.Intn(len(mans))].raw).String()
	} else {
		digestStr = Hash(g.randAlgo(), g.randomBytes()).String()
	}
	filter := ""
	switch g.rng.Intn(4) {
	case 1:
		filter = ATSignature
	case 2:
		filter = ATSBOM
	}
	st, code, want := g.m.referrers(repo, digestStr, filter, tok)
	resp, err := g.cli(tok).ListReferrers(repo, digestStr, filter)
	if err != nil {
		return err
	}
	if err := expectStatus("referrers", resp, st, code); err != nil {
		return err
	}
	if st == 200 {
		var v struct {
			Referrers []struct {
				Digest       string `json:"digest"`
				ArtifactType string `json:"artifactType"`
			} `json:"referrers"`
		}
		if err := resp.JSON(&v); err != nil {
			return fmt.Errorf("referrers: bad body: %v", err)
		}
		var got []mReferrer
		for _, r := range v.Referrers {
			got = append(got, mReferrer{Digest: r.Digest, ArtifactType: r.ArtifactType})
		}
		if !reflect.DeepEqual(got, want) && !(len(got) == 0 && len(want) == 0) {
			return fmt.Errorf("referrers: got %v want %v", got, want)
		}
	}
	return nil
}

func (g *gen) step() error {
	g.ops++
	switch r := g.rng.Intn(100); {
	case r < 15:
		return g.opPushBlob()
	case r < 25:
		return g.opMount()
	case r < 45:
		return g.opPushManifest()
	case r < 55:
		return g.opPushReferrer()
	case r < 75:
		return g.opPull()
	case r < 80:
		return g.opPullBlob()
	case r < 85:
		return g.opPromote()
	case r < 90:
		return g.opQueryAnnotations()
	case r < 95:
		return g.opListReferrers()
	default:
		return g.opPull()
	}
}

func buildTokens(rng *rand.Rand, repos []string) []*Token {
	perm := func(pairs ...string) map[string]map[string]bool {
		p := map[string]map[string]bool{}
		for i := 0; i+1 < len(pairs); i += 2 {
			if p[pairs[i]] == nil {
				p[pairs[i]] = map[string]bool{}
			}
			p[pairs[i]][pairs[i+1]] = true
		}
		return p
	}
	tokens := []*Token{
		{ID: "ci", Desc: "构建系统", Perms: perm()},
		{ID: "releaser", Desc: "发布工程", Perms: perm()},
		{ID: "reader", Desc: "只读", Perms: perm()},
		{ID: "pusher-only", Desc: "只能推", Perms: perm()},
		{ID: "noperm", Desc: "无权限", Perms: perm()},
	}
	for _, r := range repos {
		if len(r) > 4 && r[len(r)-4:] == "test" {
			tokens[0].Perms[r] = map[string]bool{"pull": true, "push": true}
			tokens[1].Perms[r] = map[string]bool{"pull": true}
		} else {
			tokens[1].Perms[r] = map[string]bool{"pull": true, "push": true}
		}
	}
	for _, i := range []int{2, 3} {
		for _, r := range repos {
			if rng.Intn(100) < 40 {
				if tokens[i].Perms[r] == nil {
					tokens[i].Perms[r] = map[string]bool{}
				}
				tokens[i].Perms[r]["pull"] = true
				if i == 3 && rng.Intn(100) < 40 {
					tokens[i].Perms[r]["push"] = true
				}
			}
		}
	}
	return tokens
}

func runSelftest(seed int64, nops int) error {
	rng := rand.New(rand.NewSource(seed))
	st := NewStore()
	srv := NewServer(st)
	ts := httptest.NewServer(srv)
	defer ts.Close()

	m := newModel()
	g := &gen{rng: rng, m: m, base: ts.URL}

	// 令牌:admin 全权限,其余权限各异。
	admin := &Token{ID: "admin", Desc: "管理员", Perms: map[string]map[string]bool{
		"*": {"admin": true, "pull": true, "push": true},
	}}
	g.admin = admin
	st.AddToken(admin)
	m.tokens[admin.ID] = admin
	repos := []string{"nwp/test", "nwp/release", "obs/test", "obs/release", "climate/test", "climate/release"}
	g.repos = repos
	g.tokens = buildTokens(rng, repos)
	for _, t := range g.tokens {
		st.AddToken(t)
		m.tokens[t.ID] = t
	}

	// 仓库:测试仓库无准入规则,发布仓库随机配准入规则(指定处室签名)。
	for _, name := range repos {
		var rule *AdmissionRule
		if len(name) > 7 && name[len(name)-7:] == "release" && rng.Intn(100) < 80 {
			n := 1 + rng.Intn(2)
			var depts []string
			for len(depts) < n {
				d := departments[rng.Intn(len(departments))]
				if !containsStr(depts, d) {
					depts = append(depts, d)
				}
			}
			rule = &AdmissionRule{RequiredDepartments: depts}
		}
		st, code := m.createRepo(name, rule, admin)
		resp, err := g.cli(admin).CreateRepo(name, rule)
		if err != nil {
			return err
		}
		if err := expectStatus("create-repo", resp, st, code); err != nil {
			return err
		}
	}

	for i := 0; i < nops; i++ {
		if err := g.step(); err != nil {
			return fmt.Errorf("seed=%d op#%d: %w", seed, i, err)
		}
	}

	// 拉取事件流逐条对照。
	er, err := g.cli(admin).Events()
	if err != nil {
		return err
	}
	var evBody struct {
		Events []PullEvent `json:"events"`
	}
	if err := er.JSON(&evBody); err != nil {
		return err
	}
	if len(evBody.Events) != len(m.events) {
		return fmt.Errorf("events: got %d want %d", len(evBody.Events), len(m.events))
	}
	for i := range m.events {
		got, want := evBody.Events[i], m.events[i]
		if got.Seq != want.Seq || got.Repo != want.Repo || got.Ref != want.Ref ||
			got.TokenID != want.TokenID || got.Canon != want.Canon ||
			got.Allowed != want.Allowed || got.Code != want.Code {
			return fmt.Errorf("event %d differs:\n got: %+v\nwant: %+v", i, got, want)
		}
	}

	// 提升记录逐条对照。
	pr, err := g.cli(admin).Promotions()
	if err != nil {
		return err
	}
	var prBody struct {
		Promotions []Promotion `json:"promotions"`
	}
	if err := pr.JSON(&prBody); err != nil {
		return err
	}
	if len(prBody.Promotions) != len(m.promotions) {
		return fmt.Errorf("promotions: got %d want %d", len(prBody.Promotions), len(m.promotions))
	}
	for i := range m.promotions {
		got, want := prBody.Promotions[i], m.promotions[i]
		if got.Seq != want.Seq || got.Source != want.Source || got.Target != want.Target ||
			got.Canon != want.Canon || got.ByToken != want.ByToken ||
			!reflect.DeepEqual(got.Tags, want.Tags) ||
			!reflect.DeepEqual(got.ReferrersCopied, want.ReferrersCopied) {
			return fmt.Errorf("promotion %d differs:\n got: %+v\nwant: %+v", i, got, want)
		}
	}
	return nil
}
