package main

import (
	"fmt"
	"html/template"
	"net/http"
	"sort"
	"strings"
	"time"
)

// 网页:项目下的仓库、标签、每个镜像挂的签名和清单附件、
// 每次拉取的签名检查结果、每个镜像从哪个仓库提升过来。

var webTmpl = template.Must(template.New("web").Funcs(template.FuncMap{
	"short": shortDigest,
	"kvs":   sortedKVs,
	"join":  func(xs []string) string { return strings.Join(xs, "、") },
	"fmtt":  func(t time.Time) string { return t.Format("01-02 15:04:05") }}).Parse(`
{{define "head"}}<!doctype html><html lang="zh"><head><meta charset="utf-8">
<title>省气象局镜像仓库</title>
<style>
body{font-family:-apple-system,"PingFang SC",sans-serif;margin:24px;color:#222}
h1{font-size:20px} h2{font-size:16px;margin-top:28px}
table{border-collapse:collapse;margin:8px 0;min-width:60%}
td,th{border:1px solid #ccc;padding:4px 10px;font-size:13px;text-align:left}
th{background:#f0f4f8}
.ok{color:#0a7a2f}.deny{color:#b00020}
.mono{font-family:ui-monospace,Menlo,monospace;font-size:12px}
.tag{display:inline-block;background:#e8f0fe;border-radius:3px;padding:1px 6px;margin:1px;font-size:12px}
.sig{background:#e6f4ea}.sbom{background:#fef7e0}
nav a{margin-right:14px}
small{color:#666}
</style></head><body>
<nav><a href="/">仓库</a><a href="/events">拉取记录</a><a href="/promotions">提升记录</a></nav>
{{end}}

{{define "index"}}{{template "head"}}
<h1>镜像仓库 <small>按项目分组</small></h1>
{{range .Projects}}
<h2>项目 {{.Name}}</h2>
<table><tr><th>仓库</th><th>标签数</th><th>清单数</th><th>层数</th><th>准入规则</th></tr>
{{range .Repos}}<tr>
<td><a href="/repo?name={{.Name}}">{{.Name}}</a></td>
<td>{{.Tags}}</td><td>{{.Manifests}}</td><td>{{.Blobs}}</td>
<td>{{if .Rule}}需 {{join .Rule.RequiredDepartments}} 签名{{else}}无{{end}}</td>
</tr>{{end}}</table>
{{end}}
</body></html>{{end}}

{{define "repo"}}{{template "head"}}
<h1>仓库 {{.Name}}</h1>
<p>{{if .Rule}}准入规则:拉取镜像必须挂有 <b>{{join .Rule.RequiredDepartments}}</b> 处室的签名。{{else}}本仓库无准入规则。{{end}}</p>
<h2>标签</h2>
<table><tr><th>标签</th><th>摘要</th><th>格式</th></tr>
{{range .Tags}}<tr><td><span class="tag">{{.Tag}}</span></td>
<td class="mono"><a href="/manifest?repo={{$.Name}}&digest={{.Digest}}">{{short .Digest}}</a></td>
<td class="mono">{{.MediaType}}</td></tr>{{end}}</table>
<h2>镜像与附件</h2>
{{range .Images}}
<table><tr><th colspan="2" class="mono">{{short .Digest}} <small>{{.MediaType}}</small>
{{if .PromotedFrom}}<span class="tag sbom">从 {{.PromotedFrom}} 提升</span>{{end}}</th></tr>
<tr><td>注解</td><td>{{range kvs .Annotations}}<span class="tag">{{.K}}={{.V}}</span>{{end}}</td></tr>
<tr><td>签名 / 清单附件</td><td>{{range .Referrers}}
<span class="tag {{if eq .ArtifactType $.SigType}}sig{{else}}sbom{{end}}">{{.Label}}</span>
{{else}}<small>无</small>{{end}}</td></tr>
<tr><td>提升来源</td><td>{{if .PromotedFrom}}从仓库 <b>{{.PromotedFrom}}</b> 提升(未经重新上传){{else}}本地推送{{end}}</td></tr>
</table>
{{else}}<p><small>还没有镜像。</small></p>{{end}}
</body></html>{{end}}

{{define "manifest"}}{{template "head"}}
<h1>清单 {{.ShortDigest}}</h1>
<table>
<tr><td>仓库</td><td><a href="/repo?name={{.Repo}}">{{.Repo}}</a></td></tr>
<tr><td>摘要</td><td class="mono">{{.Digest}}</td></tr>
<tr><td>格式</td><td class="mono">{{.MediaType}}</td></tr>
<tr><td>类型</td><td>{{if .ArtifactType}}附件 {{.ArtifactType}}{{else}}镜像{{end}}</td></tr>
{{if .Subject}}<tr><td>说明的对象</td><td class="mono"><a href="/manifest?repo={{.Repo}}&digest={{.Subject}}">{{short .Subject}}</a></td></tr>{{end}}
<tr><td>注解</td><td>{{range kvs .Annotations}}<span class="tag">{{.K}}={{.V}}</span>{{end}}</td></tr>
<tr><td>提升来源</td><td>{{if .PromotedFrom}}从仓库 <b>{{.PromotedFrom}}</b> 提升{{else}}本地推送{{end}}</td></tr>
</table>
<h2>挂在它上面的说明</h2>
<table><tr><th>摘要</th><th>类型</th><th>注解</th></tr>
{{range .Referrers}}<tr>
<td class="mono"><a href="/manifest?repo={{$.Repo}}&digest={{.Digest}}">{{short .Digest}}</a></td>
<td class="mono">{{.ArtifactType}}</td>
<td>{{range kvs .Annotations}}<span class="tag">{{.K}}={{.V}}</span>{{end}}</td></tr>
{{else}}<tr><td colspan="3"><small>无</small></td></tr>{{end}}</table>
<h2>它的拉取记录</h2>
<table><tr><th>时间</th><th>引用</th><th>令牌</th><th>结果</th><th>原因</th></tr>
{{range .Events}}<tr>
<td>{{fmtt .Time}}</td><td class="mono">{{.Ref}}</td><td>{{.TokenID}}</td>
<td class="{{if .Allowed}}ok{{else}}deny{{end}}">{{if .Allowed}}放行{{else}}拒绝{{end}}</td>
<td>{{.Code}} {{.Detail}}</td></tr>
{{else}}<tr><td colspan="5"><small>无</small></td></tr>{{end}}</table>
</body></html>{{end}}

{{define "events"}}{{template "head"}}
<h1>拉取记录 <small>每次拉取的签名检查与放行/拒绝原因</small></h1>
<table><tr><th>#</th><th>时间</th><th>仓库</th><th>引用</th><th>令牌</th><th>结果</th><th>原因</th></tr>
{{range .Events}}<tr>
<td>{{.Seq}}</td><td>{{fmtt .Time}}</td><td>{{.Repo}}</td><td class="mono">{{.Ref}}</td><td>{{.TokenID}}</td>
<td class="{{if .Allowed}}ok{{else}}deny{{end}}">{{if .Allowed}}放行{{else}}拒绝{{end}}</td>
<td>{{.Code}} <small>{{.Detail}}</small></td></tr>{{end}}</table>
</body></html>{{end}}

{{define "promotions"}}{{template "head"}}
<h1>提升记录 <small>每个镜像从哪个仓库提升过来</small></h1>
<table><tr><th>#</th><th>时间</th><th>源仓库</th><th>目标仓库</th><th>摘要</th><th>标签</th><th>带过去的附件</th><th>操作者</th></tr>
{{range .Promotions}}<tr>
<td>{{.Seq}}</td><td>{{fmtt .Time}}</td><td>{{.Source}}</td><td>{{.Target}}</td>
<td class="mono">{{short .PrimaryStr}}</td>
<td>{{range .Tags}}<span class="tag">{{.}}</span>{{end}}</td>
<td>{{len .ReferrersCopied}} 个</td><td>{{.ByToken}}</td></tr>{{end}}</table>
</body></html>{{end}}
`))

func shortDigest(d string) string {
	if i := strings.Index(d, ":"); i >= 0 && len(d) > i+13 {
		return d[:i+1] + d[i+1:i+13]
	}
	if len(d) > 12 {
		return d[:12]
	}
	return d
}

type kv struct{ K, V string }

func sortedKVs(m map[string]string) []kv {
	var out []kv
	for k, v := range m {
		out = append(out, kv{k, v})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].K < out[j].K })
	return out
}

func (s *Server) handleWeb(w http.ResponseWriter, r *http.Request) {
	s.st.mu.Lock()
	defer s.st.mu.Unlock()
	switch r.URL.Path {
	case "/":
		type repoRow struct {
			Name      string
			Tags      int
			Manifests int
			Blobs     int
			Rule      *AdmissionRule
		}
		type proj struct {
			Name  string
			Repos []repoRow
		}
		byProj := map[string][]repoRow{}
		var projNames []string
		for _, name := range s.st.repoOrder {
			rp := s.st.repos[name]
			p := name
			if i := strings.Index(name, "/"); i >= 0 {
				p = name[:i]
			}
			if _, ok := byProj[p]; !ok {
				projNames = append(projNames, p)
			}
			byProj[p] = append(byProj[p], repoRow{name, len(rp.Tags), len(rp.Manifests), len(rp.Blobs), rp.Rule})
		}
		sort.Strings(projNames)
		var projs []proj
		for _, p := range projNames {
			projs = append(projs, proj{p, byProj[p]})
		}
		render(w, "index", map[string]any{"Projects": projs})

	case "/repo":
		name := r.URL.Query().Get("name")
		rp := s.st.repos[name]
		if rp == nil {
			writeErr(w, 404, "NOT_FOUND", "no such repository")
			return
		}
		type tagRow struct{ Tag, Digest, MediaType string }
		var tags []tagRow
		for t, canon := range rp.Tags {
			tags = append(tags, tagRow{t, rp.Manifests[canon].Primary.String(), rp.Manifests[canon].MediaType})
		}
		sort.Slice(tags, func(i, j int) bool { return tags[i].Tag < tags[j].Tag })
		type refRow struct{ Label, ArtifactType string }
		type imgRow struct {
			Digest, MediaType string
			Annotations       map[string]string
			Referrers         []refRow
			PromotedFrom      string
		}
		var images []imgRow
		var mans []*ManifestRec
		for _, m := range rp.Manifests {
			mans = append(mans, m)
		}
		sort.Slice(mans, func(i, j int) bool { return mans[i].Seq < mans[j].Seq })
		for _, m := range mans {
			if m.SubjectCanon != "" {
				continue
			}
			row := imgRow{Digest: m.Primary.String(), MediaType: m.MediaType, Annotations: m.Annotations}
			for _, rc := range rp.Referrers[m.Canon] {
				rm := rp.Manifests[rc]
				label := "附件"
				if rm.ArtifactType == ATSignature {
					label = "签名:" + rm.Annotations[AnnDepartment]
				} else if rm.ArtifactType == ATSBOM {
					label = "软件清单"
				}
				row.Referrers = append(row.Referrers, refRow{label, rm.ArtifactType})
			}
			row.PromotedFrom = promotedFrom(s.st, name, m.Canon)
			images = append(images, row)
		}
		render(w, "repo", map[string]any{
			"Name": name, "Rule": rp.Rule, "Tags": tags, "Images": images, "SigType": ATSignature,
		})

	case "/manifest":
		repo, dg := r.URL.Query().Get("repo"), r.URL.Query().Get("digest")
		rp := s.st.repos[repo]
		if rp == nil {
			writeErr(w, 404, "NOT_FOUND", "no such repository")
			return
		}
		d, err := ParseDigest(dg)
		if err != nil {
			writeErr(w, 400, "BAD_DIGEST", err.Error())
			return
		}
		canon, ok := s.st.lookupDigest(d)
		if !ok || rp.Manifests[canon] == nil {
			writeErr(w, 404, "NOT_FOUND", "manifest not found")
			return
		}
		m := rp.Manifests[canon]
		type refRow struct {
			Digest, ArtifactType string
			Annotations          map[string]string
		}
		var refs []refRow
		for _, rc := range rp.Referrers[canon] {
			rm := rp.Manifests[rc]
			refs = append(refs, refRow{rm.Primary.String(), rm.ArtifactType, rm.Annotations})
		}
		subject := ""
		if m.SubjectCanon != "" {
			subject = rp.Manifests[m.SubjectCanon].Primary.String()
		}
		var events []PullEvent
		for _, ev := range s.st.events {
			if ev.Repo == repo && ev.Canon == canon {
				events = append(events, ev)
			}
		}
		render(w, "manifest", map[string]any{
			"Repo": repo, "Digest": m.Primary.String(), "ShortDigest": shortDigest(m.Primary.String()),
			"MediaType": m.MediaType, "ArtifactType": m.ArtifactType, "Subject": subject,
			"Annotations": m.Annotations, "Referrers": refs, "Events": events,
			"PromotedFrom": promotedFrom(s.st, repo, canon),
		})

	case "/events":
		events := append([]PullEvent{}, s.st.events...)
		for i, j := 0, len(events)-1; i < j; i, j = i+1, j-1 {
			events[i], events[j] = events[j], events[i]
		}
		render(w, "events", map[string]any{"Events": events})

	case "/promotions":
		type promoRow struct {
			Seq             int64
			Time            time.Time
			Source          string
			Target          string
			PrimaryStr      string
			Tags            []string
			ReferrersCopied []string
			ByToken         string
		}
		var rows []promoRow
		for _, p := range s.st.promotions {
			rows = append(rows, promoRow{p.Seq, p.Time, p.Source, p.Target, p.Primary.String(), p.Tags, p.ReferrersCopied, p.ByToken})
		}
		for i, j := 0, len(rows)-1; i < j; i, j = i+1, j-1 {
			rows[i], rows[j] = rows[j], rows[i]
		}
		render(w, "promotions", map[string]any{"Promotions": rows})
	}
}

func promotedFrom(st *Store, repo, canon string) string {
	for _, p := range st.promotions {
		if p.Target == repo && p.Canon == canon {
			return p.Source
		}
	}
	return ""
}

func render(w http.ResponseWriter, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := webTmpl.ExecuteTemplate(w, name, data); err != nil {
		http.Error(w, fmt.Sprintf("template: %v", err), 500)
	}
}
