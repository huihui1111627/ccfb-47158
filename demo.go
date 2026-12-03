package main

import (
	"fmt"
	"net/http/httptest"
)

// seedDemo 用客户端走一遍典型流程,让网页上有数据可看:
// 推送两种格式的镜像、签名和软件清单、跨仓库挂层、提升、以及放行/拒绝的拉取。
func seedDemo(srv *Server) error {
	ts := httptest.NewServer(srv)
	defer ts.Close()

	admin := &Token{ID: "admin", Desc: "管理员", Perms: map[string]map[string]bool{
		"*": {"admin": true, "pull": true, "push": true},
	}}
	ci := &Token{ID: "ci", Desc: "构建系统", Perms: map[string]map[string]bool{
		"nwp/test": {"pull": true, "push": true},
		"obs/test": {"pull": true, "push": true},
	}}
	releaser := &Token{ID: "releaser", Desc: "发布工程", Perms: map[string]map[string]bool{
		"nwp/test":    {"pull": true},
		"obs/test":    {"pull": true},
		"nwp/release": {"pull": true, "push": true},
		"obs/release": {"pull": true, "push": true},
	}}
	node := &Token{ID: "biz-node", Desc: "业务节点", Perms: map[string]map[string]bool{
		"nwp/release": {"pull": true},
		"obs/release": {"pull": true},
	}}
	for _, t := range []*Token{admin, ci, releaser, node} {
		srv.st.AddToken(t)
	}

	ca := NewClient(ts.URL, "admin")
	cc := NewClient(ts.URL, "ci")
	cr := NewClient(ts.URL, "releaser")
	cn := NewClient(ts.URL, "biz-node")

	must := func(what string, want int, resp Resp, err error) error {
		if err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
		if resp.Status != want {
			return fmt.Errorf("%s: status %d body %s", what, resp.Status, resp.Body)
		}
		return nil
	}

	for _, rc := range []struct {
		name string
		rule *AdmissionRule
	}{
		{"nwp/test", nil},
		{"nwp/release", &AdmissionRule{RequiredDepartments: []string{"security"}}},
		{"obs/test", nil},
		{"obs/release", &AdmissionRule{RequiredDepartments: []string{"security", "forecast"}}},
	} {
		resp, err := ca.CreateRepo(rc.name, rc.rule)
		if err := must("create "+rc.name, 201, resp, err); err != nil {
			return err
		}
	}

	pushImage := func(c *Client, repo, tag, mt, schema string, layers [][]byte, config []byte) (Digest, []byte, error) {
		for _, b := range append([][]byte{config}, layers...) {
			resp, _, err := c.UploadBlob(repo, b, AlgoSHA256)
			if err := must("upload blob", 201, resp, err); err != nil {
				return Digest{}, nil, err
			}
		}
		mj := manifestJSON{
			SchemaVersion: 2,
			MediaType:     mt,
			Config: &descriptorJSON{
				MediaType: "application/vnd.meteo.config.v1+json",
				Digest:    Hash(AlgoSHA256, config).String(),
				Size:      int64(len(config)),
			},
			Annotations: map[string]string{"builder.schema": schema, "team": "forecast"},
		}
		for _, l := range layers {
			mj.Layers = append(mj.Layers, descriptorJSON{
				MediaType: "application/vnd.meteo.layer.v1.bin",
				Digest:    Hash(AlgoSHA256, l).String(),
				Size:      int64(len(l)),
			})
		}
		raw, _ := jsonMarshal(mj)
		resp, err := c.PutManifest(repo, tag, raw, AlgoSHA256)
		if err := must("put manifest", 201, resp, err); err != nil {
			return Digest{}, nil, err
		}
		return Hash(AlgoSHA256, raw), raw, nil
	}

	pushReferrer := func(c *Client, repo, subjectDigest, at string, ann map[string]string) (Digest, error) {
		mj := manifestJSON{
			SchemaVersion: 2,
			MediaType:     MTNewImage,
			ArtifactType:  at,
			Subject:       &descriptorJSON{MediaType: MTNewImage, Digest: subjectDigest},
			Annotations:   ann,
		}
		raw, _ := jsonMarshal(mj)
		d := Hash(AlgoSHA256, raw)
		resp, err := c.PutManifest(repo, d.String(), raw, "")
		if err := must("put referrer", 201, resp, err); err != nil {
			return Digest{}, err
		}
		return d, nil
	}

	// nwp/test:一份镜像,新旧两种写法,挂签名(security)和软件清单。
	cfgA := []byte(`{"model":"GRAPES","grid":"3km"}`)
	layersA := [][]byte{[]byte("layer-a1-binary"), []byte("layer-a2-binary")}
	dA, _, err := pushImage(cc, "nwp/test", "grapes-3km", MTNewImage, "v2", layersA, cfgA)
	if err != nil {
		return err
	}
	dAOld, _, err := pushImage(cc, "nwp/test", "grapes-3km-legacy", MTOldImage, "v2", layersA, cfgA)
	if err != nil {
		return err
	}
	sigA, err := pushReferrer(cc, "nwp/test", dA.String(), ATSignature, map[string]string{AnnDepartment: "security"})
	if err != nil {
		return err
	}
	sbomA, err := pushReferrer(cc, "nwp/test", dA.String(), ATSBOM, map[string]string{"sbom.format": "spdx"})
	if err != nil {
		return err
	}
	// 说明也可以再被说明:给软件清单再挂一个签名。
	if _, err := pushReferrer(cc, "nwp/test", sbomA.String(), ATSignature, map[string]string{AnnDepartment: "audit"}); err != nil {
		return err
	}
	// 旧格式写法是另一份清单(摘要不同),也要单独签名。
	if _, err := pushReferrer(cc, "nwp/test", dAOld.String(), ATSignature, map[string]string{AnnDepartment: "security"}); err != nil {
		return err
	}
	_ = sigA

	// 跨仓库挂层:obs/test 推到 nwp/test 已有的同一层,直接引用。
	resp, err := cc.StartUpload("obs/test", Hash(AlgoSHA256, layersA[0]).String(), "nwp/test")
	if err := must("mount blob", 201, resp, err); err != nil {
		return err
	}

	// 提升到 nwp/release,签名和软件清单一起带过去。
	preq := promoteReq{Source: "nwp/test", Target: "nwp/release", Digest: dA.String(), Tags: []string{"grapes-3km"}}
	preq.Referrers.Mode = "all"
	resp, err = cr.Promote(preq)
	if err := must("promote", 201, resp, err); err != nil {
		return err
	}
	// 同一份镜像的旧格式写法也提升过去(连同它的签名),老节点才能按旧格式拉到。
	preq2 := promoteReq{Source: "nwp/test", Target: "nwp/release", Digest: dAOld.String(), Tags: []string{"grapes-3km-legacy"}}
	preq2.Referrers.Mode = "all"
	resp, err = cr.Promote(preq2)
	if err := must("promote legacy", 201, resp, err); err != nil {
		return err
	}

	// obs/release:一个没签名的镜像(拉取应被拒),一个签名处室不对名单的镜像。
	cfgB := []byte(`{"model":"unspecified"}`)
	dB, _, err := pushImage(cr, "obs/release", "exp-0.1", MTNewImage, "v3", [][]byte{[]byte("layer-b1")}, cfgB)
	if err != nil {
		return err
	}
	cfgC := []byte(`{"model":"wrf"}`)
	dC, _, err := pushImage(cr, "obs/release", "wrf-4.5", MTNewImage, "v1", [][]byte{[]byte("layer-c1")}, cfgC)
	if err != nil {
		return err
	}
	if _, err := pushReferrer(cr, "obs/release", dC.String(), ATSignature, map[string]string{AnnDepartment: "network"}); err != nil {
		return err
	}

	// 各种拉取,产生放行/拒绝记录。
	pulls := []struct {
		c      *Client
		repo   string
		ref    string
		accept []string
	}{
		{cn, "nwp/release", "grapes-3km", []string{MTNewImage}},   // 放行:有 security 签名
		{cn, "nwp/release", "grapes-3km", []string{MTOldImage}},   // 放行:仓库挑旧格式返回
		{cn, "nwp/release", dA.String(), []string{MTNewImage}},    // 按摘要拉,字节原样
		{cn, "obs/release", "exp-0.1", nil},                       // 拒绝:没有签名
		{cn, "obs/release", "wrf-4.5", nil},                       // 拒绝:签名处室不在名单
		{cn, "obs/release", dB.String(), []string{MTOldImage}},    // 拒绝:格式读不了(在签名检查之前)
		{NewClient(ts.URL, ""), "nwp/release", "grapes-3km", nil}, // 拒绝:未认证
	}
	for _, p := range pulls {
		if _, err := p.c.GetManifest(p.repo, p.ref, p.accept); err != nil {
			return err
		}
	}
	return nil
}
