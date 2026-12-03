package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

// Client 是仓库服务的客户端,和仓库跑在同一个进程里,通过 HTTP 访问。
type Client struct {
	Base  string
	Token string
	HC    *http.Client
}

func NewClient(base, token string) *Client {
	return &Client{Base: base, Token: token, HC: &http.Client{}}
}

// Resp 是一次请求的原始结果。
type Resp struct {
	Status int
	Body   []byte
	Header http.Header
}

func (r Resp) ErrCode() string { return errCode(r.Body) }

func (r Resp) JSON(v any) error { return json.Unmarshal(r.Body, v) }

func (c *Client) do(method, path string, q url.Values, body []byte, headers map[string]string) (Resp, error) {
	u := c.Base + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, u, rd)
	if err != nil {
		return Resp{}, err
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.HC.Do(req)
	if err != nil {
		return Resp{}, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return Resp{}, err
	}
	return Resp{Status: resp.StatusCode, Body: b, Header: resp.Header}, nil
}

func (c *Client) CreateRepo(name string, rule *AdmissionRule) (Resp, error) {
	payload, _ := json.Marshal(map[string]any{"name": name, "admission": rule})
	return c.do("POST", "/api/repos", nil, payload, nil)
}

func (c *Client) ListRepos() (Resp, error) { return c.do("GET", "/api/repos", nil, nil, nil) }

// StartUpload 开始一次层上传;mount/from 非空时请求跨仓库引用。
func (c *Client) StartUpload(repo, mount, from string) (Resp, error) {
	q := url.Values{}
	if mount != "" {
		q.Set("mount", mount)
	}
	if from != "" {
		q.Set("from", from)
	}
	return c.do("POST", "/api/repos/"+repo+"/blobs/uploads", q, nil, nil)
}

func (c *Client) FinishUpload(repo, session, digest string, data []byte) (Resp, error) {
	q := url.Values{"digest": {digest}}
	return c.do("PUT", "/api/repos/"+repo+"/blobs/uploads/"+session, q, data, nil)
}

// UploadBlob 一次完整的层上传(先开后传),返回响应和实际使用的摘要。
func (c *Client) UploadBlob(repo string, data []byte, algo string) (Resp, Digest, error) {
	d := Hash(algo, data)
	r1, err := c.StartUpload(repo, "", "")
	if err != nil || r1.Status != 202 {
		return r1, d, err
	}
	var v struct {
		Session string `json:"session"`
	}
	if err := r1.JSON(&v); err != nil {
		return r1, d, err
	}
	r2, err := c.FinishUpload(repo, v.Session, d.String(), data)
	return r2, d, err
}

func (c *Client) GetBlob(repo, digest string) (Resp, error) {
	return c.do("GET", "/api/repos/"+repo+"/blobs/"+digest, nil, nil, nil)
}

// PutManifest 推送清单;ref 是标签或摘要;algo 指定按标签推时用哪种算法算摘要。
func (c *Client) PutManifest(repo, ref string, raw []byte, algo string) (Resp, error) {
	h := map[string]string{"Content-Type": "application/json"}
	if algo != "" {
		h["X-Digest-Algo"] = algo
	}
	return c.do("PUT", "/api/repos/"+repo+"/manifests/"+ref, nil, raw, h)
}

func (c *Client) GetManifest(repo, ref string, accept []string) (Resp, error) {
	h := map[string]string{}
	if accept != nil {
		h["Accept"] = joinComma(accept)
	}
	return c.do("GET", "/api/repos/"+repo+"/manifests/"+ref, nil, nil, h)
}

func (c *Client) ListReferrers(repo, digest, artifactType string) (Resp, error) {
	q := url.Values{}
	if artifactType != "" {
		q.Set("artifactType", artifactType)
	}
	return c.do("GET", "/api/repos/"+repo+"/referrers/"+digest, q, nil, nil)
}

func (c *Client) QueryAnnotations(key string, value *string, repo string, offset, limit int) (Resp, error) {
	q := url.Values{"key": {key}}
	if value != nil {
		q.Set("value", *value)
	}
	if repo != "" {
		q.Set("repo", repo)
	}
	if offset > 0 {
		q.Set("offset", fmt.Sprint(offset))
	}
	if limit > 0 {
		q.Set("limit", fmt.Sprint(limit))
	}
	return c.do("GET", "/api/annotations/query", q, nil, nil)
}

func (c *Client) Promote(req promoteReq) (Resp, error) {
	payload, _ := json.Marshal(req)
	return c.do("POST", "/api/promote", nil, payload, nil)
}

func (c *Client) Events() (Resp, error)     { return c.do("GET", "/api/events", nil, nil, nil) }
func (c *Client) Promotions() (Resp, error) { return c.do("GET", "/api/promotions", nil, nil, nil) }

func joinComma(xs []string) string {
	out := ""
	for i, x := range xs {
		if i > 0 {
			out += ","
		}
		out += x
	}
	return out
}
