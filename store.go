package main

import (
	"sync"
	"time"
)

// 清单媒体类型:同一份镜像清单有新旧两种写法。
const (
	MTNewImage = "application/vnd.oci.image.manifest.v1+json"           // 新格式
	MTOldImage = "application/vnd.docker.distribution.manifest.v2+json" // 旧格式(老节点只认这个)
)

// 附属物(说明)类型:签名与软件清单都作为独立清单推上来。
const (
	ATSignature = "application/vnd.meteo.signature.v1"
	ATSBOM      = "application/vnd.meteo.sbom.v1"
)

// AnnDepartment 是签名清单上标注签发处室的注解键。
const AnnDepartment = "department"

// contentEntry 是一份实际内容(层或清单的字节),按内容寻址全局只存一份。
type contentEntry struct {
	data []byte
	d256 Digest
	d512 Digest
}

// ManifestRec 是仓库里的一条清单记录,Raw 原样保存推送时的字节,不做任何改写。
type ManifestRec struct {
	Canon        string // 内容规范 ID(sha256 hex)
	Raw          []byte
	Primary      Digest // 客户端推送时选用的算法算出的摘要
	MediaType    string
	ArtifactType string // 附属物类型;空串表示普通镜像清单
	SubjectCanon string // 被说明的镜像(清单)的规范 ID;空串表示不是附属物
	Annotations  map[string]string
	ConfigCanon  string   // 镜像配置的规范 ID,同一配置视为同一份镜像的不同写法
	BlobCanons   []string // 引用到的层(含配置)的规范 ID
	Seq          int64    // 推送序号,按推送时间排序用
	PushedAt     time.Time
}

// AdmissionRule 是仓库的准入规则:拉取时镜像上必须挂着名单内处室的签名。
type AdmissionRule struct {
	RequiredDepartments []string `json:"requiredDepartments"`
}

// Repo 是一个仓库(项目下的镜像仓库)。
type Repo struct {
	Name      string
	Blobs     map[string]bool // 本仓库拥有的层(规范 ID)
	Manifests map[string]*ManifestRec
	Tags      map[string]string   // 标签 -> 清单规范 ID
	Referrers map[string][]string // 被说明者规范 ID -> 说明它的清单规范 ID(按推送序)
	Rule      *AdmissionRule
}

// Token 是访问令牌,按仓库授权动作("pull"/"push"/"admin","*" 通配)。
type Token struct {
	ID    string
	Desc  string
	Perms map[string]map[string]bool
}

func (t *Token) Can(repo, action string) bool {
	if t == nil {
		return false
	}
	if t.Perms["*"][action] {
		return true
	}
	return t.Perms[repo][action]
}

// PullEvent 记录每一次清单拉取的放行/拒绝及原因。
type PullEvent struct {
	Seq     int64
	Time    time.Time
	Repo    string
	Ref     string
	TokenID string
	Canon   string
	Allowed bool
	Code    string
	Detail  string
}

// Promotion 记录一次提升(从哪个仓库提升过来)。
type Promotion struct {
	Seq             int64
	Time            time.Time
	Source          string
	Target          string
	Canon           string
	Primary         Digest
	Tags            []string
	ReferrersCopied []string
	ByToken         string
}

type uploadSession struct {
	Repo string
}

// Store 是仓库服务的全部状态。
type Store struct {
	mu         sync.Mutex
	contents   map[string]*contentEntry // 规范 ID -> 内容
	byDigest   map[Digest]string        // 任意一种算法的摘要 -> 规范 ID
	repos      map[string]*Repo
	repoOrder  []string
	tokens     map[string]*Token
	events     []PullEvent
	promotions []Promotion
	seq        int64 // 清单推送序号
	eventSeq   int64
	uploadSeq  int64
	uploads    map[string]*uploadSession
}

func NewStore() *Store {
	return &Store{
		contents: make(map[string]*contentEntry),
		byDigest: make(map[Digest]string),
		repos:    make(map[string]*Repo),
		tokens:   make(map[string]*Token),
		uploads:  make(map[string]*uploadSession),
	}
}

// addContent 内容入库,两种算法的摘要都登记。返回规范 ID。调用方须持锁。
func (s *Store) addContent(b []byte) string {
	d256, d512 := BothDigests(b)
	canon := d256.Hex
	if _, ok := s.contents[canon]; !ok {
		s.contents[canon] = &contentEntry{data: b, d256: d256, d512: d512}
	}
	s.byDigest[d256] = canon
	s.byDigest[d512] = canon
	return canon
}

// lookupDigest 把任意一种算法的摘要解析成规范 ID。调用方须持锁。
func (s *Store) lookupDigest(d Digest) (string, bool) {
	canon, ok := s.byDigest[d]
	return canon, ok
}

func (s *Store) nextSeq() int64 {
	s.seq++
	return s.seq
}

func (s *Store) AddToken(t *Token) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens[t.ID] = t
}
