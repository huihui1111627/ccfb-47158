package main

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"strings"
)

// 支持的两种散列算法:层和清单的摘要都可以用其中任意一种。
const (
	AlgoSHA256 = "sha256"
	AlgoSHA512 = "sha512"
)

// Digest 是一个内容摘要,形如 "sha256:abcd..."。
type Digest struct {
	Algo string
	Hex  string
}

func (d Digest) String() string { return d.Algo + ":" + d.Hex }

func validAlgo(a string) bool { return a == AlgoSHA256 || a == AlgoSHA512 }

// ParseDigest 解析并校验 "algo:hex" 形式的摘要。
func ParseDigest(s string) (Digest, error) {
	i := strings.Index(s, ":")
	if i <= 0 {
		return Digest{}, fmt.Errorf("malformed digest %q", s)
	}
	algo, h := s[:i], s[i+1:]
	if !validAlgo(algo) {
		return Digest{}, fmt.Errorf("unsupported digest algorithm %q", algo)
	}
	want := 64
	if algo == AlgoSHA512 {
		want = 128
	}
	if len(h) != want {
		return Digest{}, fmt.Errorf("bad hex length %d for %s", len(h), algo)
	}
	if _, err := hex.DecodeString(h); err != nil {
		return Digest{}, fmt.Errorf("bad hex in digest")
	}
	if h != strings.ToLower(h) {
		return Digest{}, fmt.Errorf("hex must be lowercase")
	}
	return Digest{Algo: algo, Hex: h}, nil
}

// Hash 用指定算法计算内容摘要。
func Hash(algo string, b []byte) Digest {
	switch algo {
	case AlgoSHA256:
		s := sha256.Sum256(b)
		return Digest{AlgoSHA256, hex.EncodeToString(s[:])}
	case AlgoSHA512:
		s := sha512.Sum512(b)
		return Digest{AlgoSHA512, hex.EncodeToString(s[:])}
	}
	panic("unknown algo " + algo)
}

// BothDigests 同时算出两种算法的摘要,内容入库时两个都登记,
// 之后用任意一种算法的摘要都能找到同一份内容。
func BothDigests(b []byte) (Digest, Digest) {
	return Hash(AlgoSHA256, b), Hash(AlgoSHA512, b)
}
