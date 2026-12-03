package main

import "testing"

func TestSelftest(t *testing.T) {
	for _, seed := range []int64{47158, 1, 2, 3, 99} {
		if err := runSelftest(seed, 600); err != nil {
			t.Fatalf("seed %d: %v", seed, err)
		}
	}
}
