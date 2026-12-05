//go:build darwin
// +build darwin

// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package macos

import (
	"crypto"
	"testing"
)

func TestSecKeySignAlgorithm(t *testing.T) {
	for _, h := range []crypto.Hash{0, crypto.SHA256, crypto.SHA384, crypto.SHA512} {
		alg, err := secKeySignAlgorithm(h)
		if err != nil {
			t.Fatalf("secKeySignAlgorithm(%v) error = %v", h, err)
		}
		if alg == 0 {
			t.Fatalf("secKeySignAlgorithm(%v) returned zero algorithm", h)
		}
	}

	for _, h := range []crypto.Hash{crypto.MD5, crypto.SHA1} {
		if _, err := secKeySignAlgorithm(h); err == nil {
			t.Fatalf("secKeySignAlgorithm(%v) succeeded, want error", h)
		}
	}
}

func TestGenKeyPairUnsupportedSize(t *testing.T) {
	for _, bits := range []int{0, 224, 1024} {
		if _, err := GenKeyPair("test", "tag", bits, false, false); err == nil {
			t.Fatalf("GenKeyPair(%d) succeeded, want error", bits)
		}
	}
}
