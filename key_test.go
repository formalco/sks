// Copyright (c) Facebook, Inc. and its affiliates.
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

package sks

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"testing"
)

func TestRawToEcdsa(t *testing.T) {
	curves := []struct {
		name  string
		curve elliptic.Curve
	}{
		{name: "P-256", curve: elliptic.P256()},
		{name: "P-384", curve: elliptic.P384()},
		{name: "P-521", curve: elliptic.P521()},
	}

	for _, tc := range curves {
		t.Run(tc.name, func(t *testing.T) {
			priv, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
			if err != nil {
				t.Fatalf("GenerateKey(%s): %v", tc.name, err)
			}
			raw := elliptic.Marshal(tc.curve, priv.X, priv.Y)
			got, err := rawToEcdsa(raw)
			if err != nil {
				t.Fatalf("rawToEcdsa(%s): %v", tc.name, err)
			}
			if got.Curve != tc.curve {
				t.Fatalf("curve = %v, want %v", got.Curve, tc.curve)
			}
			if got.X.Cmp(priv.X) != 0 || got.Y.Cmp(priv.Y) != 0 {
				t.Fatalf("decoded coordinates do not match original key")
			}
		})
	}
}

func TestRawToEcdsaInvalid(t *testing.T) {
	cases := []struct {
		name string
		raw  []byte
	}{
		{name: "empty", raw: nil},
		{name: "wrong length", raw: make([]byte, 32)},
		{name: "p224 length", raw: make([]byte, 57)},
		{name: "invalid p256 point", raw: make([]byte, 65)},
		{name: "invalid p384 point", raw: make([]byte, 97)},
		{name: "invalid p521 point", raw: make([]byte, 133)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := rawToEcdsa(tc.raw); err == nil {
				t.Fatalf("rawToEcdsa(%s) succeeded, want error", tc.name)
			}
		})
	}
}

func TestNewKeyWithCurveUnsupported(t *testing.T) {
	for _, curve := range []elliptic.Curve{nil, elliptic.P224()} {
		if _, err := NewKeyWithCurve("test", "tag", curve, false, false, nil); err == nil {
			t.Fatalf("NewKeyWithCurve(%v) succeeded, want error", curve)
		}
	}
}

func TestRegularKeyHash(t *testing.T) {
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		priv, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		k := &regularKey{pubKey: &priv.PublicKey, label: "l", tag: "t"}
		want := sha1.Sum(elliptic.Marshal(curve, priv.X, priv.Y))
		if !bytes.Equal(k.Hash(), want[:]) {
			t.Fatalf("Hash() mismatch for %s", curve.Params().Name)
		}
	}
}
