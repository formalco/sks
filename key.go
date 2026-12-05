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
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha1"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/facebookincubator/sks/attest"
)

// Key is an interface that implements the crypto.Signer interface along with
// extra functions specific to SKS
type Key interface {
	crypto.Signer

	// Remove removes that key from SKS
	Remove() error

	// Hash returns the SHA1 hash of the public portion of the key
	Hash() []byte

	// Label returns the label of the key
	Label() string

	// Tag returns the tag of the key
	Tag() string

	// Encrypted returns the encrypted blob of TPM2.0 transient keys
	EncryptedBlob() ([]byte, []byte, error)

	// AttestKey will cryptographically attest the key
	Attest() error

	// Close closes the key
	Close() error
}

// regularKey is an ECDSA key (P-256, P-384, or P-521) whose private portion is stored in SKS
type regularKey struct {
	pubKey *ecdsa.PublicKey
	label  string
	tag    string
}

// LoadKey returns an existing key backed by SKS given the corresponding label, tag, and hash
func LoadKey(label, tag string, hash []byte) (Key, error) {
	pubKey, err := findPubKey(label, tag, hash)
	if err != nil {
		return nil, err
	}
	if pubKey == nil {
		return nil, fmt.Errorf(ErrFindPubKeyNil, label, tag)
	}
	ecPub, err := rawToEcdsa(pubKey)
	if err != nil {
		return nil, err
	}
	k := &regularKey{
		pubKey: ecPub,
		label:  label,
		tag:    tag,
	}
	if len(hash) > 0 && !bytes.Equal(k.Hash(), hash) {
		return nil, fmt.Errorf(ErrFindPubKeyNil, label, tag)
	}
	return k, nil
}

// AttestKey will attest the provided SKS key
func AttestKey(label, tag string, attestor attest.Attestor) (*attest.Resp, error) {
	return attestKey(label, tag, attestor)
}

// NewKey returns a new ECDSA P-256 key backed by SKS given the corresponding label and tag.
// useBiometrics and accessibleWhenUnlockedOnly are not taken into account if the key already exists.
func NewKey(label, tag string, useBiometrics, accessibleWhenUnlockedOnly bool, hash []byte) (Key, error) {
	return NewKeyWithCurve(label, tag, elliptic.P256(), useBiometrics, accessibleWhenUnlockedOnly, hash)
}

// NewKeyWithCurve returns a key backed by SKS for the given label and tag, generating one on the
// requested ECDSA curve (elliptic.P256(), elliptic.P384(), or elliptic.P521()) if no matching key exists yet.
// curve, useBiometrics, and accessibleWhenUnlockedOnly are not taken into account if the key already exists.
func NewKeyWithCurve(label, tag string, curve elliptic.Curve, useBiometrics, accessibleWhenUnlockedOnly bool, hash []byte) (Key, error) {
	if curve != elliptic.P256() && curve != elliptic.P384() && curve != elliptic.P521() {
		return nil, fmt.Errorf("sks: unsupported curve %v", curve)
	}

	if pubKey, err := findPubKey(label, tag, hash); err != nil {
		return nil, err
	} else if pubKey != nil {
		ecPub, err := rawToEcdsa(pubKey)
		if err != nil {
			return nil, err
		}
		return &regularKey{
			pubKey: ecPub,
			label:  label,
			tag:    tag,
		}, nil
	}

	pubKey, err := genKeyPair(label, tag, curve, useBiometrics, accessibleWhenUnlockedOnly)
	if err != nil {
		return nil, err
	}
	ecPub, err := rawToEcdsa(pubKey)
	if err != nil {
		return nil, err
	}
	return &regularKey{
		pubKey: ecPub,
		label:  label,
		tag:    tag,
	}, nil
}

// Remove removes the key from the SKS
func (k *regularKey) Remove() error {
	if k.label == "" || k.tag == "" {
		return errors.New(ErrLabelOrTagUnspecified)
	}
	_, err := removeKey(k.label, k.tag, k.Hash())
	return err
}

// Public returns the public key of this key
func (k *regularKey) Public() crypto.PublicKey {
	if k.pubKey != nil {
		return k.pubKey
	}

	pubKey, err := findPubKey(k.label, k.tag, nil)
	if err != nil {
		return nil
	}

	if pubKey == nil {
		return nil
	}

	ecPub, err := rawToEcdsa(pubKey)
	if err != nil {
		return nil
	}
	return ecPub
}

// Sign signs the arbitrary data in digest with the key
// The first argument `rand` is discarded in favour of the internal implementation
func (k *regularKey) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	var hashFunc crypto.Hash
	if opts != nil {
		hashFunc = opts.HashFunc()
	}
	return signWithKey(k.label, k.tag, k.Hash(), digest, hashFunc)
}

// HashKey returns the SHA1 hash of the key
func (k *regularKey) Hash() []byte {
	if k.pubKey == nil {
		return nil
	}
	rawKey := elliptic.Marshal(k.pubKey.Curve, k.pubKey.X, k.pubKey.Y)
	h := sha1.Sum(rawKey)
	return h[:]
}

// Label returns the label of the key
func (k *regularKey) Label() string {
	return k.label
}

// Tag returns the tag of the key
func (k *regularKey) Tag() string {
	return k.tag
}

// Close closes the key
func (k *regularKey) Close() error {
	return nil
}

// Attest cryptographically attests the key
func (k *regularKey) Attest() error {
	return fmt.Errorf(ErrNotImplemented, "Attest")
}

// EncryptedBlob returns the encrypted blob of the TPM2.0 transient key
func (k *regularKey) EncryptedBlob() ([]byte, []byte, error) {
	return nil, nil, fmt.Errorf(ErrNotImplemented, "EncryptedBlob")
}

// FromLabelTag constructs a Key identified by label and tag
// without looking up the key in SKS so the public key of the
// structure is not populated.
func FromLabelTag(labelTag string) Key {
	f := strings.SplitN(labelTag, ":", 2)
	k := &regularKey{
		label: f[0],
	}
	if len(f) > 1 {
		k.tag = f[1]
	}
	return k
}

// rawToEcdsa turns an uncompressed EC point (0x04 || X || Y) into an ecdsa public key.
// P-256 (65 bytes), P-384 (97 bytes), and P-521 (133 bytes) are supported.
func rawToEcdsa(raw []byte) (*ecdsa.PublicKey, error) {
	var curve elliptic.Curve
	switch len(raw) {
	case 65:
		curve = elliptic.P256()
	case 97:
		curve = elliptic.P384()
	case 133:
		curve = elliptic.P521()
	default:
		return nil, fmt.Errorf("sks: unsupported raw EC public key length %d", len(raw))
	}
	x, y := elliptic.Unmarshal(curve, raw)
	if x == nil || y == nil {
		return nil, fmt.Errorf("sks: invalid EC public key bytes for %s", curve.Params().Name)
	}
	return &ecdsa.PublicKey{
		Curve: curve,
		X:     x,
		Y:     y,
	}, nil
}
