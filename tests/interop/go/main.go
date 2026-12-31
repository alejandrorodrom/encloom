// Independent implementation of encloom/hybrid-kem, encloom/hpke and
// encloom/ecies-p384 using only the Go standard library. Driven by
// tests/interop-go.test.ts.
//
//	go run . vectors <tests/vectors dir>   check the published JSON vectors
//	go run . roundtrip < input.json        open encloom payloads, seal new ones back
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const (
	hybridSuite          = "MLKEM1024-P384-HKDFSHA384-A256GCM"
	eciesP384Suite       = "P384-HKDFSHA384-A256GCM"
	hybridWireVersion    = 0x01
	eciesP384WireVersion = 0x01
	mlKemCtLen           = 1568
	p384PointLen         = 97
	ivLen                = 12
)

type hexBytes []byte

func (h *hexBytes) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	b, err := hex.DecodeString(s)
	*h = b
	return err
}

func (h hexBytes) MarshalJSON() ([]byte, error) {
	return json.Marshal(hex.EncodeToString(h))
}

// hybridKey derives the AES-256-GCM key of suite MLKEM1024-P384-HKDFSHA384-A256GCM.
func hybridKey(ssKem, ssEcdh, mlKemCt, ephemeralPub, recipientPub, context []byte) ([]byte, error) {
	ikm := bytes.Join([][]byte{ssKem, ssEcdh, mlKemCt, ephemeralPub, recipientPub}, nil)
	return hkdf.Key(sha512.New384, ikm, []byte(hybridSuite), string(context), 32)
}

func gcm(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

type hybridParts struct{ mlKemCt, ephemeralPub, iv, ct []byte }

func hybridOpen(mlKemSeed, ecdhSecret, context []byte, p hybridParts) ([]byte, error) {
	dk, err := mlkem.NewDecapsulationKey1024(mlKemSeed)
	if err != nil {
		return nil, err
	}
	ssKem, err := dk.Decapsulate(p.mlKemCt)
	if err != nil {
		return nil, err
	}
	priv, err := ecdh.P384().NewPrivateKey(ecdhSecret)
	if err != nil {
		return nil, err
	}
	ephemeral, err := ecdh.P384().NewPublicKey(p.ephemeralPub)
	if err != nil {
		return nil, err
	}
	ssEcdh, err := priv.ECDH(ephemeral)
	if err != nil {
		return nil, err
	}
	key, err := hybridKey(ssKem, ssEcdh, p.mlKemCt, p.ephemeralPub, priv.PublicKey().Bytes(), context)
	if err != nil {
		return nil, err
	}
	aead, err := gcm(key)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, p.iv, p.ct, context)
}

func hybridSeal(mlKemPub, ecdhPub, context, plaintext []byte) ([]byte, error) {
	ek, err := mlkem.NewEncapsulationKey1024(mlKemPub)
	if err != nil {
		return nil, err
	}
	ssKem, mlKemCt := ek.Encapsulate()
	recipient, err := ecdh.P384().NewPublicKey(ecdhPub)
	if err != nil {
		return nil, err
	}
	ephemeral, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ssEcdh, err := ephemeral.ECDH(recipient)
	if err != nil {
		return nil, err
	}
	ephemeralPub := ephemeral.PublicKey().Bytes()
	key, err := hybridKey(ssKem, ssEcdh, mlKemCt, ephemeralPub, ecdhPub, context)
	if err != nil {
		return nil, err
	}
	aead, err := gcm(key)
	if err != nil {
		return nil, err
	}
	iv := make([]byte, ivLen)
	rand.Read(iv)
	ct := aead.Seal(nil, iv, plaintext, context)
	return bytes.Join([][]byte{{hybridWireVersion}, mlKemCt, ephemeralPub, iv, ct}, nil), nil
}

func eciesP384Key(ssEcdh, ephemeralPub, recipientPub, context []byte) ([]byte, error) {
	ikm := bytes.Join([][]byte{ssEcdh, ephemeralPub, recipientPub}, nil)
	return hkdf.Key(sha512.New384, ikm, []byte(eciesP384Suite), string(context), 32)
}

type eciesP384Parts struct{ ephemeralPub, iv, ct []byte }

func eciesP384Open(secretKey, context []byte, p eciesP384Parts) ([]byte, error) {
	priv, err := ecdh.P384().NewPrivateKey(secretKey)
	if err != nil {
		return nil, err
	}
	ephemeral, err := ecdh.P384().NewPublicKey(p.ephemeralPub)
	if err != nil {
		return nil, err
	}
	ssEcdh, err := priv.ECDH(ephemeral)
	if err != nil {
		return nil, err
	}
	key, err := eciesP384Key(ssEcdh, p.ephemeralPub, priv.PublicKey().Bytes(), context)
	if err != nil {
		return nil, err
	}
	aead, err := gcm(key)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, p.iv, p.ct, context)
}

func eciesP384Seal(publicKey, context, plaintext []byte) ([]byte, error) {
	recipient, err := ecdh.P384().NewPublicKey(publicKey)
	if err != nil {
		return nil, err
	}
	ephemeral, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ssEcdh, err := ephemeral.ECDH(recipient)
	if err != nil {
		return nil, err
	}
	ephemeralPub := ephemeral.PublicKey().Bytes()
	key, err := eciesP384Key(ssEcdh, ephemeralPub, publicKey, context)
	if err != nil {
		return nil, err
	}
	aead, err := gcm(key)
	if err != nil {
		return nil, err
	}
	iv := make([]byte, ivLen)
	rand.Read(iv)
	ct := aead.Seal(nil, iv, plaintext, context)
	return bytes.Join([][]byte{{eciesP384WireVersion}, ephemeralPub, iv, ct}, nil), nil
}

func eciesP384Parse(wire []byte) (eciesP384Parts, error) {
	min := 1 + p384PointLen + ivLen + 16
	if len(wire) < min || wire[0] != eciesP384WireVersion {
		return eciesP384Parts{}, errors.New("ecies-p384: bad wire")
	}
	a := 1 + p384PointLen
	b := a + ivLen
	return eciesP384Parts{wire[1:a], wire[a:b], wire[b:]}, nil
}

func hybridParse(wire []byte) (hybridParts, error) {
	min := 1 + mlKemCtLen + p384PointLen + ivLen + 16
	if len(wire) < min || wire[0] != hybridWireVersion {
		return hybridParts{}, errors.New("hybrid-kem: bad wire")
	}
	a := 1 + mlKemCtLen
	b := a + p384PointLen
	c := b + ivLen
	return hybridParts{wire[1:a], wire[a:b], wire[b:c], wire[c:]}, nil
}

var (
	hpkeKEM  = hpke.MLKEM1024P384()
	hpkeKDF  = hpke.HKDFSHA384()
	hpkeAEAD = hpke.AES256GCM()
)

const hpkeEncLen = 1665

func hpkeOpen(secretKey, info, aad, wire []byte) ([]byte, error) {
	if len(wire) < hpkeEncLen {
		return nil, errors.New("hpke: short wire")
	}
	sk, err := hpkeKEM.NewPrivateKey(secretKey)
	if err != nil {
		return nil, err
	}
	r, err := hpke.NewRecipient(wire[:hpkeEncLen], sk, hpkeKDF, hpkeAEAD, info)
	if err != nil {
		return nil, err
	}
	return r.Open(aad, wire[hpkeEncLen:])
}

func hpkeSeal(publicKey, info, aad, plaintext []byte) ([]byte, error) {
	pk, err := hpkeKEM.NewPublicKey(publicKey)
	if err != nil {
		return nil, err
	}
	enc, s, err := hpke.NewSender(pk, hpkeKDF, hpkeAEAD, info)
	if err != nil {
		return nil, err
	}
	ct, err := s.Seal(aad, plaintext)
	if err != nil {
		return nil, err
	}
	return append(enc, ct...), nil
}

func readJSON(path string, v any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

func expectEqual(name string, got, want []byte) error {
	if !bytes.Equal(got, want) {
		return fmt.Errorf("%s mismatch: got %x want %x", name, got, want)
	}
	return nil
}

func checkVectors(dir string) error {
	var hv struct {
		Inputs struct {
			MlKemSeed, EcdhSecretKey, EcdhPublicKey, Context, Plaintext hexBytes
		}
		Intermediates struct{ SsKem, SsEcdh, Key hexBytes }
		Output        struct {
			MlKemCiphertext, EphemeralPublicKey, Iv, Ciphertext hexBytes
		}
	}
	if err := readJSON(filepath.Join(dir, "hybrid-kem-v1.json"), &hv); err != nil {
		return err
	}
	dk, err := mlkem.NewDecapsulationKey1024(hv.Inputs.MlKemSeed)
	if err != nil {
		return err
	}
	ssKem, err := dk.Decapsulate(hv.Output.MlKemCiphertext)
	if err != nil {
		return err
	}
	if err := expectEqual("hybrid ssKem", ssKem, hv.Intermediates.SsKem); err != nil {
		return err
	}
	priv, err := ecdh.P384().NewPrivateKey(hv.Inputs.EcdhSecretKey)
	if err != nil {
		return err
	}
	if err := expectEqual("hybrid ecdhPublicKey", priv.PublicKey().Bytes(), hv.Inputs.EcdhPublicKey); err != nil {
		return err
	}
	ephemeral, err := ecdh.P384().NewPublicKey(hv.Output.EphemeralPublicKey)
	if err != nil {
		return err
	}
	ssEcdh, err := priv.ECDH(ephemeral)
	if err != nil {
		return err
	}
	if err := expectEqual("hybrid ssEcdh", ssEcdh, hv.Intermediates.SsEcdh); err != nil {
		return err
	}
	key, err := hybridKey(ssKem, ssEcdh, hv.Output.MlKemCiphertext, hv.Output.EphemeralPublicKey, hv.Inputs.EcdhPublicKey, hv.Inputs.Context)
	if err != nil {
		return err
	}
	if err := expectEqual("hybrid key", key, hv.Intermediates.Key); err != nil {
		return err
	}
	pt, err := hybridOpen(hv.Inputs.MlKemSeed, hv.Inputs.EcdhSecretKey, hv.Inputs.Context, hybridParts{
		hv.Output.MlKemCiphertext, hv.Output.EphemeralPublicKey, hv.Output.Iv, hv.Output.Ciphertext,
	})
	if err != nil {
		return err
	}
	if err := expectEqual("hybrid plaintext", pt, hv.Inputs.Plaintext); err != nil {
		return err
	}

	var pv struct {
		Info, PkRm, SkRm, Enc hexBytes
		Encryptions           []struct{ Pt, Aad, Ct hexBytes }
	}
	if err := readJSON(filepath.Join(dir, "hpke-mlkem1024-p384.json"), &pv); err != nil {
		return err
	}
	sk, err := hpkeKEM.NewPrivateKey(pv.SkRm)
	if err != nil {
		return err
	}
	if err := expectEqual("hpke pkRm", sk.PublicKey().Bytes(), pv.PkRm); err != nil {
		return err
	}
	first := pv.Encryptions[0]
	pt, err = hpkeOpen(pv.SkRm, pv.Info, first.Aad, append(bytes.Clone(pv.Enc), first.Ct...))
	if err != nil {
		return err
	}
	if err := expectEqual("hpke plaintext", pt, first.Pt); err != nil {
		return err
	}

	var ev struct {
		Inputs struct {
			SecretKey, PublicKey, Context, Plaintext hexBytes
		}
		Intermediates struct{ SsEcdh, Key hexBytes }
		Output        struct {
			EphemeralPublicKey, Iv, Ciphertext hexBytes
		}
	}
	if err := readJSON(filepath.Join(dir, "ecies-p384-v1.json"), &ev); err != nil {
		return err
	}
	epriv, err := ecdh.P384().NewPrivateKey(ev.Inputs.SecretKey)
	if err != nil {
		return err
	}
	if err := expectEqual("ecies-p384 publicKey", epriv.PublicKey().Bytes(), ev.Inputs.PublicKey); err != nil {
		return err
	}
	eph, err := ecdh.P384().NewPublicKey(ev.Output.EphemeralPublicKey)
	if err != nil {
		return err
	}
	ss, err := epriv.ECDH(eph)
	if err != nil {
		return err
	}
	if err := expectEqual("ecies-p384 ssEcdh", ss, ev.Intermediates.SsEcdh); err != nil {
		return err
	}
	ekey, err := eciesP384Key(ss, ev.Output.EphemeralPublicKey, ev.Inputs.PublicKey, ev.Inputs.Context)
	if err != nil {
		return err
	}
	if err := expectEqual("ecies-p384 key", ekey, ev.Intermediates.Key); err != nil {
		return err
	}
	pt, err = eciesP384Open(ev.Inputs.SecretKey, ev.Inputs.Context, eciesP384Parts{
		ev.Output.EphemeralPublicKey, ev.Output.Iv, ev.Output.Ciphertext,
	})
	if err != nil {
		return err
	}
	return expectEqual("ecies-p384 plaintext", pt, ev.Inputs.Plaintext)
}

type roundtripInput struct {
	Plaintext hexBytes `json:"plaintext"`
	Hybrid    struct {
		MlKemSeed      hexBytes `json:"mlKemSeed"`
		EcdhSecretKey  hexBytes `json:"ecdhSecretKey"`
		MlKemPublicKey hexBytes `json:"mlKemPublicKey"`
		EcdhPublicKey  hexBytes `json:"ecdhPublicKey"`
		Context        hexBytes `json:"context"`
		Serialized     hexBytes `json:"serialized"`
	} `json:"hybrid"`
	Hpke struct {
		SecretKey  hexBytes `json:"secretKey"`
		PublicKey  hexBytes `json:"publicKey"`
		Info       hexBytes `json:"info"`
		Aad        hexBytes `json:"aad"`
		Serialized hexBytes `json:"serialized"`
	} `json:"hpke"`
	EciesP384 struct {
		SecretKey  hexBytes `json:"secretKey"`
		PublicKey  hexBytes `json:"publicKey"`
		Context    hexBytes `json:"context"`
		Serialized hexBytes `json:"serialized"`
	} `json:"eciesP384"`
}

type roundtripOutput struct {
	Hybrid    hexBytes `json:"hybrid"`
	Hpke      hexBytes `json:"hpke"`
	EciesP384 hexBytes `json:"eciesP384"`
}

func roundtrip() error {
	var in roundtripInput
	if err := json.NewDecoder(os.Stdin).Decode(&in); err != nil {
		return err
	}
	h := in.Hybrid
	parts, err := hybridParse(h.Serialized)
	if err != nil {
		return err
	}
	pt, err := hybridOpen(h.MlKemSeed, h.EcdhSecretKey, h.Context, parts)
	if err != nil {
		return fmt.Errorf("hybrid open: %w", err)
	}
	if err := expectEqual("hybrid plaintext", pt, in.Plaintext); err != nil {
		return err
	}
	p := in.Hpke
	pt, err = hpkeOpen(p.SecretKey, p.Info, p.Aad, p.Serialized)
	if err != nil {
		return fmt.Errorf("hpke open: %w", err)
	}
	if err := expectEqual("hpke plaintext", pt, in.Plaintext); err != nil {
		return err
	}
	e := in.EciesP384
	eparts, err := eciesP384Parse(e.Serialized)
	if err != nil {
		return err
	}
	pt, err = eciesP384Open(e.SecretKey, e.Context, eparts)
	if err != nil {
		return fmt.Errorf("ecies-p384 open: %w", err)
	}
	if err := expectEqual("ecies-p384 plaintext", pt, in.Plaintext); err != nil {
		return err
	}

	var out roundtripOutput
	if out.Hybrid, err = hybridSeal(h.MlKemPublicKey, h.EcdhPublicKey, h.Context, in.Plaintext); err != nil {
		return err
	}
	if out.Hpke, err = hpkeSeal(p.PublicKey, p.Info, p.Aad, in.Plaintext); err != nil {
		return err
	}
	if out.EciesP384, err = eciesP384Seal(e.PublicKey, e.Context, in.Plaintext); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}

func main() {
	var err error
	switch {
	case len(os.Args) == 3 && os.Args[1] == "vectors":
		err = checkVectors(os.Args[2])
		if err == nil {
			fmt.Println("ok")
		}
	case len(os.Args) == 2 && os.Args[1] == "roundtrip":
		err = roundtrip()
	default:
		err = errors.New("usage: vectors <dir> | roundtrip < input.json")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
