package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
)

func randomBytes(size int) ([]byte, error) {
	out := make([]byte, size)
	_, err := io.ReadFull(rand.Reader, out)
	return out, err
}

func randomUint32() (uint32, error) {
	b, err := randomBytes(4)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(b), nil
}

func pkcs7Pad(data []byte, blockSize int) []byte {
	pad := blockSize - len(data)%blockSize
	out := make([]byte, len(data)+pad)
	copy(out, data)
	for i := len(data); i < len(out); i++ {
		out[i] = byte(pad)
	}
	return out
}

func pkcs7Unpad(data []byte, blockSize int) ([]byte, error) {
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, errors.New("invalid pkcs7 length")
	}
	pad := int(data[len(data)-1])
	if pad == 0 || pad > blockSize || pad > len(data) {
		return nil, errors.New("invalid pkcs7 padding")
	}
	for _, b := range data[len(data)-pad:] {
		if int(b) != pad {
			return nil, errors.New("invalid pkcs7 padding")
		}
	}
	return data[:len(data)-pad], nil
}

func aesCBCEncrypt(plain, key []byte) ([]byte, error) {
	if len(key) != aes.BlockSize {
		return nil, errors.New("invalid aes key size")
	}
	iv, err := randomBytes(aes.BlockSize)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	padded := pkcs7Pad(plain, aes.BlockSize)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(padded, padded)
	out := make([]byte, 0, len(iv)+len(padded))
	out = append(out, iv...)
	out = append(out, padded...)
	return out, nil
}

func aesCBCDecrypt(frame, key []byte) ([]byte, error) {
	if len(key) != aes.BlockSize {
		return nil, errors.New("invalid aes key size")
	}
	if len(frame) < aes.BlockSize*2 || (len(frame)-aes.BlockSize)%aes.BlockSize != 0 {
		return nil, errors.New("invalid aes frame size")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	iv := frame[:aes.BlockSize]
	ciphertext := append([]byte(nil), frame[aes.BlockSize:]...)
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(ciphertext, ciphertext)
	return pkcs7Unpad(ciphertext, aes.BlockSize)
}

func decryptEmbeddedProfile(encrypted, key []byte) ([]byte, error) {
	return aesCBCDecrypt(encrypted, key)
}

func rsaEncryptBytes(input []byte, modulusDecimal string, exponentDecimal string, outputSize int) ([]byte, error) {
	modulus, ok := new(big.Int).SetString(modulusDecimal, 10)
	if !ok {
		return nil, errors.New("invalid rsa modulus")
	}
	exponent, ok := new(big.Int).SetString(exponentDecimal, 10)
	if !ok {
		return nil, errors.New("invalid rsa exponent")
	}
	base := new(big.Int).SetBytes(input)
	result := new(big.Int).Exp(base, exponent, modulus)
	raw := result.Bytes()
	out := make([]byte, outputSize)
	if len(raw) > outputSize {
		copy(out, raw[len(raw)-outputSize:])
	} else {
		copy(out[outputSize-len(raw):], raw)
	}
	return out, nil
}

func buildSessionEnvelope(plain, aesKey []byte, rsaN, rsaE string) ([]byte, error) {
	encrypted, err := aesCBCEncrypt(plain, aesKey)
	if err != nil {
		return nil, err
	}
	rsaBlock, err := rsaEncryptBytes(aesKey, rsaN, rsaE, 512)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, 5+len(encrypted)+len(rsaBlock))
	out = append(out, 'O', 'M', 1, byte(len(rsaBlock)>>8), byte(len(rsaBlock)))
	out = append(out, encrypted[:aes.BlockSize]...)
	out = append(out, rsaBlock...)
	out = append(out, encrypted[aes.BlockSize:]...)
	return out, nil
}
