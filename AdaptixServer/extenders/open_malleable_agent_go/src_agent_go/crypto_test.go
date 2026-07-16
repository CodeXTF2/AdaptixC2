package main

import (
	"bytes"
	"testing"
)

func TestAESCBCEncryptDecrypt(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 16)
	plain := []byte("adaptix open malleable go port")
	encrypted, err := aesCBCEncrypt(plain, key)
	if err != nil {
		t.Fatal(err)
	}
	decrypted, err := aesCBCDecrypt(encrypted, key)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decrypted, plain) {
		t.Fatalf("decrypt mismatch: got %q want %q", decrypted, plain)
	}
}

func TestRSAEncryptBytesPadsToOutputSize(t *testing.T) {
	out, err := rsaEncryptBytes([]byte{5}, "3233", "17", 8)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 8 {
		t.Fatalf("output length = %d", len(out))
	}
}
