package main

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestABI(t *testing.T) {
	w := Wire{Version: 1, Size: 504, Type: open, Time: 0x1234567890, Result: -13}
	w.Path[0] = 'x'
	var b bytes.Buffer
	if err := binary.Write(&b, binary.LittleEndian, w); err != nil {
		t.Fatal(err)
	}
	if b.Len() != 504 {
		t.Fatalf("ABI size %d", b.Len())
	}
	got, err := decode(b.Bytes())
	if err != nil || got != w {
		t.Fatalf("decode: %v %v", got, err)
	}
	for _, data := range [][]byte{b.Bytes()[:503], append(b.Bytes(), 0), make([]byte, 504)} {
		if _, err := decode(data); err == nil {
			t.Fatal("accepted invalid record")
		}
	}
}
