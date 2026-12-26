package common

import (
	"bytes"
	"testing"
)

func TestBytesAddLittleEndian(t *testing.T) {
	tt := [][2][]byte{
		{{0, 0, 0}, {1, 0, 0}},
		{{255, 0, 0}, {0, 1, 0}},
		{{255, 255, 0}, {0, 0, 1}},
		{{255, 255, 255}, {0, 0, 0}},
		{{255, 255, 55}, {0, 0, 56}},
		{{255, 23, 56}, {0, 24, 56}},
		{{22, 24, 56}, {23, 24, 56}},
	}
	for i, test := range tt {
		BytesIncLittleEndian(test[0])
		if !bytes.Equal(test[0], test[1]) {
			t.Fatal(i, test[0], "!=", test[1])
		}
	}
}
