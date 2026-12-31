package spoa

import (
	"bytes"
	"reflect"
	"testing"
)

// What HAProxy's agent protocol carries as arguments: whatever decodes also encodes, and decodes to the same again.
func FuzzKVList(f *testing.F) {
	for _, payload := range []string{
		"\x02ip\x06\xc0\x00\x02\x01", "\x02ip\x07\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01", "\x04name\x08\x03abc\x01b\x11",
		"\x01n\x00\x01b\x09\x02\x00\xff", "\x01i\x02\xff\xff\xff\xff\xff\xff\xff\xff\xff\x7f", "\x01s\x08\xf0\xff\xff\xff\xff\xff\xff\xff\xff\x01",
	} {
		f.Add([]byte(payload))
	}
	f.Add(EncodeVarint([]byte("\x01i\x02"), 1<<40|7)) // over an INT32
	f.Fuzz(func(t *testing.T, payload []byte) {
		if v, n, err := DecodeValue(payload); err == nil {
			if n < 1 || n > len(payload) {
				t.Fatalf("the value of %x ends at %d", payload, n)
			}
			if v.Type == DataTypeString && !bytes.HasSuffix(payload[:n], []byte(v.String)) || v.Type == DataTypeBinary && !bytes.HasSuffix(payload[:n], v.Bytes) {
				t.Fatalf("the value of %x reads as %+v", payload, v)
			}
		}
		kvs, err := DecodeKVList(payload)
		if err != nil {
			return
		}
		out, err := EncodeKVList(kvs)
		if err != nil {
			t.Fatalf("%x reads as %+v, which does not encode: %v", payload, kvs, err)
		}
		if again, err := DecodeKVList(out); err != nil || !reflect.DeepEqual(kvs, again) {
			t.Fatalf("%x reads as %+v, and once encoded as %+v (%v)", payload, kvs, again, err)
		}
	})
}
