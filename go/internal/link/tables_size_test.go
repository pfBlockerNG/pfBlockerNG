package link

import "testing"

// A list's size is a plain decimal byte count, as AskTables writes it: any other spelling of a number is refused.
func TestAListSizeIsAPlainByteCount(t *testing.T) {
	for _, size := range []string{"+10", "010", " 10", "10 ", "0x0a"} {
		if _, err := ReadList(listOf(t, "192.0.2.1\n", true), size); err == nil {
			t.Errorf("ReadList with size %q = nil; want it refused", size)
		}
	}
}
