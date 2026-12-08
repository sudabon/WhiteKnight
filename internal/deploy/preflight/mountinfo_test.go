package preflight

import (
	"strings"
	"testing"
)

const sampleMountInfo = `30 24 0:1 / / rw,relatime - overlay overlay rw
42 30 0:2 / /var/lib/whiteknight rw,nosuid,nodev,noexec - tmpfs tmpfs rw
43 42 8:1 /host/data /var/lib/whiteknight/nested rw,relatime shared:1 - ext4 /dev/sda1 rw,noexec
44 42 8:1 /host/data\040test /var/lib/whiteknight/with\040space rw,noexec - ext4 /dev/sda1 rw
45 42 8:1 / /var/lib/whiteknight/escape\134\011\012 rw,noexec - ext4 /dev/sda1 rw
`

func TestParseMountInfo(t *testing.T) {
	mounts, err := parseMountInfo(strings.NewReader(sampleMountInfo))
	if err != nil {
		t.Fatal(err)
	}
	if len(mounts) != 5 || mounts[3].path != "/var/lib/whiteknight/with space" ||
		mounts[4].path != "/var/lib/whiteknight/escape\\\t\n" {
		t.Fatalf("decoded mounts = %+v", mounts)
	}
	if _, err := parseMountInfo(strings.NewReader("invalid mount record\n")); err == nil {
		t.Fatal("invalid mountinfo accepted")
	}
}

func TestMountFor(t *testing.T) {
	mounts, err := parseMountInfo(strings.NewReader(sampleMountInfo))
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		path   string
		mount  string
		noexec bool
	}{
		{"/etc", "/", false},
		{"/var/lib/whiteknight", "/var/lib/whiteknight", true},
		{"/var/lib/whiteknight/sources", "/var/lib/whiteknight", true},
		{"/var/lib/whiteknight-other", "/", false},
		{"/var/lib/whiteknight/nested/blobs", "/var/lib/whiteknight/nested", false},
		{"/var/lib/whiteknight/with space/tmp", "/var/lib/whiteknight/with space", true},
	}
	for _, test := range tests {
		t.Run(test.path, func(t *testing.T) {
			got, ok := mountFor(mounts, test.path)
			if !ok || got.path != test.mount || got.noexec != test.noexec {
				t.Fatalf("mountFor(%q) = %+v, %t", test.path, got, ok)
			}
		})
	}
}
