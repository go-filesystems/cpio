// Copyright (c) 2026, go-filesystems
// SPDX-License-Identifier: BSD-3-Clause

package cpio

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
)

// The 2026-12-11 audit (functional-fs-archives-net.md, "cpio") listed the 070702
// checksum as never verified: the crc variant "is read as newc". The security
// audit listed the fuzz target as having no committed corpus.

// crcRecord is one 070702 record with the checksum field given as written.
func crcRecord(name, data, check string, mode string) []byte {
	f := []string{"00000001", mode, "00000000", "00000000", "00000001", "00000000",
		fmt.Sprintf("%08x", len(data)), "00000000", "00000000", "00000000", "00000000",
		fmt.Sprintf("%08x", len(name)+1), check}
	var b bytes.Buffer
	b.WriteString(magicCRC)
	for _, s := range f {
		b.WriteString(s)
	}
	b.WriteString(name + "\x00")
	for b.Len()%4 != 0 {
		b.WriteByte(0)
	}
	b.WriteString(data)
	for b.Len()%4 != 0 {
		b.WriteByte(0)
	}
	return b.Bytes()
}

func crcArchive(check, data string) []byte {
	return append(crcRecord("a", data, check, "000081a4"),
		crcRecord("TRAILER!!!", "", "00000000", "00000000")...)
}

func exact(b []byte) ([]Record, error) {
	return RecordsExact(bytes.NewReader(b), int64(len(b)))
}

// TestAWrongChecksumIsRefusedByRecordsExact is the finding: a 070702 record whose
// data does not sum to its header was accepted as if it were newc.
func TestAWrongChecksumIsRefusedByRecordsExact(t *testing.T) {
	if _, err := exact(crcArchive("00000127", "abc")); err == nil {
		t.Fatal("RecordsExact accepted data that does not add up to the checksum")
	}
}

func TestTheRefusalIsErrChecksumAndNamesBothSums(t *testing.T) {
	_, err := exact(crcArchive("00000127", "abc"))
	if !errors.Is(err, ErrChecksum) {
		t.Fatalf("err = %v, want ErrChecksum", err)
	}
	for _, want := range []string{"00000127", "00000126", "a:"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q does not mention %q", err, want)
		}
	}
}

func TestACorrectChecksumIsAcceptedAndKept(t *testing.T) {
	recs, err := exact(crcArchive("00000126", "abc")) // 97+98+99
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || !recs[0].Checksummed || recs[0].Check != 0x126 {
		t.Fatalf("records = %+v", recs)
	}
}

// Records is the tolerant entry point and does not read the data.
func TestRecordsDoesNotVerifyTheChecksum(t *testing.T) {
	b := crcArchive("00000127", "abc")
	if _, err := Records(bytes.NewReader(b), int64(len(b))); err != nil {
		t.Fatalf("Records: %v", err)
	}
}

func TestANewcRecordIsNeverChecksummed(t *testing.T) {
	b := read(t, "newc.cpio")
	recs, err := exact(b)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range recs {
		if r.Checksummed {
			t.Errorf("%s carries a checksum in 070701", r.Name)
		}
	}
}

// The sum is mod 2^32 and covers bytes as unsigned values.
func TestTheChecksumWrapsAndTreatsBytesAsUnsigned(t *testing.T) {
	if _, err := exact(crcArchive("000000ff", "\xff")); err != nil {
		t.Fatalf("0xff byte: %v", err)
	}
	if _, err := exact(crcArchive("00000000", "")); err != nil {
		t.Fatalf("empty file: %v", err)
	}
}

// A symlink's data is read into Link and Size zeroed; its checksum still counts.
func TestASymlinkChecksumCoversItsTarget(t *testing.T) {
	good := append(crcRecord("l", "abc", "00000126", "0000a1ff"),
		crcRecord("TRAILER!!!", "", "00000000", "00000000")...)
	recs, err := exact(good)
	if err != nil {
		t.Fatal(err)
	}
	if recs[0].Link != "abc" {
		t.Fatalf("link = %q", recs[0].Link)
	}
	bad := append(crcRecord("l", "abc", "00000001", "0000a1ff"),
		crcRecord("TRAILER!!!", "", "00000000", "00000000")...)
	if _, err := exact(bad); !errors.Is(err, ErrChecksum) {
		t.Fatalf("err = %v", err)
	}
}

func TestAChecksumFieldThatIsNotHexIsRefused(t *testing.T) {
	b := crcArchive("zzzzzzzz", "abc")
	for _, walk := range []func([]byte) error{
		func(b []byte) error { _, err := Records(bytes.NewReader(b), int64(len(b))); return err },
		func(b []byte) error { _, err := exact(b); return err },
	} {
		if err := walk(b); err == nil || !strings.Contains(err.Error(), "checksum at 0") {
			t.Fatalf("err = %v", err)
		}
	}
}

// A verification read failure is reported as itself, not as a bad checksum.
type failAfter struct {
	r    io.ReaderAt
	from int64
}

func (f failAfter) ReadAt(p []byte, off int64) (int, error) {
	if off >= f.from {
		return 0, io.ErrNoProgress
	}
	return f.r.ReadAt(p, off)
}

func TestAReadFailureWhileVerifyingIsReportedAsItself(t *testing.T) {
	b := crcArchive("00000126", "abc")
	// 112 header+name, data at 112; the trailer header is read first, so fail only
	// the data span.
	r := &Record{Name: "a", Offset: 112, Size: 3, Checksummed: true, Check: 0x126}
	var scratch []byte
	err := verifyChecksum(failAfter{bytes.NewReader(b), 112}, r, &scratch)
	if !errors.Is(err, io.ErrNoProgress) || errors.Is(err, ErrChecksum) {
		t.Fatalf("err = %v", err)
	}
	if err := verifyChecksum(nil, &Record{}, &scratch); err != nil {
		t.Fatalf("a record without a checksum must not be read: %v", err)
	}
}

// TestTheCorpusIsCommitted: the audit found FuzzRecords with no testdata/fuzz.
// Go replays those files in a plain `go test`, so they are a blocking regression
// lane; this fails if the directory is emptied.
func TestTheCorpusIsCommitted(t *testing.T) {
	ents, err := os.ReadDir(filepath.Join("testdata", "fuzz", "FuzzRecords"))
	if err != nil {
		t.Skipf("no corpus on this lane (a compiled test binary away from testdata): %v", err)
	}
	if len(ents) < 6 {
		t.Fatalf("%d corpus files, want at least 6", len(ents))
	}
}

// joined serves head, then zeros up to total, then tail, holding none of the zeros.
type joined struct {
	head, tail []byte
	total      int64
}

func (j joined) ReadAt(p []byte, off int64) (int, error) {
	if off >= j.total {
		return 0, io.EOF
	}
	n := min(int64(len(p)), j.total-off)
	clear(p[:n])
	copy(p[:n], j.head[min(off, int64(len(j.head))):])
	if ts := j.total - int64(len(j.tail)); off+n > ts {
		from := max(off, ts)
		copy(p[from-off:n], j.tail[from-ts:])
	}
	if n < int64(len(p)) {
		return int(n), io.EOF
	}
	return int(n), nil
}

// TestManyEmptyChecksummedRecordsShareOneBuffer: a buffer per record cost 32 KiB
// each, 313 MB for 9363 empty records. Empty records need no buffer at all.
func TestManyEmptyChecksummedRecordsShareOneBuffer(t *testing.T) {
	const n = 9363
	var arch []byte
	for i := 0; i < n; i++ {
		arch = append(arch, crcRecord("a", "", "00000000", "000081a4")...)
	}
	arch = append(arch, crcRecord("TRAILER!!!", "", "00000000", "00000000")...)
	var recs []Record
	var err error
	got := allocated(func() { recs, err = exact(arch) })
	if err != nil || len(recs) != n {
		t.Fatalf("got %d records, err %v", len(recs), err)
	}
	if got > 8<<20 {
		t.Fatalf("%d empty records allocated %d bytes", n, got)
	}
}

// TestManyOneByteChecksummedRecordsCostWhatRecordsCosts: the empty-record test
// above is satisfied by skipping empty records alone, so this one gives every
// record a data byte and makes the shared buffer itself the property: verifying
// must cost about what Records costs, not 32 KiB more per record.
func TestManyOneByteChecksummedRecordsCostWhatRecordsCosts(t *testing.T) {
	const n = 9000
	var arch []byte
	for i := 0; i < n; i++ {
		arch = append(arch, crcRecord("a", "x", "00000078", "000081a4")...)
	}
	arch = append(arch, crcRecord("TRAILER!!!", "", "00000000", "00000000")...)
	var recs []Record
	var err error
	plain := allocated(func() { recs, err = Records(bytes.NewReader(arch), int64(len(arch))) })
	if err != nil || len(recs) != n {
		t.Fatalf("Records: %d records, err %v", len(recs), err)
	}
	got := allocated(func() { recs, err = exact(arch) })
	if err != nil || len(recs) != n {
		t.Fatalf("RecordsExact: %d records, err %v", len(recs), err)
	}
	if got > plain+plain/10+64<<10 {
		t.Fatalf("RecordsExact allocated %d bytes, Records %d", got, plain)
	}
}

// TestVerifyingAHugeRecordIsRefusedInConstantMemory is the bomb: a record declaring
// 256 MiB of data with a wrong checksum is refused, and verifying it allocates a
// buffer, not the data. It runs under a SOFT runtime memory limit (the GC works
// harder near it but nothing is killed), so the allocation assertion below is what
// fails on a regression, not the limit. It is not run under `ulimit -v`: Go
// reserves a large virtual address space at start, so RLIMIT_AS makes the test
// binary fail to start on some platforms of the CI matrix (and macOS ignores it);
// the byte count measured by allocated() is the portable assertion.
func TestVerifyingAHugeRecordIsRefusedInConstantMemory(t *testing.T) {
	const dataLen = 256 << 20
	defer debug.SetMemoryLimit(debug.SetMemoryLimit(64 << 20))
	head := crcRecord("a", "", "00000001", "000081a4")
	// Rewrite the size field (7th field, 8 hex digits after the 6-byte magic).
	copy(head[6+6*8:], fmt.Sprintf("%08x", dataLen))
	trailer := crcRecord("TRAILER!!!", "", "00000000", "00000000")
	total := int64(len(head)) + dataLen + int64(len(trailer))
	src := joined{head: head, tail: trailer, total: total}

	var err error
	got := allocated(func() { _, err = RecordsExact(src, total) })
	if !errors.Is(err, ErrChecksum) {
		t.Fatalf("err = %v, want ErrChecksum", err)
	}
	if got > 4<<20 {
		t.Fatalf("verifying a %d-byte record allocated %d bytes", int64(dataLen), got)
	}
}
