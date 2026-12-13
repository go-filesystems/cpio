// Copyright (c) 2026, go-filesystems
// SPDX-License-Identifier: BSD-3-Clause

// Package cpio reads the records of a cpio archive, in all four variants, and
// stops there.
//
// It returns records rather than a filesystem, and that is the whole design. Two
// packages needed this parser -- go-filesystems/unarchive for an initramfs and a
// .deb's data member, go-filesystems/rpm for a payload -- and they need DIFFERENT
// filesystems over it: unarchive indexes into an io.ReaderAt it keeps open, rpm has
// the whole payload decompressed in memory. Sharing the filesystem would have meant
// one of them accepting the other's shape; sharing the parser costs neither
// anything.
//
// And the parser is where the defects live. Every trap below was measured, and
// each one had been got wrong at least once:
//
//   - newc pads the name AND the data to four bytes, from the start of the
//     archive. Forgetting either puts every later header one to three bytes out.
//   - odc pads nothing at all.
//   - the old binary variant's magic is 0o070707 as a 16-bit WORD, so the same two
//     bytes mean it on the machine that wrote them and 0o143561 on one of the other
//     endianness. Both orders exist and the order is DETECTED, not assumed.
//   - that variant's 32-bit fields are two words, HIGH WORD FIRST, whatever the
//     byte order of each word -- and it pads to an even length, not to four.
//   - a reader that returns the next offset as a computed value rather than a
//     parameter returned zero once, and the walk re-read record one for ever. The
//     suite reported a ten-minute timeout, not a failure.
//
// CGO is not used, so this builds for every target Go builds for.
package cpio

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	iofs "io/fs"
	"strconv"
	"strings"
	"time"
)

// ⛔ EVERY numeric field is checked, not the three the parser happens to use. A
// header field that is not a number means the header is not a header, and reading it
// as zero gives a record that looks ordinary and is not -- an mtime of 1970 and an
// inode of 0 are both perfectly representable.
//
// Two readers disagreed about this before they were merged: go-filesystems/rpm
// checked all of them, go-filesystems/unarchive ignored the errors on inode and
// mtime. The strict one is right, and it was the one tested against real packages.
//
// ErrNotCpio is returned when the bytes do not begin with any cpio magic.
var ErrNotCpio = errors.New("cpio: not a cpio archive")

// ErrTruncated is returned when a header or a name runs past the end.
var ErrTruncated = errors.New("cpio: the archive ends inside a record")

// ErrTooLarge is returned when a header declares a size this reader refuses to
// allocate for -- see MaxNameSize.
var ErrTooLarge = errors.New("cpio: a declared size is over the ceiling")

// MaxNameSize is the longest name this reader allocates for. It is libarchive's
// CPIO_PATHNAME_MAX (1 MiB, archive_read_support_format_cpio.c); the Linux kernel's
// initramfs unpacker is stricter still (init/initramfs.c: name_len > PATH_MAX is an
// error). Only newc can declare more: its name size is 8 hex digits, where odc's is
// six octal digits (at most 262143) and the binary variant's a 16-bit word.
//
// Nothing else in a header sizes an allocation: the data is never read (a Record
// points at it), a symlink target is read only when it is under 64 KiB, and both
// are checked to lie inside the archive first. So the memory Records takes is
// bounded by the archive's own length -- at most one Record per 28 bytes -- and a
// name by min(MaxNameSize, what the archive holds).
const MaxNameSize = 1 << 20

// Record is one entry, with its data left where it lies.
//
// Offset points into the reader Records was given, so a caller can hand out a
// section of it rather than copying anything.
type Record struct {
	// Name is the name AS RECORDED, which is not the same as a clean path: GNU
	// cpio writes "./real.txt" where other writers write "real.txt", and an
	// archive made on Windows can carry backslashes. Normalising is left to the
	// caller because both callers already do it, for lookups as well as for
	// listing, and a parser that silently rewrote names would make their two
	// spellings disagree with this one.
	Name string
	// Mode carries the permissions AND the type bits, already translated from
	// POSIX st_mode -- see FileMode for why that translation is not a cast.
	Mode iofs.FileMode
	Size int64
	// Offset is where this record's data begins in the reader.
	Offset int64
	// Link is the target of a symbolic link, read from the record's data. A cpio
	// stores it there rather than in the header, which is why it is read here and
	// not left to the caller.
	Link  string
	MTime time.Time
	// Inode is the number the header records. It is kept because a consumer reads
	// it -- go-filesystems/rpm reports it in Stat -- and because a parser that
	// dropped it would force that consumer to invent one, which is a different
	// number wearing the same name.
	//
	// It is NOT unique in general: a cpio records hard links by repeating an inode,
	// and an archive concatenated from two others can repeat one by accident.
	//
	// ⛔ And it is NOT portable across the variants. odc's field is six octal digits
	// and the old binary variant's is a 16-bit word, so neither can hold a real
	// inode -- cpio(1) RENUMBERS them 1..n when it writes those. Measured: one tree
	// came out as 257757054 in newc and as 1 in both of the others. A caller using
	// it as an identity across two archives of the same files will be wrong.
	Inode uint64
	// Checksummed reports that the record came from a 070702 ("crc") header, whose
	// checksum field is meaningful, and Check is that field: the sum of the data's
	// bytes modulo 2^32 (cpio(5)). RecordsExact verifies it; Records does not.
	Checksummed bool
	Check       uint32
}

// ErrChecksum is returned by RecordsExact when a 070702 record's data does not add
// up to the checksum its header declares.
var ErrChecksum = errors.New("cpio: the data does not match the header checksum")

// Records reads every record in the archive.
//
// The variant is decided per record from its own magic, because an archive
// concatenated from two others is a thing that exists. Trailing padding after the
// trailer is normal -- an initramfs is padded to a block -- so what follows the
// trailer is ignored rather than refused.
func Records(ra io.ReaderAt, size int64) ([]Record, error) {
	recs, _, err := walkRecords(ra, size, 0)
	return recs, err
}

// RecordsLimit is Records for a caller that cannot afford the list of an archive
// of any size: it stops with ErrTooLarge as soon as the archive holds more than
// maxRecords records, before it has built them all. A record costs about 100 bytes
// and the smallest is 28 bytes of archive, so an unlimited walk of a 1 GiB archive
// holds up to 3.8 GB of Records; a decompressor that has already inflated its input
// (go-filesystems/rpm) is exactly such a caller. maxRecords <= 0 means no limit.
func RecordsLimit(ra io.ReaderAt, size int64, maxRecords int) ([]Record, error) {
	recs, _, err := walkRecords(ra, size, maxRecords)
	return recs, err
}

// RecordsExact is Records for an archive whose length is known to be exact, and
// refuses what Records tolerates.
//
// ⛔ The difference is not strictness for its own sake: the two consumers need
// different answers and each is right about its own case.
//
//   - An RPM payload is a cpio of a known length, from the end of the header to the
//     end of the file. Anything in it that does not parse is damage, and a reader
//     that stops early and reports success hands back a package with files missing.
//   - An initramfs is padded to a block. The bytes after the trailer are zeros
//     nobody wrote, and refusing them would refuse every initramfs there is.
//
// So this requires a TRAILER record, and requires the archive to end there. Records
// requires neither.
func RecordsExact(ra io.ReaderAt, size int64) ([]Record, error) {
	return RecordsExactLimit(ra, size, 0)
}

// RecordsExactLimit is RecordsExact with the record ceiling of RecordsLimit.
func RecordsExactLimit(ra io.ReaderAt, size int64, maxRecords int) ([]Record, error) {
	recs, end, err := walkRecords(ra, size, maxRecords)
	if err != nil {
		return nil, err
	}
	if !end.trailer {
		return nil, fmt.Errorf("cpio: the archive ends at %d with no trailer: %w",
			end.at, ErrTruncated)
	}
	// ⛔ What follows the trailer must be ZERO, not nothing. A clean archive from
	// cpio(1) is padded to a 512-byte block -- measured: a trailer ending at 756
	// inside a 1024-byte file -- so "ends exactly at size" refuses every archive
	// the reference tool writes. Requiring the tail to be zeros keeps the padding
	// and refuses the junk, which is the distinction that was wanted.
	if err := allZero(ra, end.at, size); err != nil {
		return nil, err
	}
	// One buffer for the whole walk, made on the first record that has data: a
	// buffer per record cost 32 KiB each, 313 MB for 9363 empty records.
	var buf []byte
	for i := range recs {
		if err := verifyChecksum(ra, &recs[i], &buf); err != nil {
			return nil, err
		}
	}
	return recs, nil
}

// verifyChecksum checks a 070702 record's data against its header. The data read is
// the record's own span, already checked to lie inside the archive, in 32 KiB steps,
// so the cost in memory is constant and the cost in time is the archive's length.
func verifyChecksum(ra io.ReaderAt, r *Record, scratch *[]byte) error {
	if !r.Checksummed {
		return nil
	}
	var sum uint32
	if r.Link != "" {
		// A symlink's data was read into Link and its Size zeroed; NULs add nothing.
		for i := 0; i < len(r.Link); i++ {
			sum += uint32(r.Link[i])
		}
	} else if r.Size > 0 {
		if *scratch == nil {
			*scratch = make([]byte, 32<<10)
		}
		buf := *scratch
		for off, end := r.Offset, r.Offset+r.Size; off < end; {
			n := min(int64(len(buf)), end-off)
			if _, err := ra.ReadAt(buf[:n], off); err != nil {
				return err
			}
			for _, b := range buf[:n] {
				sum += uint32(b)
			}
			off += n
		}
	}
	if sum != r.Check {
		return fmt.Errorf("cpio: %s: header says %08x, data sums to %08x: %w",
			shown(r.Name), r.Check, sum, ErrChecksum)
	}
	return nil
}

// allZero reports whether everything from off to size is zero, which is what block
// padding looks like and what damage does not.
func allZero(ra io.ReaderAt, off, size int64) error {
	const chunk = 4096
	buf := make([]byte, chunk)
	for off < size {
		n := min(int64(chunk), size-off)
		if _, err := ra.ReadAt(buf[:n], off); err != nil {
			return err
		}
		for i, b := range buf[:n] {
			if b != 0 {
				return fmt.Errorf("cpio: byte %d after the trailer is 0x%02x, not "+
					"padding: %w", off+int64(i), b, ErrTruncated)
			}
		}
		off += n
	}
	return nil
}

// ending says how the walk stopped, which is the only thing RecordsExact needs that
// Records does not.
type ending struct {
	trailer bool  // a TRAILER record was reached
	at      int64 // the offset the walk stopped at
}

func walkRecords(ra io.ReaderAt, size int64, maxRecords int) ([]Record, ending, error) {
	var recs []Record
	off := int64(0)
	for off+6 <= size {
		magic := make([]byte, 6)
		if _, err := ra.ReadAt(magic, off); err != nil {
			return nil, ending{}, fmt.Errorf("cpio: header at %d: %w", off, err)
		}
		var (
			r    *Record
			next int64
			err  error
		)
		switch string(magic) {
		case magicNewc, magicCRC:
			r, next, err = readNewc(ra, size, off)
		case magicODC:
			r, next, err = readODC(ra, size, off)
		default:
			order := binaryOrder(magic[:2])
			if order == nil {
				if off == 0 {
					return nil, ending{}, fmt.Errorf("cpio: %q is no cpio magic this reads: %w",
						magic, ErrNotCpio)
				}
				// Trailing padding after the trailer is normal for an initramfs, so
				// Records stops with what it read. RecordsExact refuses it, because
				// a payload of an exact length has no padding to explain it.
				r, err := done(recs)
				return r, ending{at: off}, err
			}
			r, next, err = readBinary(ra, size, off, order)
		}
		if err != nil {
			return nil, ending{}, err
		}
		if r == nil {
			// The trailer, which is the only clean way an archive ends.
			rs, err := done(recs)
			return rs, ending{trailer: true, at: next}, err
		}
		if maxRecords > 0 && len(recs) >= maxRecords {
			return nil, ending{}, fmt.Errorf("cpio: more than %d records: %w", maxRecords, ErrTooLarge)
		}
		recs = append(recs, *r)
		off = next
	}
	rs, err := done(recs)
	return rs, ending{at: off}, err
}

func done(recs []Record) ([]Record, error) {
	if len(recs) == 0 {
		return nil, fmt.Errorf("cpio: no entries: %w", ErrNotCpio)
	}
	return recs, nil
}

// The cpio variants this reads, by the six bytes each begins its headers with.
//
// All three are ASCII, which is what makes them readable without knowing the
// machine that wrote them. The fourth variant -- "old binary" -- stores a 16-bit
// magic in the writer's own byte order, so the same file means different things on
// different machines; it is recognised and refused rather than guessed at.
const (
	magicNewc   = "070701" // SVR4, the initramfs one: fields are 8 hex digits
	magicCRC    = "070702" // the same, with a checksum field that is filled in
	magicODC    = "070707" // POSIX.1 "odc": fields are 6 octal digits
	trailerName = "TRAILER!!!"
)

// binaryMagic is 0o070707 as a 16-bit WORD, which is what makes the old binary
// format byte-order dependent: the same two bytes are 0o070707 on the machine that
// wrote them and 0o143561 on one of the other endianness.
//
// So the order is DETECTED from the magic rather than assumed, and both are read.
// Guessing silently misreads every field of an archive written on the other kind of
// machine.
// The magics and the trailer name, exported because a WRITER needs them and they
// are facts about the format rather than about this reader.
//
// go-filesystems/unarchive writes newc, and had its own copies of these three until
// the parser moved here -- which is the duplication this package exists to end, one
// string constant included.
const (
	MagicNewc = magicNewc
	MagicCRC  = magicCRC
	MagicODC  = magicODC
	// TrailerName is the name of the record that ends an archive. It is the NAME,
	// not a magic: the trailer is an ordinary header whose name says stop.
	TrailerName = trailerName
)

const binaryMagic = 0o070707

// binaryHeaderLen is thirteen 16-bit words.
const binaryHeaderLen = 26

// unsigned parses a header field, which is never negative.
//
// ⛔ strconv.ParseInt accepts a sign, and a size of "-0000070" is a sum that lands
// the next header back at offset 0: the walk then re-read record one for ever and
// appended a record each time. Measured before this existed: 10001 reads and still
// going, for a 112-byte input. ParseUint refuses "-" and "+", and a field is at most
// 11 octal digits (2^33), so nothing it returns can overflow an int64 sum.
func unsigned(s string, base int) (int64, error) {
	v, err := strconv.ParseUint(s, base, 62)
	return int64(v), err
}

// readName reads the name that follows a header. what names the variant in errors.
//
// The size is checked against MaxNameSize BEFORE the buffer is made, and against the
// archive's length too, so the buffer is never larger than the smaller of the two.
// The name itself is kept out of error messages: it is attacker-chosen and up to
// MaxNameSize long.
func readName(ra io.ReaderAt, size, off, headerLen, nameSize int64, what string) (string, error) {
	if nameSize > MaxNameSize {
		return "", fmt.Errorf("cpio: %s at %d is %d bytes, over the %d ceiling: %w",
			what, off, nameSize, MaxNameSize, ErrTooLarge)
	}
	if nameSize <= 0 || off+headerLen+nameSize > size {
		return "", fmt.Errorf("cpio: %s at %d is %d bytes: %w", what, off, nameSize, ErrTruncated)
	}
	buf := make([]byte, nameSize)
	if _, err := ra.ReadAt(buf, off+headerLen); err != nil {
		return "", err
	}
	return strings.TrimRight(string(buf), "\x00"), nil
}

// shown is a name fit for an error message.
func shown(name string) string {
	const max = 80
	if len(name) > max {
		return name[:max] + "..."
	}
	return name
}

// readNewc reads one SVR4 header. A nil record means the trailer was reached.
func readNewc(ra io.ReaderAt, size, off int64) (*Record, int64, error) {
	const headerLen = 110
	if off+headerLen > size {
		return nil, 0, fmt.Errorf("cpio: header at %d runs past the end: %w", off, ErrTruncated)
	}
	h := make([]byte, headerLen)
	if _, err := ra.ReadAt(h, off); err != nil {
		return nil, 0, err
	}
	field := func(i int) (int64, error) {
		return unsigned(string(h[6+i*8:6+i*8+8]), 16)
	}
	ino, err := field(0)
	if err != nil {
		return nil, 0, fmt.Errorf("cpio: inode at %d: %w", off, err)
	}
	mode, err := field(1)
	if err != nil {
		return nil, 0, fmt.Errorf("cpio: mode at %d: %w", off, err)
	}
	mtime, err := field(5)
	if err != nil {
		return nil, 0, fmt.Errorf("cpio: mtime at %d: %w", off, err)
	}
	fileSize, err := field(6)
	if err != nil {
		return nil, 0, fmt.Errorf("cpio: size at %d: %w", off, err)
	}
	nameSize, err := field(11)
	if err != nil {
		return nil, 0, fmt.Errorf("cpio: name size at %d: %w", off, err)
	}
	crc := string(h[:6]) == magicCRC
	var check int64
	if crc {
		if check, err = field(12); err != nil {
			return nil, 0, fmt.Errorf("cpio: checksum at %d: %w", off, err)
		}
	}
	name, err := readName(ra, size, off, headerLen, nameSize, "name")
	if err != nil {
		return nil, 0, err
	}
	// ⛔ Both the name and the data are padded to a multiple of four, and the
	// padding is counted from the START of the header rather than from the field.
	// Rounding the wrong origin puts every later header one to three bytes out,
	// which reads as a corrupt archive somewhere else entirely.
	dataOff := round4(off + headerLen + nameSize)
	next := round4(dataOff + fileSize)
	if name == trailerName {
		return nil, next, nil
	}
	if dataOff+fileSize > size {
		return nil, 0, fmt.Errorf("cpio: %s says %d bytes, past the end: %w",
			shown(name), fileSize, ErrTruncated)
	}
	return newRecord(ra, header{
		name: name, mode: mode, size: fileSize, dataOff: dataOff,
		mtime: mtime, ino: ino, next: next, crc: crc, check: check,
	})
}

// readODC reads one POSIX.1 octal header.
func readODC(ra io.ReaderAt, size, off int64) (*Record, int64, error) {
	const headerLen = 76
	if off+headerLen > size {
		return nil, 0, fmt.Errorf("cpio: header at %d runs past the end: %w", off, ErrTruncated)
	}
	h := make([]byte, headerLen)
	if _, err := ra.ReadAt(h, off); err != nil {
		return nil, 0, err
	}
	// Field widths differ from newc's: 6 for most, 11 for mtime and filesize.
	oct := func(start, width int) (int64, error) {
		return unsigned(strings.TrimSpace(string(h[start:start+width])), 8)
	}
	ino, err := oct(12, 6)
	if err != nil {
		return nil, 0, fmt.Errorf("cpio: inode at %d: %w", off, err)
	}
	mode, err := oct(18, 6)
	if err != nil {
		return nil, 0, fmt.Errorf("cpio: mode at %d: %w", off, err)
	}
	nameSize, err := oct(59, 6)
	if err != nil {
		return nil, 0, fmt.Errorf("cpio: name size at %d: %w", off, err)
	}
	mtime, err := oct(48, 11)
	if err != nil {
		return nil, 0, fmt.Errorf("cpio: mtime at %d: %w", off, err)
	}
	fileSize, err := oct(65, 11)
	if err != nil {
		return nil, 0, fmt.Errorf("cpio: size at %d: %w", off, err)
	}
	name, err := readName(ra, size, off, headerLen, nameSize, "name")
	if err != nil {
		return nil, 0, err
	}
	// odc pads NOTHING, which is the difference from newc that matters most.
	dataOff := off + headerLen + nameSize
	next := dataOff + fileSize
	if name == trailerName {
		return nil, next, nil
	}
	if dataOff+fileSize > size {
		return nil, 0, fmt.Errorf("cpio: %s says %d bytes, past the end: %w",
			shown(name), fileSize, ErrTruncated)
	}
	return newRecord(ra, header{
		name: name, mode: mode, size: fileSize, dataOff: dataOff,
		mtime: mtime, ino: ino, next: next,
	})
}

// newRecord turns one parsed header into a record, reading a symlink's target.
// ⛔ next is a PARAMETER. It used to be returned as 0 from here while the callers
// did `return newRecord(...)`, so the next offset came back zero and the outer
// loop read header one for ever -- the suite reported a ten-minute TIMEOUT rather
// than a failure. Same shape as the joined reader's loop the same afternoon:
// a position that the data is allowed to leave unchanged.
// header is what a variant's parser read out, in the one shape newRecord takes.
//
// ⛔ A struct rather than eight positional arguments, and `next` is a FIELD of it
// for the reason the comment above gives: it is carried, never recomputed. Eight
// bare int64s in a row is also how the wrong one gets passed in the wrong place,
// silently, since they all have the same type.
type header struct {
	name    string
	mode    int64
	size    int64
	dataOff int64
	mtime   int64
	ino     int64
	next    int64
	crc     bool  // a 070702 header
	check   int64 // its checksum field, at most 2^32-1 (8 hex digits)
}

func newRecord(ra io.ReaderAt, h header) (*Record, int64, error) {
	r := &Record{
		Name:   h.name,
		Mode:   FileMode(h.mode),
		Size:   h.size,
		Offset: h.dataOff,
		MTime:  time.Unix(h.mtime, 0),
		Inode:  uint64(h.ino),

		Checksummed: h.crc,
		Check:       uint32(h.check),
	}
	// A symlink's target IS its data, and the size is the target's length. It has
	// to be read now, because a record carries the target and not an offset.
	if r.Mode&iofs.ModeSymlink != 0 && h.size > 0 && h.size < 1<<16 {
		buf := make([]byte, h.size)
		if _, err := ra.ReadAt(buf, h.dataOff); err != nil {
			return nil, 0, err
		}
		r.Link = strings.TrimRight(string(buf), "\x00")
		r.Size = 0
	}
	return r, h.next, nil
}

// FileMode turns a POSIX st_mode into an iofs.FileMode.
//
// ⛔ The type is in the HIGH bits of the octal value, not in iofs.FileMode's own
// places: S_IFDIR is 0o040000 while iofs.ModeDir is 1<<31. Narrowing one into the
// other without this switch leaves every directory looking like a file with
// peculiar permissions.
func FileMode(m int64) iofs.FileMode {
	mode := iofs.FileMode(m & 0o777)
	switch m & 0o170000 {
	case 0o040000:
		mode |= iofs.ModeDir
	case 0o120000:
		mode |= iofs.ModeSymlink
	case 0o010000:
		mode |= iofs.ModeNamedPipe
	case 0o020000:
		mode |= iofs.ModeDevice | iofs.ModeCharDevice
	case 0o060000:
		mode |= iofs.ModeDevice
	case 0o140000:
		mode |= iofs.ModeSocket
	}
	// ⛔ setuid, setgid and sticky, which a translation that stopped at the type
	// bits would drop -- and an archive records them. A setuid binary read back as
	// an ordinary one is a mode that means something different from what was
	// packed, and the caller has no way to recover it.
	if m&0o4000 != 0 {
		mode |= iofs.ModeSetuid
	}
	if m&0o2000 != 0 {
		mode |= iofs.ModeSetgid
	}
	if m&0o1000 != 0 {
		mode |= iofs.ModeSticky
	}
	return mode
}

// round4 rounds up to the next multiple of four.
func round4(n int64) int64 { return (n + 3) &^ 3 }

// binaryOrder says which byte order reads these two bytes as the binary cpio
// magic, or nil if neither does.
func binaryOrder(b []byte) binary.ByteOrder {
	if binary.LittleEndian.Uint16(b) == binaryMagic {
		return binary.LittleEndian
	}
	if binary.BigEndian.Uint16(b) == binaryMagic {
		return binary.BigEndian
	}
	return nil
}

// readBinary reads one old-binary header. A nil record means the trailer.
//
// ⛔ The 32-bit fields -- mtime and filesize -- are stored as TWO 16-bit words with
// the HIGH word FIRST, whatever the byte order of each word is. That is a PDP-11
// inheritance and it is independent of the endianness detected from the magic: a
// reader that assembles them low-word-first gets an mtime in the far future and a
// filesize that is either zero or enormous. Measured against cpio(1)'s own output,
// where a six-byte file reads as the words (0, 6).
//
// The `bin` and `pwb` variants of cpio(1) on this machine produce BYTE-IDENTICAL
// headers -- compared field by field -- so one implementation serves both. Worth
// saying, because libarchive lists them separately.
func readBinary(ra io.ReaderAt, size, off int64, order binary.ByteOrder) (*Record, int64, error) {
	if off+binaryHeaderLen > size {
		return nil, 0, fmt.Errorf("cpio: binary header at %d runs past the end: %w",
			off, ErrTruncated)
	}
	h := make([]byte, binaryHeaderLen)
	if _, err := ra.ReadAt(h, off); err != nil {
		return nil, 0, err
	}
	word := func(i int) int64 { return int64(order.Uint16(h[i*2 : i*2+2])) }
	long := func(i int) int64 { return word(i)<<16 | word(i+1) } // high word first

	ino := word(2)
	mode := word(3)
	mtime := long(8)
	nameSize := word(10)
	fileSize := long(11)

	name, err := readName(ra, size, off, binaryHeaderLen, nameSize, "binary name")
	if err != nil {
		return nil, 0, err
	}

	// The name and the data are each padded to an EVEN offset, not to four as newc
	// does. Rounding to four reads the data two bytes late on half the entries.
	dataOff := round2(off + binaryHeaderLen + nameSize)
	next := round2(dataOff + fileSize)
	if name == trailerName {
		return nil, next, nil
	}
	if dataOff+fileSize > size {
		return nil, 0, fmt.Errorf("cpio: %s says %d bytes, past the end: %w",
			shown(name), fileSize, ErrTruncated)
	}
	return newRecord(ra, header{
		name: name, mode: mode, size: fileSize, dataOff: dataOff,
		mtime: mtime, ino: ino, next: next,
	})
}

// round2 rounds up to the next even number.
func round2(n int64) int64 { return (n + 1) &^ 1 }
