package botgit

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ---------- pack files (read only) ----------

type packIndex struct {
	path string // .idx
	ids  []oid
	offs []int64
}

func (r *Repo) packIndexes() ([]*packIndex, error) {
	files, _ := filepath.Glob(r.gitPath("objects", "pack", "*.idx"))
	var out []*packIndex
	for _, f := range files {
		pi, err := readPackIndex(f)
		if err != nil {
			return nil, fmt.Errorf("pack index unreadable: %v", err)
		}
		out = append(out, pi)
	}
	return out, nil
}

func readPackIndex(f string) (*packIndex, error) {
	b, err := os.ReadFile(f)
	if err != nil {
		return nil, err
	}
	pi := &packIndex{path: f}
	if len(b) > 8 && bytes.Equal(b[:4], []byte{0xff, 't', 'O', 'c'}) {
		ver := binary.BigEndian.Uint32(b[4:8])
		if ver != 2 {
			return nil, errors.New("unsupported pack index version")
		}
		fan := b[8 : 8+256*4]
		n := int(binary.BigEndian.Uint32(fan[255*4:]))
		p := 8 + 256*4
		if len(b) < p+n*20+n*4+n*4 {
			return nil, errors.New("truncated pack index")
		}
		names := b[p : p+n*20]
		p += n * 20
		p += n * 4 // crc
		off32 := b[p : p+n*4]
		p += n * 4
		var big []int64
		for i := 0; i < n; i++ {
			o := int64(binary.BigEndian.Uint32(off32[i*4:]))
			if o&(1<<31) != 0 {
				big = append(big, 0) // placeholder, filled below
			}
			pi.offs = append(pi.offs, o)
			var id oid
			copy(id[:], names[i*20:])
			pi.ids = append(pi.ids, id)
		}
		// 64-bit offsets
		idx64 := 0
		rest := b[p:]
		for i := range pi.offs {
			if pi.offs[i]&(1<<31) != 0 {
				j := int(pi.offs[i] &^ (1 << 31))
				if (j+1)*8 > len(rest) {
					return nil, errors.New("truncated pack index")
				}
				pi.offs[i] = int64(binary.BigEndian.Uint64(rest[j*8:]))
				idx64++
			}
		}
		return pi, nil
	}
	// version 1
	if len(b) < 256*4 {
		return nil, errors.New("truncated pack index")
	}
	n := int(binary.BigEndian.Uint32(b[255*4:]))
	p := 256 * 4
	for i := 0; i < n; i++ {
		if len(b) < p+24 {
			return nil, errors.New("truncated pack index")
		}
		pi.offs = append(pi.offs, int64(binary.BigEndian.Uint32(b[p:])))
		var id oid
		copy(id[:], b[p+4:p+24])
		pi.ids = append(pi.ids, id)
		p += 24
	}
	return pi, nil
}

func (pi *packIndex) find(o oid) (int64, bool) {
	i := sort.Search(len(pi.ids), func(i int) bool { return bytes.Compare(pi.ids[i][:], o[:]) >= 0 })
	if i < len(pi.ids) && pi.ids[i] == o {
		return pi.offs[i], true
	}
	return 0, false
}

func (r *Repo) readPacked(o oid) (object, error) {
	pis, err := r.packIndexes()
	if err != nil {
		return object{}, err
	}
	for _, pi := range pis {
		if off, ok := pi.find(o); ok {
			packPath := strings.TrimSuffix(pi.path, ".idx") + ".pack"
			f, err := os.Open(packPath)
			if err != nil {
				return object{}, err
			}
			obj, err := readPackObjectAt(f, off, func(base oid) (object, error) { return r.readObject(base) }, func(off int64) (object, error) {
				return readPackObjectAt(f, off, func(base oid) (object, error) { return r.readObject(base) }, nil)
			})
			f.Close()
			return obj, err
		}
	}
	return object{}, fmt.Errorf("object %s not found", o.short())
}

type readerAt struct {
	f   *os.File
	pos int64
}

func (r *readerAt) Read(p []byte) (int, error) {
	n, err := r.f.ReadAt(p, r.pos)
	r.pos += int64(n)
	return n, err
}

func readPackObjectAt(f *os.File, off int64, byID func(oid) (object, error), byOff func(int64) (object, error)) (object, error) {
	ra := &readerAt{f: f, pos: off}
	var b [1]byte
	if _, err := io.ReadFull(ra, b[:]); err != nil {
		return object{}, err
	}
	typ := (b[0] >> 4) & 7
	size := int64(b[0] & 15)
	shift := 4
	for b[0]&0x80 != 0 {
		if _, err := io.ReadFull(ra, b[:]); err != nil {
			return object{}, err
		}
		size |= int64(b[0]&0x7f) << shift
		shift += 7
	}
	var baseOfs int64
	var baseID oid
	switch typ {
	case 6: // OFS_DELTA
		if _, err := io.ReadFull(ra, b[:]); err != nil {
			return object{}, err
		}
		c := int64(b[0] & 0x7f)
		for b[0]&0x80 != 0 {
			if _, err := io.ReadFull(ra, b[:]); err != nil {
				return object{}, err
			}
			c = ((c + 1) << 7) | int64(b[0]&0x7f)
		}
		baseOfs = off - c
	case 7: // REF_DELTA
		if _, err := io.ReadFull(ra, baseID[:]); err != nil {
			return object{}, err
		}
	}
	zr, err := zlib.NewReader(ra)
	if err != nil {
		return object{}, err
	}
	data, err := io.ReadAll(zr)
	zr.Close()
	if err != nil {
		return object{}, err
	}
	names := map[byte]string{1: "commit", 2: "tree", 3: "blob", 4: "tag"}
	if n, ok := names[typ]; ok {
		return object{n, data}, nil
	}
	var base object
	switch typ {
	case 6:
		if byOff == nil {
			// nested ofs delta: resolve directly
			base, err = readPackObjectAt(f, baseOfs, byID, nil)
		} else {
			base, err = byOff(baseOfs)
		}
	case 7:
		base, err = byID(baseID)
	default:
		return object{}, errors.New("unknown pack object type")
	}
	if err != nil {
		return object{}, err
	}
	out, err := applyDelta(base.data, data)
	if err != nil {
		return object{}, err
	}
	return object{base.typ, out}, nil
}

func deltaSize(d []byte, p *int) int64 {
	var size int64
	var shift uint
	for {
		c := d[*p]
		*p++
		size |= int64(c&0x7f) << shift
		shift += 7
		if c&0x80 == 0 {
			return size
		}
	}
}

func applyDelta(base, d []byte) ([]byte, error) {
	p := 0
	src := deltaSize(d, &p)
	if src != int64(len(base)) {
		return nil, errors.New("delta base size mismatch")
	}
	dst := deltaSize(d, &p)
	out := make([]byte, 0, dst)
	for p < len(d) {
		c := d[p]
		p++
		if c&0x80 != 0 {
			var off, size int64
			for i := 0; i < 4; i++ {
				if c&(1<<i) != 0 {
					off |= int64(d[p]) << (8 * i)
					p++
				}
			}
			for i := 0; i < 3; i++ {
				if c&(0x10<<i) != 0 {
					size |= int64(d[p]) << (8 * i)
					p++
				}
			}
			if size == 0 {
				size = 0x10000
			}
			if off+size > int64(len(base)) {
				return nil, errors.New("delta copy out of range")
			}
			out = append(out, base[off:off+size]...)
		} else if c != 0 {
			n := int(c)
			if p+n > len(d) {
				return nil, errors.New("delta insert out of range")
			}
			out = append(out, d[p:p+n]...)
			p += n
		} else {
			return nil, errors.New("invalid delta opcode")
		}
	}
	return out, nil
}
