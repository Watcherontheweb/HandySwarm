// Package modelsrc fit hints: advice only, never an approval.
package modelsrc

import (
	"math"
	"reflect"

	"skeinworks/shim/internal/node/inventory"
)

// Verdicts a fit hint may carry.
const (
	VerdictFits    = "fits"
	VerdictOffload = "offload"
	VerdictNo      = "no"
)

const (
	// MiB is one mebibyte, the unit every memory figure in this file uses.
	MiB int64 = 1 << 20

	// ReserveBytes is the runtime overhead added on top of the file size.
	ReserveBytes int64 = 512 * MiB

	// overheadNum and overheadDen give the 1.2 factor as integer arithmetic
	// so no float ever reaches a verdict.
	overheadNum int64 = 20
	overheadDen int64 = 100
)

// FitHint is one machine's advice about one file. It is advice only: nothing
// here starts a download, loads a model or lifts a restriction.
type FitHint struct {
	Label   string
	Verdict string
}

// fileSizeFields are the names a modelsrc.File may carry its byte size under.
// The estimate reads whichever one the type actually exposes.
var fileSizeFields = []string{
	"Size", "SizeBytes", "Bytes", "Length", "LengthBytes",
	"TotalBytes", "FileBytes", "ContentBytes",
}

// gpuMemoryFields are the names an inventory record may carry the largest
// GPU memory under.
var gpuMemoryFields = []string{
	"GPUMemoryBytes", "GPUMemory", "GPUMemBytes", "GPUMem",
	"LargestGPUMemoryBytes", "LargestGPUMemory",
	"MaxGPUMemoryBytes", "MaxGPUMemory",
	"GPURamBytes", "GPURam", "VRAMBytes", "VRAM",
	"DeviceMemoryBytes", "DeviceMemory",
}

// systemMemoryFields are the names an inventory record may carry the system
// memory under.
var systemMemoryFields = []string{
	"SystemMemoryBytes", "SystemMemory", "SystemRamBytes", "SystemRam",
	"RAMBytes", "RamBytes", "MemoryBytes", "MemBytes", "Memory",
	"TotalMemoryBytes", "TotalMemory", "HostMemoryBytes", "HostMemory",
}

// normalizeName folds a Go field name down to letters and digits in upper
// case so GPUMemoryBytes, GpuMemoryBytes and gpu_memory_bytes all compare
// equal.
func normalizeName(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '_' || c == '-' || c == ' ' || c == '.' {
			continue
		}
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		out = append(out, c)
	}
	return string(out)
}

// asInt64 reads a whole-number field as int64. Anything else is not a memory
// figure this estimate can use.
func asInt64(v reflect.Value) (int64, bool) {
	switch v.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return v.Int(), true
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		u := v.Uint()
		if u > uint64(math.MaxInt64) {
			return 0, false
		}
		return int64(u), true
	}
	return 0, false
}

// lookupInt64 finds the first exported field of v whose name is one of names
// and returns it as int64. Embedded structs are searched too. A field that is
// absent, unexported or not a whole number counts as unknown.
func lookupInt64(v reflect.Value, names []string) (int64, bool) {
	want := make(map[string]struct{}, len(names))
	for _, n := range names {
		want[normalizeName(n)] = struct{}{}
	}
	return lookupInt64In(v, want)
}

func lookupInt64In(v reflect.Value, want map[string]struct{}) (int64, bool) {
	for v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return 0, false
		}
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return 0, false
	}
	t := v.Type()
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if f.PkgPath != "" {
			continue
		}
		if _, ok := want[normalizeName(f.Name)]; ok {
			if x, ok := asInt64(v.Field(i)); ok {
				return x, true
			}
		}
		if f.Anonymous {
			if x, ok := lookupInt64In(v.Field(i), want); ok {
				return x, true
			}
		}
	}
	return 0, false
}

// FileSizeBytes is the size of a file in bytes, or zero when the file does
// not carry one.
func FileSizeBytes(file File) int64 {
	n, ok := lookupInt64(reflect.ValueOf(file), fileSizeFields)
	if !ok || n <= 0 {
		return 0
	}
	return n
}

// NeededBytes is the memory a file is estimated to need: its size plus twenty
// percent plus the fixed runtime reserve. A file with no known size needs
// nothing we can estimate, so it reports zero.
func NeededBytes(file File) int64 {
	size := FileSizeBytes(file)
	if size <= 0 {
		return 0
	}
	return size + size*overheadNum/overheadDen + ReserveBytes
}

// MachineLabel names the machine a hint is about.
func MachineLabel(m inventory.Record) string { return m.Node }

// MachineMemory reads the two figures the fit estimate uses from an inventory
// record: the largest GPU memory and the system memory, both in bytes. A
// figure that is missing, not positive or not a whole number is unknown and
// stays zero.
func MachineMemory(m inventory.Record) (gpuBytes, systemBytes int64) {
	rv := reflect.ValueOf(m)
	if g, ok := lookupInt64(rv, gpuMemoryFields); ok && g > 0 {
		gpuBytes = g
	}
	if s, ok := lookupInt64(rv, systemMemoryFields); ok && s > 0 {
		systemBytes = s
	}
	return gpuBytes, systemBytes
}

// VerdictFor is the whole estimate: fits when the need is inside the largest
// GPU memory, offload when it also fits in that memory plus half of the
// system memory, and no otherwise. Unknown memory is always no.
func VerdictFor(file File, m inventory.Record) string {
	needed := NeededBytes(file)
	if needed <= 0 {
		return VerdictNo
	}
	gpuBytes, systemBytes := MachineMemory(m)
	if gpuBytes <= 0 {
		return VerdictNo
	}
	if needed <= gpuBytes {
		return VerdictFits
	}
	if systemBytes > 0 && needed-gpuBytes <= systemBytes/2 {
		return VerdictOffload
	}
	return VerdictNo
}

// Fit gives one hint per machine, in the order the machines were passed.
func Fit(file File, machines []inventory.Record) []FitHint {
	hints := make([]FitHint, 0, len(machines))
	for _, m := range machines {
		hints = append(hints, FitHint{Label: MachineLabel(m), Verdict: VerdictFor(file, m)})
	}
	return hints
}

// BestVerdict is the most favourable verdict any machine gives, or no when
// there is no machine or none of them can take the file.
func BestVerdict(file File, machines []inventory.Record) string {
	best := VerdictNo
	for _, m := range machines {
		switch VerdictFor(file, m) {
		case VerdictFits:
			return VerdictFits
		case VerdictOffload:
			best = VerdictOffload
		}
	}
	return best
}

// MayRun reports whether at least one machine can take the file, either on
// the GPU or offloaded into system memory.
func MayRun(file File, machines []inventory.Record) bool {
	v := BestVerdict(file, machines)
	return v == VerdictFits || v == VerdictOffload
}

// FilterFits drops every file that no machine can take. It keeps the order of
// the input and never invents a file.
func FilterFits(files []File, machines []inventory.Record) []File {
	kept := make([]File, 0, len(files))
	for _, f := range files {
		if MayRun(f, machines) {
			kept = append(kept, f)
		}
	}
	return kept
}
