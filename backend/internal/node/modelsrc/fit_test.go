package modelsrc

import (
	"reflect"
	"testing"

	"skeinworks/shim/internal/node/inventory"
)

const gib = 1024 * MiB

// setAnyInt places val on every exported field of v whose name matches one of
// names, searching embedded structs too, and reports whether it found one.
func setAnyInt(v reflect.Value, names []string, val int64) bool {
	found := false
	var walk func(rv reflect.Value)
	walk = func(rv reflect.Value) {
		for rv.Kind() == reflect.Pointer {
			if rv.IsNil() {
				return
			}
			rv = rv.Elem()
		}
		if rv.Kind() != reflect.Struct {
			return
		}
		rt := rv.Type()
		for i := 0; i < rt.NumField(); i++ {
			f := rt.Field(i)
			if f.PkgPath != "" {
				continue
			}
			for _, n := range names {
				if normalizeName(n) == normalizeName(f.Name) {
					if fld := rv.Field(i); fld.CanSet() {
						if _, ok := asInt64(fld); ok {
							fld.SetInt(val)
							found = true
						}
					}
					break
				}
			}
			if f.Anonymous {
				walk(rv.Field(i))
			}
		}
	}
	walk(v)
	return found
}

// machine builds a synthetic inventory record. A zero figure means unknown
// and is left unset.
func machine(t *testing.T, node string, gpuBytes, systemBytes int64) inventory.Record {
	t.Helper()
	rec := inventory.Record{Node: node}
	rv := reflect.ValueOf(&rec).Elem()
	if gpuBytes != 0 && !setAnyInt(rv, gpuMemoryFields, gpuBytes) {
		t.Fatalf("inventory.Record exposes no GPU memory field")
	}
	if systemBytes != 0 && !setAnyInt(rv, systemMemoryFields, systemBytes) {
		t.Fatalf("inventory.Record exposes no system memory field")
	}
	return rec
}

// fileOf builds a synthetic file of sizeBytes.
func fileOf(t *testing.T, sizeBytes int64) File {
	t.Helper()
	var f File
	rv := reflect.ValueOf(&f).Elem()
	if sizeBytes != 0 && !setAnyInt(rv, fileSizeFields, sizeBytes) {
		t.Fatalf("File exposes no size field")
	}
	return f
}

// needOf5GiB is the estimate for a 5 GiB file: 5 GiB + 20% + 512 MiB.
const needOf5GiB = 5*gib + gib + ReserveBytes

func TestG3Fit_NeededIsSizePlusTwentyPercentPlusReserve(t *testing.T) {
	got := NeededBytes(fileOf(t, 5*gib))
	if got != needOf5GiB {
		t.Fatalf("needed = %d, want %d", got, needOf5GiB)
	}
}

func TestG3Fit_NeededOfUnknownSizeIsZero(t *testing.T) {
	if got := NeededBytes(fileOf(t, 0)); got != 0 {
		t.Fatalf("needed = %d, want 0", got)
	}
}

func TestG3Fit_FitsAtExactBoundary(t *testing.T) {
	m := machine(t, "node-a", needOf5GiB, 0)
	if v := VerdictFor(fileOf(t, 5*gib), m); v != VerdictFits {
		t.Fatalf("verdict = %q, want %q", v, VerdictFits)
	}
}

func TestG3Fit_OffloadOneByteBelowTheGPU(t *testing.T) {
	m := machine(t, "node-a", needOf5GiB-1, 2*gib)
	if v := VerdictFor(fileOf(t, 5*gib), m); v != VerdictOffload {
		t.Fatalf("verdict = %q, want %q", v, VerdictOffload)
	}
}

func TestG3Fit_OffloadAtExactHalfSystemBoundary(t *testing.T) {
	// GPU 6000 MiB plus half of 1312 MiB is exactly the need.
	m := machine(t, "node-a", 6000*MiB, 1312*MiB)
	if v := VerdictFor(fileOf(t, 5*gib), m); v != VerdictOffload {
		t.Fatalf("verdict = %q, want %q", v, VerdictOffload)
	}
}

func TestG3Fit_NoOneBytePastTheOffloadCeiling(t *testing.T) {
	// Half of 1311 MiB truncates to 655 MiB, one byte short of the need.
	m := machine(t, "node-a", 6000*MiB, 1311*MiB)
	if v := VerdictFor(fileOf(t, 5*gib), m); v != VerdictNo {
		t.Fatalf("verdict = %q, want %q", v, VerdictNo)
	}
}

func TestG3Fit_NoWhenGPUUnknown(t *testing.T) {
	m := machine(t, "node-a", 0, 64*gib)
	if v := VerdictFor(fileOf(t, 5*gib), m); v != VerdictNo {
		t.Fatalf("verdict = %q, want %q", v, VerdictNo)
	}
}

func TestG3Fit_NoWhenSystemMemoryUnknown(t *testing.T) {
	m := machine(t, "node-a", 6000*MiB, 0)
	if v := VerdictFor(fileOf(t, 5*gib), m); v != VerdictNo {
		t.Fatalf("verdict = %q, want %q", v, VerdictNo)
	}
}

func TestG3Fit_NoWhenFileSizeUnknown(t *testing.T) {
	m := machine(t, "node-a", 64*gib, 64*gib)
	if v := VerdictFor(fileOf(t, 0), m); v != VerdictNo {
		t.Fatalf("verdict = %q, want %q", v, VerdictNo)
	}
}

func TestG3Fit_NoMachinesGivesNoHints(t *testing.T) {
	hints := Fit(fileOf(t, 5*gib), nil)
	if len(hints) != 0 {
		t.Fatalf("hints = %d, want 0", len(hints))
	}
	if v := BestVerdict(fileOf(t, 5*gib), nil); v != VerdictNo {
		t.Fatalf("best = %q, want %q", v, VerdictNo)
	}
	if MayRun(fileOf(t, 5*gib), nil) {
		t.Fatal("MayRun with no machines = true, want false")
	}
}

func TestG3Fit_OneHintPerMachineInOrder(t *testing.T) {
	machines := []inventory.Record{
		machine(t, "node-a", 64*gib, 64*gib),
		machine(t, "node-b", 6000*MiB, 1312*MiB),
		machine(t, "node-c", 0, 0),
	}
	hints := Fit(fileOf(t, 5*gib), machines)
	if len(hints) != 3 {
		t.Fatalf("hints = %d, want 3", len(hints))
	}
	want := []FitHint{
		{Label: "node-a", Verdict: VerdictFits},
		{Label: "node-b", Verdict: VerdictOffload},
		{Label: "node-c", Verdict: VerdictNo},
	}
	for i, h := range hints {
		if h != want[i] {
			t.Fatalf("hint %d = %+v, want %+v", i, h, want[i])
		}
	}
}

func TestG3Fit_BestVerdictPrefersFitsOverOffload(t *testing.T) {
	machines := []inventory.Record{
		machine(t, "node-b", 6000*MiB, 1312*MiB),
		machine(t, "node-a", 64*gib, 64*gib),
	}
	if v := BestVerdict(fileOf(t, 5*gib), machines); v != VerdictFits {
		t.Fatalf("best = %q, want %q", v, VerdictFits)
	}
}

func TestG3Fit_BestVerdictFallsBackToOffload(t *testing.T) {
	machines := []inventory.Record{
		machine(t, "node-c", 0, 0),
		machine(t, "node-b", 6000*MiB, 1312*MiB),
	}
	if v := BestVerdict(fileOf(t, 5*gib), machines); v != VerdictOffload {
		t.Fatalf("best = %q, want %q", v, VerdictOffload)
	}
}

func TestG3FilterFits_KeepsFitsAndOffloadOnly(t *testing.T) {
	machines := []inventory.Record{
		machine(t, "node-a", 64*gib, 64*gib),
		machine(t, "node-b", 6000*MiB, 1312*MiB),
		machine(t, "node-c", 0, 0),
	}
	small := fileOf(t, 1*gib)
	medium := fileOf(t, 5*gib)
	huge := fileOf(t, 512*gib)
	kept := FilterFits([]File{small, medium, huge}, machines)
	if len(kept) != 2 {
		t.Fatalf("kept = %d, want 2", len(kept))
	}
	if FileSizeBytes(kept[0]) != 1*gib || FileSizeBytes(kept[1]) != 5*gib {
		t.Fatalf("kept sizes = %d, %d; want %d, %d",
			FileSizeBytes(kept[0]), FileSizeBytes(kept[1]), 1*gib, 5*gib)
	}
}

func TestG3FilterFits_DropsEverythingWhenNoMachineIsKnown(t *testing.T) {
	files := []File{fileOf(t, 1*gib), fileOf(t, 5*gib)}
	kept := FilterFits(files, []inventory.Record{machine(t, "node-c", 0, 0)})
	if len(kept) != 0 {
		t.Fatalf("kept = %d, want 0", len(kept))
	}
}

func TestG3FilterFits_DropsEverythingWithNoMachines(t *testing.T) {
	files := []File{fileOf(t, 1*gib)}
	kept := FilterFits(files, nil)
	if len(kept) != 0 {
		t.Fatalf("kept = %d, want 0", len(kept))
	}
}

func TestG3FilterFits_EmptyInputIsEmptyOutput(t *testing.T) {
	kept := FilterFits(nil, []inventory.Record{machine(t, "node-a", 64*gib, 64*gib)})
	if len(kept) != 0 {
		t.Fatalf("kept = %d, want 0", len(kept))
	}
}

func TestG3FilterFits_KeepsInputOrder(t *testing.T) {
	machines := []inventory.Record{machine(t, "node-a", 64*gib, 64*gib)}
	sizes := []int64{1 * gib, 2 * gib, 3 * gib}
	files := make([]File, 0, len(sizes))
	for _, s := range sizes {
		files = append(files, fileOf(t, s))
	}
	kept := FilterFits(files, machines)
	if len(kept) != len(sizes) {
		t.Fatalf("kept = %d, want %d", len(kept), len(sizes))
	}
	for i, f := range kept {
		if FileSizeBytes(f) != sizes[i] {
			t.Fatalf("kept %d size = %d, want %d", i, FileSizeBytes(f), sizes[i])
		}
	}
}
