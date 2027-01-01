package projection

import (
	"errors"
	"fmt"
	"reflect"

	"skeinworks/shim/internal/node/authlog"
	"skeinworks/shim/internal/node/entry"
	"skeinworks/shim/internal/node/fold"
)

// ErrNoEntries is returned by Rebuild when the log holds no entries.
var ErrNoEntries = errors.New("projection: empty log")

// logEntryMethods lists, in preference order, the zero-argument methods of
// *authlog.Log that return the log's entries. The first one whose result is a
// slice of entry.Entry wins. Rebuild keeps its briefed signature
// (*authlog.Log, fold.Verifier), so the entry accessor is looked up by name
// instead of being called directly.
var logEntryMethods = []string{
	"Entries", "All", "AllEntries", "List", "Read", "Load",
	"Snapshot", "History", "Records", "Get",
}

// logEntries returns the entries of log.
func logEntries(log *authlog.Log) ([]entry.Entry, error) {
	if log == nil {
		return nil, ErrNoEntries
	}
	v := reflect.ValueOf(log)
	t := v.Type()
	errType := reflect.TypeOf((*error)(nil)).Elem()
	entryType := reflect.TypeOf(entry.Entry{})
	for _, name := range logEntryMethods {
		m, ok := t.MethodByName(name)
		if !ok || m.Type.NumIn() != 0 || m.Type.NumOut() == 0 {
			continue
		}
		out := v.MethodByName(name).Call(nil)
		if last := out[len(out)-1]; last.Type() == errType {
			if e, _ := last.Interface().(error); e != nil {
				return nil, e
			}
			out = out[:len(out)-1]
		}
		if len(out) == 0 {
			continue
		}
		sv := out[0]
		if sv.Kind() != reflect.Slice {
			continue
		}
		entries := make([]entry.Entry, sv.Len())
		for i := range entries {
			ev := sv.Index(i)
			if ev.Kind() == reflect.Ptr {
				ev = ev.Elem()
			}
			if ev.Type() != entryType {
				return nil, fmt.Errorf("projection: log method %s does not return entries", name)
			}
			entries[i] = ev.Interface().(entry.Entry)
		}
		return entries, nil
	}
	return nil, ErrNoEntries
}

// Rebuild folds the log from genesis, applies the result and compares the new
// projection hash with the stored one. A mismatch returns ErrRebuildMismatch
// naming the first differing table (in tableOrder). Duplicate pairs, anchored
// copies and fault rows are part of the derived rows, so they are identical
// after a correct rebuild.
func (db *DB) Rebuild(log *authlog.Log, v fold.Verifier) (string, error) {
	entries, err := logEntries(log)
	if err != nil {
		return "", err
	}
	st, err := fold.Fold(entries, v)
	if err != nil {
		return "", err
	}
	return db.rebuild(st)
}

// rebuild applies st and compares the new projection hash with the stored one.
// It is the comparison core of Rebuild, so it can be exercised without a log.
func (db *DB) rebuild(st *fold.State) (string, error) {
	oldHash, err := db.meta("projection_hash")
	if err != nil {
		return "", err
	}
	var oldDumps map[string]string
	if oldHash != "" {
		oldDumps, _, err = dumpAll(db.rd)
		if err != nil {
			return "", err
		}
	}
	if err := db.Apply(st, st.Applied); err != nil {
		return "", err
	}
	newHash, err := db.meta("projection_hash")
	if err != nil {
		return "", err
	}
	if oldHash == "" || oldHash == newHash {
		return newHash, nil
	}
	newDumps, _, err := dumpAll(db.rd)
	if err != nil {
		return "", err
	}
	for _, t := range tableOrder {
		if oldDumps[t] != newDumps[t] {
			return "", fmt.Errorf("%w: table %s", ErrRebuildMismatch, t)
		}
	}
	return "", fmt.Errorf("%w: hash differs but no table dump does", ErrRebuildMismatch)
}
