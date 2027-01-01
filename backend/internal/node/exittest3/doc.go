// Package exittest3 holds the Gate 3 exit-list tests of plan 4.10, 12 and 13:
// the checks that say Gate 3 is done, run against the real node packages
// rather than against a mock.
//
// There is no production code here. Everything in this package is a test or a
// shared fixture for tests, built on internal/node/netsim, which gives every
// node its own skewable clock and drives delivery by checkpoint sequence
// number. No test in this package sleeps, starts a timer or reads the wall
// clock (plan R1 to R5).
//
// A test whose slice has not landed yet is committed as a skipped test that
// names the slice id in the reason, so the exit list is complete on paper and
// turns green slice by slice. helpers_test.go belongs to G3-04; a later slice
// that needs another helper puts it in a test file the slice owns and never
// edits helpers_test.go (gate3-shared CONTRACTS 12).
//
// Every fixture here uses synthetic data only: ids like owner-1, coowner-1 and
// adult-1, node ids like node-a, node-b and node-c, and addresses in
// 192.0.2.0/24 where an address is unavoidable. No seed, word, token, code,
// key or plaintext body is written to a file, a log or an error string.
package exittest3
