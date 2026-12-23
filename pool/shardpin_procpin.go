// SPDX-License-Identifier: AGPL-3.0-only

//go:build !noprocpin

package pool

import _ "unsafe"

// The per-P L1 shard used to be selected through a sync.Pool of shard-index
// tokens; that token Get/Put (each with its own runtime.procPin) was about
// half of the GetBuffer+PutBuffer CPU time. This variant asks the runtime for
// the current P directly and indexes the shard array with it.
//
// runtime.procPin is an internal runtime detail, but the runtime carries a
// `//go:linkname procPin` annotation (it is "widely used" this way, and the
// stdlib sync.Pool does the same). Build with `-tags noprocpin` to fall back
// to the token-pool selection (shardpin_token.go) if a Go upgrade ever rejects
// the reference.

//go:linkname runtime_procPin runtime.procPin
func runtime_procPin() int

//go:linkname runtime_procUnpin runtime.procUnpin
func runtime_procUnpin()

// shardPinIndex returns the L1 shard index for the current P.
func shardPinIndex() uint8 {
	pid := runtime_procPin()
	runtime_procUnpin()
	return uint8(pid) & l1ShardMask
}
