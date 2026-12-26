package shadowsocks_2022

import (
	"lukechampine.com/blake3"
	"lukechampine.com/blake3/guts"
)

var (
	sessionSubkeyCV  [8]uint32
	identitySubkeyCV [8]uint32
)

func init() {
	sessionSubkeyCV = deriveContextCV(Shadowsocks2022ReusedInfo)
	identitySubkeyCV = deriveContextCV(Shadowsocks2022IdentityHeaderInfo)
}

func deriveContextCV(ctx string) [8]uint32 {
	var cv [8]uint32
	var buf [guts.ChunkSize]byte
	n := copy(buf[:], ctx)
	node := guts.CompressSlice(buf[:n], &guts.IV, 0, guts.FlagDeriveKeyContext)
	node.Flags |= guts.FlagRoot
	fullOut := guts.CompressNode(node)
	copy(cv[:], fullOut[:8])
	return cv
}

// deriveKeyFast derives a single-block BLAKE3 key directly into subKey without
// calling blake3.DeriveKey, keeping caller stack buffers from escaping.
func deriveKeyFast(subKey []byte, cv *[8]uint32, srcKey []byte) {
	node := guts.CompressSlice(srcKey, cv, 0, guts.FlagDeriveKeyMaterial)
	node.Flags |= guts.FlagRoot
	fullOut := guts.CompressNode(node)
	finalBytes := guts.WordsToBytes(fullOut)
	copy(subKey, finalBytes[:len(subKey)])
}

func DeriveKey(subKey []byte, ctx string, srcKey []byte) {
	// Fast single-block path: SS-2022 keys are 16..32 bytes and srcKey is
	// 32..64 bytes (well under guts.ChunkSize=1024 and 64-byte root output).
	if len(subKey) <= 64 && len(srcKey) <= guts.ChunkSize {
		var cv [8]uint32
		switch ctx {
		case Shadowsocks2022ReusedInfo:
			cv = sessionSubkeyCV
		case Shadowsocks2022IdentityHeaderInfo:
			cv = identitySubkeyCV
		default:
			if len(ctx) <= guts.ChunkSize {
				cv = deriveContextCV(ctx)
			} else {
				blake3.DeriveKey(subKey, ctx, srcKey)
				return
			}
		}
		deriveKeyFast(subKey, &cv, srcKey)
		return
	}
	blake3.DeriveKey(subKey, ctx, srcKey)
}
