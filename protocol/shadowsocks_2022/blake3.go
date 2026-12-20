package shadowsocks_2022

import (
	"sync"

	"lukechampine.com/blake3/guts"
)

var hasherPool = sync.Pool{
	New: func() any {
		return &Hasher{}
	},
}

func obtainHasher(key [8]uint32, flags uint32) *Hasher {
	h := hasherPool.Get().(*Hasher)
	h.key = key
	h.flags = flags
	h.counter = 0
	h.buflen = 0
	return h
}

func recycleHasher(h *Hasher) {
	hasherPool.Put(h)
}

type Hasher struct {
	key     [8]uint32
	flags   uint32
	stack   [64][8]uint32
	counter uint64
	buf     [guts.ChunkSize]byte
	buflen  int
}

func (h *Hasher) hasSubtreeAtHeight(i int) bool {
	return h.counter&(1<<i) != 0
}

func (h *Hasher) pushSubtree(cv [8]uint32, height int) {
	i := height
	for h.hasSubtreeAtHeight(i) {
		cv = guts.ChainingValue(guts.ParentNode(h.stack[i], cv, &h.key, h.flags))
		i++
	}
	h.stack[i] = cv
	h.counter += 1 << height
}

func (h *Hasher) rootNode() guts.Node {
	n := guts.CompressSlice(h.buf[:h.buflen], &h.key, h.counter, h.flags)
	for i := range 64 {
		if h.hasSubtreeAtHeight(i) {
			n = guts.ParentNode(h.stack[i], guts.ChainingValue(n), &h.key, h.flags)
		}
	}
	n.Flags |= guts.FlagRoot
	return n
}

func (h *Hasher) Write(p []byte) (int, error) {
	lenp := len(p)

	// 处理已有的 buffer
	if h.buflen > 0 {
		n := copy(h.buf[h.buflen:], p)
		h.buflen += n
		p = p[n:]
		if h.buflen == guts.ChunkSize && len(p) > 0 {
			n := guts.CompressSlice(h.buf[:], &h.key, h.counter, h.flags)
			h.pushSubtree(guts.ChainingValue(n), 0)
			h.buflen = 0
		}
	}

	// 处理完整的块 (Synchronous loop)
	for len(p) > guts.ChunkSize {
		n := guts.CompressSlice(p[:guts.ChunkSize], &h.key, h.counter, h.flags)
		h.pushSubtree(guts.ChainingValue(n), 0)
		p = p[guts.ChunkSize:]
	}

	// 缓存剩余字节
	if len(p) > 0 {
		h.buflen = copy(h.buf[:], p)
	}

	return lenp, nil
}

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
	if len(ctx) <= guts.ChunkSize {
		var buf [guts.ChunkSize]byte
		n := copy(buf[:], ctx)
		node := guts.CompressSlice(buf[:n], &guts.IV, 0, guts.FlagDeriveKeyContext)
		node.Flags |= guts.FlagRoot
		fullOut := guts.CompressNode(node)
		copy(cv[:], fullOut[:8])
		return cv
	}
	h := obtainHasher(guts.IV, guts.FlagDeriveKeyContext)
	h.Write([]byte(ctx))
	fullOut := guts.CompressNode(h.rootNode())
	copy(cv[:], fullOut[:8])
	recycleHasher(h)
	return cv
}

func DeriveKey(subKey []byte, ctx string, srcKey []byte) {
	// 1. 第一步：使用预计算的常量 Context CV（非常量时回退动态计算）
	var cv [8]uint32
	switch ctx {
	case Shadowsocks2022ReusedInfo:
		cv = sessionSubkeyCV
	case Shadowsocks2022IdentityHeaderInfo:
		cv = identitySubkeyCV
	default:
		cv = deriveContextCV(ctx)
	}

	// 2. 第二步：使用派生 CV 作为 Key 计算最终 SubKey
	// 单块快路径（SS-2022 psk+salt 通常为 32..64 字节，远小于 ChunkSize=1024）
	if len(srcKey) <= guts.ChunkSize {
		node := guts.CompressSlice(srcKey, &cv, 0, guts.FlagDeriveKeyMaterial)
		node.Flags |= guts.FlagRoot
		fullOut := guts.CompressNode(node)
		finalBytes := guts.WordsToBytes(fullOut)
		copy(subKey, finalBytes[:len(subKey)])
		return
	}

	h2 := obtainHasher(cv, guts.FlagDeriveKeyMaterial)
	h2.Write(srcKey)
	fullOut2 := guts.CompressNode(h2.rootNode())
	finalBytes := guts.WordsToBytes(fullOut2)
	copy(subKey, finalBytes[:len(subKey)])
	recycleHasher(h2)
}
