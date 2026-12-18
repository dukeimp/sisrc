package proxyvpn

import "encoding/binary"

// 最小 BLAKE3 实现：仅支持单块输入（≤64 字节），用于 SS2022 的
// blake3(password) 与 blake3(key||salt) 派生。输入均 ≤64 字节，
// 因此不需要 BLAKE3 的分块树/多块压缩逻辑。
//
// 参考 BLAKE3 官方规范 https://github.com/BLAKE3-team/BLAKE3/blob/master/reference_impl/reference_impl.rs

var blake3IV = [8]uint32{
	0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
	0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
}

// blake3MessagePermutation 是 BLAKE3 的 16 字消息置换表。
var blake3Permutation = [16]int{
	2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8,
}

func blake3Sum(input []byte) [32]byte {
	var block [64]byte
	copy(block[:], input)
	blockLen := len(input)
	if blockLen > 64 {
		blockLen = 64
	}

	words := [16]uint32{
		blake3IV[0], blake3IV[1], blake3IV[2], blake3IV[3],
		blake3IV[4], blake3IV[5], blake3IV[6], blake3IV[7],
		blake3IV[0], blake3IV[1], blake3IV[2], blake3IV[3],
		0, 0, uint32(blockLen), 0,
	}
	// flags：CHUNK_START(1) | CHUNK_END(2) | ROOT(8) = 11
	words[15] = 1 | 2 | 8

	var m [16]uint32
	for i := 0; i < 16; i++ {
		m[i] = binary.LittleEndian.Uint32(block[i*4 : i*4+4])
	}

	state := blake3CompressGeneric(words, m, 7)

	// BLAKE3：压缩输出前 8 words 与后 8 words 异或得到 chaining value。
	var out [32]byte
	for i := 0; i < 8; i++ {
		binary.LittleEndian.PutUint32(out[i*4:], state[i]^state[i+8])
	}
	return out
}

func blake3CompressGeneric(input [16]uint32, msg [16]uint32, rounds int) [16]uint32 {
	state := input
	for r := 0; r < rounds; r++ {
		blake3Round(&state, msg)
		if r != rounds-1 {
			var permuted [16]uint32
			for i := 0; i < 16; i++ {
				permuted[i] = msg[blake3Permutation[i]]
			}
			msg = permuted
		}
	}
	return state
}

func blake3Round(s *[16]uint32, m [16]uint32) {
	// 列方向 G
	blake3G(s, 0, 4, 8, 12, m[0], m[1])
	blake3G(s, 1, 5, 9, 13, m[2], m[3])
	blake3G(s, 2, 6, 10, 14, m[4], m[5])
	blake3G(s, 3, 7, 11, 15, m[6], m[7])
	// 对角线方向 G
	blake3G(s, 0, 5, 10, 15, m[8], m[9])
	blake3G(s, 1, 6, 11, 12, m[10], m[11])
	blake3G(s, 2, 7, 8, 13, m[12], m[13])
	blake3G(s, 3, 4, 9, 14, m[14], m[15])
}

func blake3G(s *[16]uint32, a, b, c, d int, x, y uint32) {
	s[a] += s[b] + x
	s[d] = blake3Rotr(s[d]^s[a], 16)
	s[c] += s[d]
	s[b] = blake3Rotr(s[b]^s[c], 12)
	s[a] += s[b] + y
	s[d] = blake3Rotr(s[d]^s[a], 8)
	s[c] += s[d]
	s[b] = blake3Rotr(s[b]^s[c], 7)
}

func blake3Rotr(x uint32, n uint) uint32 {
	return (x >> n) | (x << (32 - n))
}
