package tray

import (
	"encoding/binary"
	"math"
)

const iconSize = 32

type rgba struct {
	r, g, b, a uint8
}

func clampIconSize(size int) int {
	if size <= 0 {
		return iconSize
	}
	if size < 16 {
		return 16
	}
	if size > 64 {
		return 64
	}
	return size
}

// GenerateShieldICO renders a crisp 32x32 anti-aliased Windows .ico binary for the given tray state.
// Encoded as a standard ICO container with a 32-bit BGRA DIB image + AND mask (100% pure Go).
func GenerateShieldICO(state IconState) []byte {
	return GenerateShieldICOSized(state, iconSize)
}

// GenerateShieldICOSized renders a HiDPI-aware anti-aliased Windows .ico binary at size x size pixels (MG-114).
func GenerateShieldICOSized(state IconState, size int) []byte {
	size = clampIconSize(size)
	dib := GenerateShieldDIBSized(state, size)

	// ICONDIR (6 bytes) + ICONDIRENTRY (16 bytes) + DIB payload
	const headerLen = 6 + 16
	out := make([]byte, headerLen+len(dib))

	// ICONDIR
	binary.LittleEndian.PutUint16(out[0:2], 0) // reserved
	binary.LittleEndian.PutUint16(out[2:4], 1) // type = 1 (icon)
	binary.LittleEndian.PutUint16(out[4:6], 1) // count = 1 image

	// ICONDIRENTRY
	out[6] = byte(size)                                         // width (0 represents 256)
	out[7] = byte(size)                                         // height
	out[8] = 0                                                  // color palette count
	out[9] = 0                                                  // reserved
	binary.LittleEndian.PutUint16(out[10:12], 1)                // color planes
	binary.LittleEndian.PutUint16(out[12:14], 32)               // bits per pixel
	binary.LittleEndian.PutUint32(out[14:18], uint32(len(dib))) // payload size
	binary.LittleEndian.PutUint32(out[18:22], headerLen)        // payload offset

	copy(out[headerLen:], dib)
	return out
}

// GenerateShieldDIB builds the 32x32 32-bit BGRA BITMAPINFOHEADER + XOR pixels + AND mask
// accepted directly by Win32 CreateIconFromResourceEx.
func GenerateShieldDIB(state IconState) []byte {
	return GenerateShieldDIBSized(state, iconSize)
}

// GenerateShieldDIBSized builds a size x size 32-bit BGRA DIB for HiDPI system tray rendering (MG-114).
func GenerateShieldDIBSized(state IconState, size int) []byte {
	size = clampIconSize(size)
	pixels := renderShieldPixels(state, size)

	const bmpHeaderSize = 40
	xorSize := size * size * 4
	andRowBytes := ((size + 31) / 32) * 4
	andSize := andRowBytes * size

	buf := make([]byte, bmpHeaderSize+xorSize+andSize)

	// BITMAPINFOHEADER
	binary.LittleEndian.PutUint32(buf[0:4], bmpHeaderSize)
	binary.LittleEndian.PutUint32(buf[4:8], uint32(size))
	binary.LittleEndian.PutUint32(buf[8:12], uint32(size*2)) // height * 2 (XOR + AND)
	binary.LittleEndian.PutUint16(buf[12:14], 1)             // planes
	binary.LittleEndian.PutUint16(buf[14:16], 32)            // bpp
	binary.LittleEndian.PutUint32(buf[16:20], 0)             // BI_RGB
	binary.LittleEndian.PutUint32(buf[20:24], uint32(xorSize+andSize))

	// Write XOR bitmap bottom-up in BGRA order.
	xorOff := bmpHeaderSize
	for y := 0; y < size; y++ {
		srcY := size - 1 - y
		for x := 0; x < size; x++ {
			c := pixels[srcY*size+x]
			p := xorOff + (y*size+x)*4
			buf[p+0] = c.b
			buf[p+1] = c.g
			buf[p+2] = c.r
			buf[p+3] = c.a
		}
	}

	// Write 1bpp AND mask bottom-up (1 = transparent pixel, 0 = opaque).
	andOff := bmpHeaderSize + xorSize
	for y := 0; y < size; y++ {
		srcY := size - 1 - y
		for x := 0; x < size; x++ {
			c := pixels[srcY*size+x]
			if c.a < 16 {
				byteIdx := andOff + y*andRowBytes + (x / 8)
				bit := uint(7 - (x % 8))
				buf[byteIdx] |= 1 << bit
			}
		}
	}

	return buf
}

func renderShieldPixels(state IconState, size int) []rgba {
	var fillCol, borderCol, glyphCol rgba
	switch state {
	case StateAttention:
		fillCol = rgba{0x24, 0x1d, 0x12, 0xff}
		borderCol = rgba{0xe8, 0xa2, 0x3b, 0xff} // #e8a23b amber
		glyphCol = rgba{0xf5, 0xc3, 0x6c, 0xff}
	case StateAlert:
		fillCol = rgba{0x26, 0x14, 0x16, 0xff}
		borderCol = rgba{0xe5, 0x48, 0x4d, 0xff} // #e5484d crimson
		glyphCol = rgba{0xf6, 0x8b, 0x8f, 0xff}
	default: // StateCalm
		fillCol = rgba{0x18, 0x1a, 0x1d, 0xff}
		borderCol = rgba{0x4c, 0xc3, 0x8a, 0xff} // #4cc38a muted emerald
		glyphCol = rgba{0xed, 0xed, 0xed, 0xff}
	}

	px := make([]rgba, size*size)
	half := float64(size) / 2.0
	scale := half * 0.875 // matches 14.0 when size==32

	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			nx := (float64(x) + 0.5 - half) / scale
			ny := (float64(y) + 0.5 - half) / scale

			sd := shieldSDF(nx, ny)
			if sd > 0.08 {
				continue
			}

			// Anti-aliased outer edge coverage.
			outerCov := clamp01((0.04 - sd) / 0.11)
			if outerCov <= 0 {
				continue
			}

			// Inner border thickness scaled cleanly to normalized coordinates.
			borderMix := clamp01((sd + 0.20) / 0.09)
			col := blendRGB(fillCol, borderCol, borderMix)

			glyphDist := 1.0
			switch state {
			case StateCalm:
				d1 := segmentDist(nx, ny, -0.36, 0.02, -0.08, 0.30)
				d2 := segmentDist(nx, ny, -0.08, 0.30, 0.40, -0.26)
				glyphDist = math.Min(d1, d2) - 0.105
			case StateAttention, StateAlert:
				bar := segmentDist(nx, ny, 0.0, -0.36, 0.0, 0.08) - 0.105
				dot := math.Hypot(nx, ny-0.36) - 0.115
				glyphDist = math.Min(bar, dot)
			}

			if glyphDist < 0.06 && sd < -0.14 {
				gMix := clamp01((0.04 - glyphDist) / 0.10)
				col = blendRGB(col, glyphCol, gMix)
			}

			col.a = uint8(math.Round(outerCov * 255.0))
			px[y*size+x] = col
		}
	}
	return px
}

// shieldSDF returns signed distance (< 0 inside shield, > 0 outside) in normalized [-1, 1] space.
func shieldSDF(x, y float64) float64 {
	ax := math.Abs(x)
	topEdge := -0.92 + 0.14*ax*ax
	dTop := topEdge - y

	var halfWidth float64
	if y <= -0.10 {
		halfWidth = 0.84
	} else {
		t := clamp01((y + 0.10) / 1.06)
		halfWidth = 0.84 * (1.0 - math.Pow(t, 1.55))
	}
	dSide := ax - halfWidth
	dBottom := y - 0.96

	return math.Max(dTop, math.Max(dSide, dBottom))
}

func segmentDist(px, py, ax, ay, bx, by float64) float64 {
	vx, vy := bx-ax, by-ay
	wx, wy := px-ax, py-ay
	l2 := vx*vx + vy*vy
	if l2 == 0 {
		return math.Hypot(px-ax, py-ay)
	}
	t := clamp01((wx*vx + wy*vy) / l2)
	projX := ax + t*vx
	projY := ay + t*vy
	return math.Hypot(px-projX, py-projY)
}

func blendRGB(a, b rgba, t float64) rgba {
	t = clamp01(t)
	return rgba{
		r: uint8(math.Round(float64(a.r)*(1-t) + float64(b.r)*t)),
		g: uint8(math.Round(float64(a.g)*(1-t) + float64(b.g)*t)),
		b: uint8(math.Round(float64(a.b)*(1-t) + float64(b.b)*t)),
		a: 255,
	}
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}
