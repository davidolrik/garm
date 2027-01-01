package web

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

var iconCache sync.Map // "size/rounded" -> PNG bytes

// iconPNG draws the Garm gate mark. Rounded icons get transparent corners for
// browser tabs. Home-screen icons stay square because the platform masks them.
func iconPNG(n int, rounded bool) []byte {
	key := strconv.Itoa(n) + "/" + strconv.FormatBool(rounded)
	if b, ok := iconCache.Load(key); ok {
		return b.([]byte)
	}
	const ss = 4 // supersampling per axis
	bg, fg := [3]float64{0x16, 0x1a, 0x1f}, [3]float64{0xe8, 0xa3, 0x3d}
	f := float64(n)
	cx, cy := f/2, f/2
	outer, inner, eye, rad := f*0.30, f*0.19, f*0.055, f*0.22
	img := image.NewNRGBA(image.Rect(0, 0, n, n))
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			var mark, cover float64
			for sy := 0; sy < ss; sy++ {
				for sx := 0; sx < ss; sx++ {
					px := float64(x) + (float64(sx)+0.5)/ss
					py := float64(y) + (float64(sy)+0.5)/ss
					if rounded {
						// Distance to the nearest corner circle centre, when inside a corner square.
						qx, qy := max(rad-px, px-(f-rad), 0), max(rad-py, py-(f-rad), 0)
						if qx*qx+qy*qy > rad*rad {
							continue
						}
					}
					cover++
					dx, dy := px-cx, py-cy
					d2 := dx*dx + dy*dy
					ey := py - f*0.60
					arch := py <= cy && d2 <= outer*outer && d2 >= inner*inner
					posts := py > cy && py <= f*0.80 && ((px >= cx-outer && px <= cx-inner) || (px >= cx+inner && px <= cx+outer))
					if arch || posts || dx*dx+ey*ey <= eye*eye {
						mark++
					}
				}
			}
			if cover == 0 {
				continue
			}
			t := mark / cover
			img.SetNRGBA(x, y, color.NRGBA{
				uint8(bg[0] + (fg[0]-bg[0])*t + 0.5),
				uint8(bg[1] + (fg[1]-bg[1])*t + 0.5),
				uint8(bg[2] + (fg[2]-bg[2])*t + 0.5),
				uint8(255*cover/(ss*ss) + 0.5),
			})
		}
	}
	var buf bytes.Buffer
	png.Encode(&buf, img)
	iconCache.Store(key, buf.Bytes())
	return buf.Bytes()
}

func serveIcon(w http.ResponseWriter, typ string, data []byte) {
	w.Header().Set("Content-Type", typ)
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.Write(data)
}

func (s *Server) icon(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(strings.TrimSuffix(r.PathValue("name"), ".png"))
	if n != 180 && n != 192 && n != 512 {
		http.NotFound(w, r)
		return
	}
	serveIcon(w, "image/png", iconPNG(n, false))
}

func (s *Server) appleIcon(w http.ResponseWriter, _ *http.Request) {
	serveIcon(w, "image/png", iconPNG(180, false))
}

// favicon wraps a 32px PNG in an ICO container for browsers that request /favicon.ico.
func (s *Server) favicon(w http.ResponseWriter, _ *http.Request) {
	data := iconPNG(32, true)
	var buf bytes.Buffer
	binary.Write(&buf, binary.LittleEndian, []uint16{0, 1, 1}) // reserved, type icon, one image
	buf.Write([]byte{32, 32, 0, 0})                            // width, height, palette, reserved
	binary.Write(&buf, binary.LittleEndian, []uint16{1, 32})   // planes, bits per pixel
	binary.Write(&buf, binary.LittleEndian, []uint32{uint32(len(data)), 22})
	buf.Write(data)
	serveIcon(w, "image/x-icon", buf.Bytes())
}
