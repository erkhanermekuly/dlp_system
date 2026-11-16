package core

import (
	"bytes"
	"image"
	"image/color"
	"image/draw"
	"image/jpeg"
)

// Drawn pictures of a made-up desktop for the demo fixture ("dlp-server seed-demo"): the screen recordings of the
// demo are made of them, so nothing in the demo comes from a real computer.

// DemoWidth and DemoHeight are the size of a demo picture.
const DemoWidth, DemoHeight = 1280, 720

// Letters of the DEMO mark, 5 by 7 dots.
var demoLetters = [][7]uint8{
	{0b11110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b11110},
	{0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b11111},
	{0b10001, 0b11011, 0b10101, 0b10101, 0b10001, 0b10001, 0b10001},
	{0b01110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110},
}

// DemoPicture draws a made-up desktop: a document, a table or a browser page, a little different at every step.
func DemoPicture(part, step int) []byte {
	canvas := image.NewRGBA(image.Rect(0, 0, DemoWidth, DemoHeight))
	fill := func(x0, y0, x1, y1 int, r, g, b uint8) {
		draw.Draw(canvas, image.Rect(x0, y0, x1, y1), &image.Uniform{C: color.RGBA{r, g, b, 255}}, image.Point{}, draw.Src)
	}
	fill(0, 0, DemoWidth, DemoHeight, 24, 42, 74)
	fill(0, DemoHeight-40, DemoWidth, DemoHeight, 16, 24, 40)
	for i := 0; i < 6; i++ {
		fill(12+i*44, DemoHeight-34, 40+i*44, DemoHeight-6, 60, 80, 120)
	}
	x, y := 90+part*46, 40+part*16
	fill(x, y, x+1000, y+600, 250, 250, 250)
	switch part % 4 {
	case 0: // a document: the text grows as it is typed
		fill(x, y, x+1000, y+36, 43, 87, 154)
		fill(x, y+36, x+1000, y+84, 235, 238, 244)
		for i, lines := 0, 3+step/2; i < lines && i < 21; i++ {
			width := 480 + (i*137)%280
			if i == lines-1 {
				width = 90 + (step%2)*210
			}
			fill(x+130, y+112+i*22, x+130+width, y+122+i*22, 72, 72, 72)
		}
	case 1: // a table with a selection that moves
		fill(x, y, x+1000, y+36, 33, 115, 70)
		for column := 0; column <= 9; column++ {
			fill(x+column*110, y+60, x+column*110+1, y+600, 205, 205, 205)
		}
		for row := 0; row <= 22; row++ {
			fill(x, y+60+row*24, x+1000, y+61+row*24, 205, 205, 205)
			for column := 0; row < 22 && column < 9; column++ {
				if (row*7+column*3)%4 != 0 {
					fill(x+column*110+10, y+68+row*24, x+column*110+40+(row*13+column*29)%55, y+76+row*24, 96, 96, 96)
				}
			}
		}
		column, row := step%9, step%22
		fill(x+column*110, y+60+row*24, x+column*110+110, y+62+row*24, 33, 115, 70)
		fill(x+column*110, y+82+row*24, x+column*110+110, y+84+row*24, 33, 115, 70)
	case 2: // a browser: files being uploaded to a cloud disk
		fill(x, y, x+1000, y+36, 70, 70, 78)
		fill(x+90, y+44, x+860, y+70, 228, 230, 234)
		fill(x, y+80, x+200, y+600, 240, 242, 246)
		for i := 0; i < 6; i++ {
			fill(x+20, y+104+i*34, x+160, y+116+i*34, 150, 156, 168)
		}
		for i, files := 0, 1+step%8; i < files; i++ {
			fill(x+230, y+110+i*52, x+960, y+150+i*52, 232, 240, 252)
			fill(x+244, y+124+i*52, x+268, y+138+i*52, 52, 120, 220)
			fill(x+284, y+126+i*52, x+500+(i*61)%160, y+136+i*52, 80, 80, 80)
		}
	default: // a console window of an administrator: lines of commands and their output grow
		fill(x, y, x+1000, y+36, 30, 30, 36)
		fill(x, y+36, x+1000, y+600, 1, 36, 86)
		for i, lines := 0, 2+step%22; i < lines; i++ {
			width := 140 + (i*97)%620
			r, g, b := uint8(220), uint8(220), uint8(220)
			if i%4 == 0 { // the prompt and the command typed after it
				r, g, b = 250, 230, 120
				width = 260 + (i*41)%300
			}
			fill(x+16, y+52+i*24, x+16+width, y+62+i*24, r, g, b)
		}
	}
	// The pointer and the DEMO mark.
	px, py := x+200+(step*53)%700, y+120+(step*31)%420
	fill(px, py, px+10, py+16, 20, 20, 20)
	for letter, rows := range demoLetters {
		for row, bits := range rows {
			for column := 0; column < 5; column++ {
				if bits&(1<<(4-column)) != 0 {
					left, top := DemoWidth-190+letter*44+column*7, 14+row*7
					fill(left, top, left+6, top+6, 255, 196, 0)
				}
			}
		}
	}
	var out bytes.Buffer
	_ = jpeg.Encode(&out, canvas, &jpeg.Options{Quality: 60})
	return out.Bytes()
}
