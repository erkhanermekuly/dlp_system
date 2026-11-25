package inspect

import (
	"bytes"
	"compress/zlib"
	"encoding/ascii85"
	"encoding/binary"
	"encoding/hex"
	"image"
	"image/gif"
	_ "image/jpeg" // the size of a JPEG picture inside a document
	"image/png"
	"io"
	"regexp"
	"strconv"

	_ "golang.org/x/image/bmp" // the size of a BMP picture inside a document
	"golang.org/x/image/ccitt"
	"golang.org/x/image/tiff"
	tifflzw "golang.org/x/image/tiff/lzw"
	_ "golang.org/x/image/webp" // the size of a WebP picture inside a document
)

// Every picture is looked at (decision of the owner of 25.11.2026: «скан, фото, фотографий все должен посмотреть
// агент»): a photo, a scan of several pages, a picture pasted into a document, a page of a scanned PDF however the
// scanner stored it. This file turns what a file holds into pictures the readers can take:
//
//   - a TIFF is given page by page (a scanner stores a document of several pages in one file) and a GIF as its first
//     frame, both as PNG: the Tesseract delivered with the agent reads neither;
//   - the pictures of a PDF are taken out of its streams: JPEG as it is, the others (Flate, LZW, fax compression,
//     run lengths) unpacked and given as PNG.
//
// A picture that cannot be turned into one the readers take, or that no reader could read, is not passed over in
// silence: the file is then «not inspected» for the reason «unread_picture», and a rule decides what becomes of it.

// The largest picture unpacked into memory, in samples (bytes before it is made grey), and the size above which a
// picture is halved before it is read: a page scanned at 600 dpi is 35 million points, more than a reader needs.
const (
	maxSamples   = 120 << 20
	largePicture = 12 << 20
)

// worthReading tells a picture that may carry text from a bullet, an icon, a line of a frame.
func worthReading(width, height int) bool {
	return width >= 40 && height >= 10 && width*height >= 3000
}

// pictureSize gives the size of a picture by its header; ok is false when the format is not one decoded here.
func pictureSize(data []byte) (width, height int, ok bool) {
	config, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return 0, 0, false
	}
	return config.Width, config.Height, true
}

// asPNG stores a grey picture for the readers. A very large one is halved first.
func asPNG(picture *image.Gray) []byte {
	for picture.Rect.Dx()*picture.Rect.Dy() > largePicture {
		picture = halved(picture)
	}
	var out bytes.Buffer
	encoder := png.Encoder{CompressionLevel: png.BestSpeed}
	if encoder.Encode(&out, picture) != nil {
		return nil
	}
	return out.Bytes()
}

func halved(picture *image.Gray) *image.Gray {
	width, height := picture.Rect.Dx()/2, picture.Rect.Dy()/2
	out := image.NewGray(image.Rect(0, 0, width, height))
	for y := 0; y < height; y++ {
		upper, lower := picture.Pix[2*y*picture.Stride:], picture.Pix[(2*y+1)*picture.Stride:]
		row := out.Pix[y*out.Stride:]
		for x := 0; x < width; x++ {
			row[x] = byte((int(upper[2*x]) + int(upper[2*x+1]) + int(lower[2*x]) + int(lower[2*x+1])) / 4)
		}
	}
	return out
}

func luma(red, green, blue int) byte { return byte((299*red + 587*green + 114*blue) / 1000) }

// toGray makes a decoded picture grey. The kinds the decoders of TIFF and GIF give are converted row by row; any
// other one point by point.
func toGray(picture image.Image) *image.Gray {
	bounds := picture.Bounds()
	width, height := bounds.Dx(), bounds.Dy()
	if width <= 0 || height <= 0 || width*height > maxSamples {
		return nil
	}
	out := image.NewGray(image.Rect(0, 0, width, height))
	switch source := picture.(type) {
	case *image.Gray:
		return source
	case *image.Paletted:
		shades := make([]byte, len(source.Palette))
		for i, colour := range source.Palette {
			red, green, blue, _ := colour.RGBA()
			shades[i] = luma(int(red>>8), int(green>>8), int(blue>>8))
		}
		for y := 0; y < height; y++ {
			from, to := source.Pix[y*source.Stride:], out.Pix[y*out.Stride:]
			for x := 0; x < width; x++ {
				if index := int(from[x]); index < len(shades) {
					to[x] = shades[index]
				}
			}
		}
	case *image.RGBA:
		grayRows(out, source.Pix, source.Stride, 4, 1)
	case *image.NRGBA:
		grayRows(out, source.Pix, source.Stride, 4, 1)
	case *image.RGBA64:
		grayRows(out, source.Pix, source.Stride, 8, 2)
	case *image.NRGBA64:
		grayRows(out, source.Pix, source.Stride, 8, 2)
	case *image.Gray16:
		for y := 0; y < height; y++ {
			from, to := source.Pix[y*source.Stride:], out.Pix[y*out.Stride:]
			for x := 0; x < width; x++ {
				to[x] = from[2*x]
			}
		}
	default:
		for y := 0; y < height; y++ {
			for x := 0; x < width; x++ {
				out.Set(x, y, picture.At(bounds.Min.X+x, bounds.Min.Y+y))
			}
		}
	}
	return out
}

// grayRows reads points of red, green, blue and one more value, each `wide` bytes (the high byte first).
func grayRows(out *image.Gray, pixels []byte, stride, point, wide int) {
	for y := 0; y < out.Rect.Dy(); y++ {
		from, to := pixels[y*stride:], out.Pix[y*out.Stride:]
		for x := 0; x < out.Rect.Dx(); x++ {
			to[x] = luma(int(from[x*point]), int(from[x*point+wide]), int(from[x*point+2*wide]))
		}
	}
}

// A page is one picture of a file, made ready for the readers when its turn comes: a scan of a hundred pages is
// never unpacked into memory at once. It gives nil for a picture that could not be made ready (it stays unread).
type page func() []byte

// as gives bytes that are ready as they are.
func as(data []byte) page { return func() []byte { return data } }

// pagesOf gives the pictures of one picture file as the readers take them: the pages of a TIFF and the first frame
// of a GIF as PNG, anything else as it is. A page that cannot be decoded here is given as the file itself (for a
// TIFF: a copy that begins with that page), for a reader that knows more formats — the one of Windows.
func pagesOf(data []byte) []page {
	switch {
	case bytes.HasPrefix(data, []byte("GIF8")):
		return []page{func() []byte {
			if frame, err := gif.Decode(bytes.NewReader(data)); err == nil {
				if gray := toGray(frame); gray != nil {
					if stored := asPNG(gray); stored != nil {
						return stored
					}
				}
			}
			return data
		}}
	case bytes.HasPrefix(data, []byte{'I', 'I', 0x2a, 0}), bytes.HasPrefix(data, []byte{'M', 'M', 0, 0x2a}):
		return tiffPages(data)
	}
	return []page{as(data)}
}

// from reads a TIFF as if its header pointed at another directory: the page that begins there.
type from struct {
	data   []byte
	header [8]byte
}

func (f *from) ReadAt(target []byte, at int64) (int, error) {
	if at < 0 || at >= int64(len(f.data)) {
		return 0, io.EOF
	}
	n := copy(target, f.data[at:])
	if at < 8 {
		copy(target[:n], f.header[at:])
	}
	if n < len(target) {
		return n, io.EOF
	}
	return n, nil
}

// tiffPages gives the pages of a TIFF. The pages are a chain of directories; the decoder reads the one the header
// points at, so each page is decoded from the file read with a header that points at its directory.
func tiffPages(data []byte) []page {
	if len(data) < 8 {
		return []page{as(data)}
	}
	var order binary.ByteOrder = binary.LittleEndian
	if data[0] == 'M' {
		order = binary.BigEndian
	}
	var pages []page
	seen := map[uint32]bool{}
	for at := order.Uint32(data[4:8]); at != 0 && int64(at)+2 <= int64(len(data)) && !seen[at] && len(pages) < maxPictures+1; {
		seen[at] = true
		first, directory := len(pages) == 0, at
		pages = append(pages, func() []byte {
			source := &from{data: data}
			copy(source.header[:], data[:8])
			order.PutUint32(source.header[4:8], directory)
			if decoded, err := tiff.Decode(io.NewSectionReader(source, 0, int64(len(data)))); err == nil {
				if gray := toGray(decoded); gray != nil {
					if stored := asPNG(gray); stored != nil {
						return stored
					}
				}
			}
			if first {
				return data
			}
			whole := bytes.Clone(data)
			copy(whole[:8], source.header[:])
			return whole
		})
		entries := int64(order.Uint16(data[at : at+2]))
		next := int64(at) + 2 + 12*entries
		if next+4 > int64(len(data)) {
			break
		}
		at = order.Uint32(data[next : next+4])
	}
	if len(pages) == 0 {
		return []page{as(data)}
	}
	return pages
}

// ---- pictures of a PDF ----

// pdfPicture is one picture of a PDF as it lies in the file: the dictionary of its stream and the stream. It is taken
// out — unpacked and stored for the readers — when its turn comes (ready).
type pdfPicture struct {
	dictionary, body []byte
}

// ready takes the picture out of its stream: a JPEG as it is, the others unpacked and stored as PNG. It gives nil
// when the picture cannot be taken out: its compression is not unpacked here (JPEG 2000, JBIG2, mixed fax coding) or
// its stream is damaged.
func (p pdfPicture) ready() []byte {
	return pdfPictureOf(p.dictionary, p.body)
}

var (
	pdfImage     = regexp.MustCompile(`/Subtype\s*/Image\b`)
	pdfWidth     = regexp.MustCompile(`/Width\s+(\d+)(\s+\d+\s+R)?`)
	pdfHeight    = regexp.MustCompile(`/Height\s+(\d+)(\s+\d+\s+R)?`)
	pdfBits      = regexp.MustCompile(`/BitsPerComponent\s+(\d+)`)
	pdfFilter    = regexp.MustCompile(`/Filter\s*(/[A-Za-z0-9]+|\[[^\]]*\])`)
	pdfName      = regexp.MustCompile(`/([A-Za-z0-9]+)`)
	pdfLength    = regexp.MustCompile(`/Length\s+(\d+)(\s+\d+\s+R)?`)
	pdfPredictor = regexp.MustCompile(`/Predictor\s+(\d+)`)
	pdfColors    = regexp.MustCompile(`/Colors\s+(\d+)`)
	pdfColumns   = regexp.MustCompile(`/Columns\s+(\d+)`)
	pdfRows      = regexp.MustCompile(`/Rows\s+(\d+)`)
	pdfK         = regexp.MustCompile(`/K\s+(-?\d+)`)
	pdfAligned   = regexp.MustCompile(`/EncodedByteAlign\s+true`)
	pdfSpace     = regexp.MustCompile(`/ColorSpace\s*(/[A-Za-z0-9]+|\[\s*/[A-Za-z0-9]+)`)
	pdfPalette   = regexp.MustCompile(`/Indexed\s*/Device(RGB|Gray|CMYK)\s+\d+\s*<([0-9A-Fa-f\s]*)>`)
)

func number(pattern *regexp.Regexp, text []byte, otherwise int) int {
	found := pattern.FindSubmatch(text)
	if found == nil {
		return otherwise
	}
	value, err := strconv.Atoi(string(found[1]))
	if err != nil {
		return otherwise
	}
	return value
}

// pdfPictures finds the pictures of a PDF, in the order of the file: every stream whose dictionary says it is an
// image. A scanner or a phone stores a page as one picture; a picture pasted into a text is found the same way.
// At most `most` are taken out.
func pdfPictures(data []byte, most int) []pdfPicture {
	var out []pdfPicture
	for at := 0; len(out) < most; {
		found := bytes.Index(data[at:], []byte("stream"))
		if found < 0 {
			break
		}
		keyword := at + found
		at = keyword + len("stream")
		if keyword >= 3 && string(data[keyword-3:keyword]) == "end" {
			continue
		}
		// The dictionary of the stream: from the «obj» that opens the object to the keyword.
		from := max(0, keyword-8192)
		dictionary := data[from:keyword]
		if object := bytes.LastIndex(dictionary, []byte("obj")); object >= 0 {
			dictionary = dictionary[object:]
		}
		if !bytes.HasSuffix(bytes.TrimRight(dictionary, " \t\r\n"), []byte(">>")) || !pdfImage.Match(dictionary) {
			continue
		}
		start := at
		if start < len(data) && data[start] == '\r' {
			start++
		}
		if start < len(data) && data[start] == '\n' {
			start++
		}
		end := -1
		if length := pdfLength.FindSubmatch(dictionary); length != nil && len(length[2]) == 0 {
			if n, err := strconv.Atoi(string(length[1])); err == nil && start+n <= len(data) && bytes.HasPrefix(bytes.TrimLeft(data[start+n:min(len(data), start+n+16)], "\r\n "), []byte("endstream")) {
				end = start + n
			}
		}
		if end < 0 {
			closing := bytes.Index(data[start:], []byte("endstream"))
			if closing < 0 {
				break
			}
			end = start + closing
			for end > start && (data[end-1] == '\n' || data[end-1] == '\r') {
				end--
			}
		}
		at = end
		if picture := (pdfPicture{dictionary, data[start:end]}); picture.worth() {
			out = append(out, picture)
		}
	}
	return out
}

// size gives the size written beside the picture; a size kept in another object is not followed.
func (p pdfPicture) size() (width, height int) {
	w, h := pdfWidth.FindSubmatch(p.dictionary), pdfHeight.FindSubmatch(p.dictionary)
	if w == nil || h == nil || len(w[2]) != 0 || len(h[2]) != 0 {
		return 0, 0
	}
	width, _ = strconv.Atoi(string(w[1]))
	height, _ = strconv.Atoi(string(h[1]))
	return width, height
}

func (p pdfPicture) filters() []string {
	var filters []string
	if filter := pdfFilter.FindSubmatch(p.dictionary); filter != nil {
		for _, name := range pdfName.FindAllSubmatch(filter[1], -1) {
			filters = append(filters, string(name[1]))
		}
	}
	return filters
}

// worth is false for a picture too small to carry text: a bullet, an icon. A picture without a size beside it is a
// JPEG that tells its own, or one that is read to be sure.
func (p pdfPicture) worth() bool {
	if width, height := p.size(); width != 0 && height != 0 {
		return worthReading(width, height)
	}
	if filters := p.filters(); len(filters) == 1 && (filters[0] == "DCTDecode" || filters[0] == "DCT") {
		if width, height, ok := pictureSize(p.body); ok {
			return worthReading(width, height)
		}
	}
	return true
}

// pdfPictureOf takes one picture out of its stream; nil when it cannot be taken out.
func pdfPictureOf(dictionary, body []byte) []byte {
	w, h := pdfPicture{dictionary, body}.size()
	filters := pdfPicture{dictionary, body}.filters()
	for i, filter := range filters {
		last := i == len(filters)-1
		switch filter {
		case "DCTDecode", "DCT":
			if !last || !bytes.HasPrefix(body, []byte{0xff, 0xd8}) {
				return nil
			}
			return body
		case "FlateDecode", "Fl":
			unpacked, err := zlib.NewReader(bytes.NewReader(body))
			if err != nil {
				return nil
			}
			body, _ = io.ReadAll(io.LimitReader(unpacked, maxSamples+1))
			if len(body) == 0 || len(body) > maxSamples {
				return nil
			}
			if last {
				var ok bool
				if body, ok = unpredicted(body, dictionary); !ok {
					return nil
				}
			}
		case "LZWDecode", "LZW":
			body, _ = io.ReadAll(io.LimitReader(tifflzw.NewReader(bytes.NewReader(body), tifflzw.MSB, 8), maxSamples+1))
			if len(body) == 0 || len(body) > maxSamples {
				return nil
			}
			if last {
				var ok bool
				if body, ok = unpredicted(body, dictionary); !ok {
					return nil
				}
			}
		case "ASCII85Decode", "A85":
			text := bytes.TrimSuffix(bytes.TrimSpace(body), []byte("~>"))
			decoded := make([]byte, len(text))
			n, _, err := ascii85.Decode(decoded, text, true)
			if err != nil {
				return nil
			}
			body = decoded[:n]
		case "ASCIIHexDecode", "AHx":
			text := bytes.Map(func(r rune) rune {
				if r <= ' ' || r == '>' {
					return -1
				}
				return r
			}, body)
			if len(text)%2 == 1 {
				text = append(text, '0')
			}
			decoded := make([]byte, len(text)/2)
			if _, err := hex.Decode(decoded, text); err != nil {
				return nil
			}
			body = decoded
		case "RunLengthDecode", "RL":
			var ok bool
			if body, ok = runLengths(body); !ok {
				return nil
			}
		case "CCITTFaxDecode", "CCF":
			if !last || w == 0 || h == 0 {
				return nil
			}
			if gray := faxPicture(body, dictionary, w, h); gray != nil {
				return asPNG(gray)
			}
			return nil
		default:
			// JPEG 2000 (JPXDecode), JBIG2 and whatever else: not unpacked here.
			return nil
		}
	}
	if w == 0 || h == 0 {
		return nil
	}
	if gray := samplesPicture(body, dictionary, w, h); gray != nil {
		return asPNG(gray)
	}
	return nil
}

// unpredicted undoes the predictor a Flate or LZW stream was packed with: 2 is the horizontal difference of TIFF,
// 10–15 the filters of PNG, a filter byte before every row.
func unpredicted(body, dictionary []byte) ([]byte, bool) {
	predictor := number(pdfPredictor, dictionary, 1)
	if predictor == 1 {
		return body, true
	}
	colors, bits, columns := number(pdfColors, dictionary, 1), number(pdfBits, dictionary, 8), number(pdfColumns, dictionary, 1)
	if colors < 1 || colors > 4 || columns < 1 || (bits != 1 && bits != 2 && bits != 4 && bits != 8 && bits != 16) {
		return nil, false
	}
	row := (colors*bits*columns + 7) / 8
	step := max(1, colors*bits/8)
	if predictor == 2 {
		if bits != 8 {
			return nil, false
		}
		for at := 0; at+row <= len(body); at += row {
			for i := step; i < row; i++ {
				body[at+i] += body[at+i-step]
			}
		}
		return body, true
	}
	if predictor < 10 || predictor > 15 {
		return nil, false
	}
	rows := len(body) / (row + 1)
	out := make([]byte, 0, rows*row)
	previous := make([]byte, row)
	for y := 0; y < rows; y++ {
		line := body[y*(row+1) : (y+1)*(row+1)]
		kind, current := line[0], line[1:]
		for i := range current {
			var left, up, corner int
			if i >= step {
				left, corner = int(current[i-step]), int(previous[i-step])
			}
			up = int(previous[i])
			switch kind {
			case 1:
				current[i] += byte(left)
			case 2:
				current[i] += byte(up)
			case 3:
				current[i] += byte((left + up) / 2)
			case 4:
				estimate := left + up - corner
				toLeft, toUp, toCorner := absolute(estimate-left), absolute(estimate-up), absolute(estimate-corner)
				switch {
				case toLeft <= toUp && toLeft <= toCorner:
					current[i] += byte(left)
				case toUp <= toCorner:
					current[i] += byte(up)
				default:
					current[i] += byte(corner)
				}
			}
		}
		out = append(out, current...)
		previous = current
	}
	return out, true
}

func absolute(value int) int {
	if value < 0 {
		return -value
	}
	return value
}

// runLengths unpacks RunLengthDecode: a length byte, then that many bytes as they are (0–127) or one byte repeated
// (129–255); 128 ends the data.
func runLengths(body []byte) ([]byte, bool) {
	var out []byte
	for at := 0; at < len(body); {
		length := int(body[at])
		at++
		switch {
		case length == 128:
			return out, true
		case length < 128:
			if at+length+1 > len(body) {
				return out, len(out) > 0
			}
			out = append(out, body[at:at+length+1]...)
			at += length + 1
		default:
			if at >= len(body) {
				return out, len(out) > 0
			}
			out = append(out, bytes.Repeat(body[at:at+1], 257-length)...)
			at++
		}
		if len(out) > maxSamples {
			return nil, false
		}
	}
	return out, true
}

// faxPicture unpacks a page stored with the compression of fax machines, the usual one of a scanner in black and
// white: Group 4 (K below zero) or one-dimensional Group 3 (K zero). The mixed coding (K above zero) is not unpacked.
func faxPicture(body, dictionary []byte, width, height int) *image.Gray {
	k := number(pdfK, dictionary, 0)
	if k > 0 || width*height > maxSamples {
		return nil
	}
	format := ccitt.Group3
	if k < 0 {
		format = ccitt.Group4
	}
	columns, rows := number(pdfColumns, dictionary, 1728), number(pdfRows, dictionary, 0)
	if rows <= 0 {
		rows = height
	}
	if columns <= 0 || columns*rows > maxSamples {
		return nil
	}
	gray := image.NewGray(image.Rect(0, 0, columns, rows))
	options := &ccitt.Options{Align: pdfAligned.Match(dictionary)}
	if err := ccitt.DecodeIntoGray(gray, bytes.NewReader(body), ccitt.MSB, format, options); err != nil {
		return nil
	}
	return gray
}

// samplesPicture makes a grey picture of unpacked samples. How many components a point has is told by the colour
// space when it is named beside the picture, and otherwise by the amount of data; a palette written beside the
// picture is applied, another one is taken as shades of grey.
func samplesPicture(samples, dictionary []byte, width, height int) *image.Gray {
	bits := number(pdfBits, dictionary, 8)
	if bytes.Contains(dictionary, []byte("/ImageMask")) && pdfBits.Find(dictionary) == nil {
		bits = 1
	}
	if bits != 1 && bits != 2 && bits != 4 && bits != 8 && bits != 16 || width <= 0 || height <= 0 || width*height > maxSamples {
		return nil
	}
	components := 0
	var palette []byte
	paletteComponents := 3
	if space := pdfSpace.FindSubmatch(dictionary); space != nil {
		switch name := string(pdfName.FindSubmatch(space[1])[1]); name {
		case "DeviceGray", "CalGray", "G":
			components = 1
		case "DeviceRGB", "CalRGB", "RGB", "Lab":
			components = 3
		case "DeviceCMYK", "CMYK":
			components = 4
		case "Indexed", "I":
			components = 1
			if found := pdfPalette.FindSubmatch(dictionary); found != nil {
				text := bytes.Map(func(r rune) rune {
					if r <= ' ' {
						return -1
					}
					return r
				}, found[2])
				if len(text)%2 == 1 {
					text = append(text, '0')
				}
				decoded := make([]byte, len(text)/2)
				if _, err := hex.Decode(decoded, text); err == nil {
					palette = decoded
					paletteComponents = map[string]int{"RGB": 3, "Gray": 1, "CMYK": 4}[string(found[1])]
				}
			}
		}
	}
	if components == 0 {
		// A colour space kept in another object (a profile): told by how much data a row holds.
		for _, candidate := range []int{1, 3, 4} {
			if len(samples) >= height*((width*candidate*bits+7)/8) && len(samples) < height*((width*(candidate+1)*bits+7)/8) {
				components = candidate
			}
		}
		if components == 0 {
			return nil
		}
	}
	row := (width*components*bits + 7) / 8
	if len(samples) < row*height || (bits < 8 && components != 1) {
		return nil
	}
	gray := image.NewGray(image.Rect(0, 0, width, height))
	inPalette := func(index int) (byte, bool) {
		at := index * paletteComponents
		if palette == nil || at+paletteComponents > len(palette) {
			return 0, false
		}
		switch paletteComponents {
		case 1:
			return palette[at], true
		case 3:
			return luma(int(palette[at]), int(palette[at+1]), int(palette[at+2])), true
		}
		return luma(255-min(255, int(palette[at])+int(palette[at+3])), 255-min(255, int(palette[at+1])+int(palette[at+3])), 255-min(255, int(palette[at+2])+int(palette[at+3]))), true
	}
	most := 1<<bits - 1
	for y := 0; y < height; y++ {
		line, target := samples[y*row:(y+1)*row], gray.Pix[y*gray.Stride:]
		for x := 0; x < width; x++ {
			switch {
			case bits < 8:
				shift := 8 - bits - (x*bits)%8
				index := int(line[x*bits/8]>>shift) & most
				if shade, ok := inPalette(index); ok {
					target[x] = shade
				} else {
					target[x] = byte(index * 255 / most)
				}
			case components == 1:
				value := int(line[x*bits/8])
				if shade, ok := inPalette(value); ok && bits == 8 {
					target[x] = shade
				} else {
					target[x] = byte(value)
				}
			case components == 3:
				at := x * 3 * bits / 8
				target[x] = luma(int(line[at]), int(line[at+bits/8]), int(line[at+2*bits/8]))
			default:
				at := x * 4 * bits / 8
				black := int(line[at+3*bits/8])
				target[x] = luma(255-min(255, int(line[at])+black), 255-min(255, int(line[at+bits/8])+black), 255-min(255, int(line[at+2*bits/8])+black))
			}
		}
	}
	return gray
}
