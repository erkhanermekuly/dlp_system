package core

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// The agent counts what a text holds with its own code (agent/crates/dlp-content): the detectors and the reference
// sets work inside the agent, at once and without the network. These tests write down what the server counts for
// the same texts, and the tests of the agent check that it counts the same:
//
//	DLP_WRITE_VECTORS=<folder> go test ./internal/core/ -run Vectors
//
// writes tally-vectors.json and sets-vectors.json into the folder (they are kept in
// agent/crates/dlp-content/testdata). Without the variable nothing is written: the tests only check that the
// vectors still cover every classifier. Every number in them is made up.

type tallyVector struct {
	Name   string         `json:"name"`
	Text   string         `json:"text"`
	Counts map[string]int `json:"counts"`
}

// tallyLongVector is a text too long to write down: a unit repeated, then a tail.
type tallyLongVector struct {
	Name   string         `json:"name"`
	Unit   string         `json:"unit"`
	Times  int            `json:"times"`
	Tail   string         `json:"tail"`
	Counts map[string]int `json:"counts"`
}

// tallySequence is one tally fed the documents of one file, and the key containers found by its bytes.
type tallySequence struct {
	Name          string         `json:"name"`
	Texts         []string       `json:"texts"`
	KeyContainers int            `json:"key_containers"`
	Counts        map[string]int `json:"counts"`
}

type validityVector struct {
	Value string `json:"value"`
	Valid bool   `json:"valid"`
}

type keyContainerVector struct {
	Name  string   `json:"name"`
	Head  string   `json:"head"` // base64
	Kinds []string `json:"kinds"`
}

type tallyVectors struct {
	MaxTallyRunes int                         `json:"max_tally_runes"`
	Vectors       []tallyVector               `json:"vectors"`
	Long          []tallyLongVector           `json:"long"`
	Sequences     []tallySequence             `json:"sequences"`
	Validators    map[string][]validityVector `json:"validators"`
	KeyContainers []keyContainerVector        `json:"key_containers"`
}

func tallied(keyContainers int, texts ...string) map[string]int {
	tally := NewTally()
	for _, text := range texts {
		tally.Add(text)
	}
	if keyContainers > 0 {
		tally.AddKeyContainers(keyContainers)
	}
	out := map[string]int{}
	for _, item := range tally.Result() {
		out[item["id"].(string)] = int(item["count"].(float64))
	}
	return out
}

// madeUp finds twelve digits beginning with the seven given that the check accepts.
func madeUp(t *testing.T, seven string, valid func(string) bool) string {
	t.Helper()
	for serial := 0; serial < 10000; serial++ {
		if candidate := withControl(fmt.Sprintf("%s%04d", seven, serial)); candidate != "" && valid(candidate) {
			return candidate
		}
	}
	t.Fatalf("no number begins with %s", seven)
	return ""
}

// controlled finds twelve digits beginning with the seven given whose control digit is right, whatever the rest says.
func controlled(t *testing.T, seven string) string {
	t.Helper()
	return madeUp(t, seven, func(string) bool { return true })
}

func firstRowGivesTen(twelve string) bool {
	sum := 0
	for i := 0; i < 11; i++ {
		sum += int(twelve[i]-'0') * (i + 1)
	}
	return sum%11 == 10
}

// luhn completes a card number with its check digit.
func luhn(prefix string) string {
	sum, double := 0, true
	for i := len(prefix) - 1; i >= 0; i-- {
		d := int(prefix[i] - '0')
		if double {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return prefix + string(rune('0'+(10-sum%10)%10))
}

// madeUpIBAN gives the IBAN of Kazakhstan with this account part (16 letters or digits).
func madeUpIBAN(t *testing.T, account string) string {
	t.Helper()
	for check := 2; check <= 98; check++ {
		if candidate := fmt.Sprintf("KZ%02d%s", check, account); ValidIBAN(candidate) {
			return candidate
		}
	}
	t.Fatalf("no IBAN for %s", account)
	return ""
}

func buildTallyVectors(t *testing.T, withLongTexts bool) tallyVectors {
	t.Helper()
	const iin = "900515300018" // the made-up IIN of the self-tests of the agent and of the parser
	second := madeUp(t, "9502013", ValidIIN)
	secondRow := madeUp(t, "8811304", func(v string) bool { return ValidIIN(v) && firstRowGivesTen(v) })
	month13, day32, day00, century7 := controlled(t, "9013153"), controlled(t, "9005323"), controlled(t, "9005003"), controlled(t, "9005157")
	uncontrollable := ""
	for serial := 0; serial < 10000 && uncontrollable == ""; serial++ {
		if eleven := fmt.Sprintf("9005153%04d", serial); withControl(eleven) == "" {
			uncontrollable = eleven
		}
	}
	bin, bin5, bin6 := madeUp(t, "1005400", ValidBIN), madeUp(t, "0403510", ValidBIN), madeUp(t, "2112630", ValidBIN)
	binType7, binAttribute4, binMonth0 := controlled(t, "1005700"), controlled(t, "1005440"), controlled(t, "1000400")
	iban := madeUpIBAN(t, "125KZT5004100100")
	ibanS := madeUpIBAN(t, "601A861234567S90")
	visa16, visa13, visa19 := "4111111111111111", "4222222222222", luhn("411111111111111111")
	master, master2, amex, mir := "5555555555554444", "2223000048400011", "378282246310005", "2200000000000004"
	union16, union19, jcb := luhn("620000000000000"), luhn("621234567890123456"), "3530111333300000"

	var vectors []tallyVector
	add := func(name, text string) {
		vectors = append(vectors, tallyVector{Name: name, Text: text, Counts: tallied(0, text)})
	}

	add("an empty text", "")
	add("a text with nothing to find", "Расписание занятий на осенний семестр: понедельник, среда, пятница. Аудитория 204.")

	// IIN and BIN: runs of exactly twelve digits.
	add("an IIN", "ИИН "+iin)
	add("the same IIN twice and another one", "ИИН "+iin+", повторно "+iin+"; второй студент: "+second+".")
	add("an IIN that needs the second row of weights", "ЖСН "+secondRow)
	add("an IIN with a wrong control digit", "ИИН 900515300019")
	add("twelve digits no control digit fits", "ИИН "+uncontrollable+"0, "+uncontrollable+"5")
	// An ИИН is told by its shape: a wrong control digit, groups, a line of its own on a picture.
	add("an IIN in groups split by spaces and by dashes", "ИИН 060613 555221; ещё 0606-1355-5222; номер заказа 1234 5678 9012 3456")
	add("an IIN as a picture gives it", "УДОСТОВЕРЕНИЕ ЛИЧНОСТИ\nИИН\n0602 0355 0486\n")
	add("digits inside a UUID and a hash are no IIN", "smoke-70520026-721d-48e5-a2a0-462cce379a4a.example.test; abbf4160-6cfb-4637-a6cc-d70118450183; "+
		"зшоке-7ес421с1-аае5-4010-9441-414Ұ573е0934; commit a3f9c2d1b060613555222e4, a3f9c2d1b"+iin+"e4; snoke-6afld2e9-cétia-udlld-92bF-830604512680")
	add("an IIN with a label and beside a code", "ИИН060613555222г, ИС21-060613555223-v2, ИС-0606-1355-5224-v2, a3f9c2d1-"+iin+".pdf, a3f9c2d1_060613555225.pdf")
	add("twelve digits that are no date of birth", "Номер заказа 123456789012, счёт 901332300018, 900500300018, 111111111111")
	add("an IIN inside a longer number and beside a card", "99005153000181; 900515300018 4400 4301 2345 6789; 9005-1530-0018-1")
	add("an IIN that lost its leading zero in a spreadsheet", "60203550486; 6020 3550 487; тел. 87011234567, 77011234567, 8 727 250 10 20; заказ 12345678901; полностью 060203550486")
	add("IINs with month 13, day 32, day 00 and century digit 7", strings.Join([]string{month13, day32, day00, century7}, " "))
	add("twelve equal digits", "000000000000 111111111111 999999999999")
	add("an IIN inside a longer run of digits", "1"+iin+" "+iin+"7 "+iin[:11])
	add("an IIN between letters and signs", "ИИН"+iin+"г., №"+iin+"/"+second+"-A")
	add("an IIN after digits of other scripts", "\u0663"+iin+" \u0e53"+second+" \uff19\uff10\uff10\uff15\uff11\uff15\uff13\uff10\uff10\uff10\uff11\uff18")
	add("BINs of the three kinds of organisation", "БИН "+bin+"; филиал "+bin5+"; ИП "+bin6)
	add("BINs with a wrong kind, attribute and month", strings.Join([]string{binType7, binAttribute4, binMonth0}, ", "))
	add("an IIN and a BIN side by side", "ИИН/БИН: "+iin+"/"+bin)

	// IBAN of Kazakhstan.
	add("an IBAN", "Счёт "+iban+" в банке.")
	add("an IBAN in small letters and the same in capitals", strings.ToLower(iban)+" и "+iban)
	add("an IBAN with a wrong check number", "KZ00125KZT5004100100, KZ99125KZT5004100100")
	add("an IBAN glued to letters, digits or an underscore", "X"+iban+" "+iban+"X 7"+iban+" "+iban+"7 _"+iban+" "+iban+"_ я"+iban)
	add("an IBAN between signs", "("+iban+"); «"+iban+"»: IBAN:"+iban+".")
	add("an IBAN written in groups", "KZ"+iban[2:4]+" "+iban[4:8]+" "+iban[8:12]+" "+iban[12:16]+" "+iban[16:])
	add("a grouped IBAN with nonbreaking spaces and its compact duplicate", iban[:4]+"\u00a0"+iban[4:8]+"\u202f"+iban[8:12]+"\t"+iban[12:16]+"  "+iban[16:]+"; "+strings.ToLower(iban))
	add("an IBAN in groups with a wrong check number", "KZ00 125K ZT50 0410 0100")
	add("an IBAN split between lines", iban[:4]+" "+iban[4:8]+"\n"+iban[8:12]+" "+iban[12:16]+" "+iban[16:])
	add("an IBAN after a letter outside the basic plane, a Roman numeral and a superscript", "\U0001d400"+iban+" \u2167"+ibanS+" \u00b2"+iban)
	add("an IBAN with the Kelvin sign for K and a long s for S", "\u212a"+iban[1:]+" "+strings.Replace(ibanS, "S", "\u017f", 1))

	// Payment cards.
	add("a card in groups, with dashes and in one piece", "Карта "+visa16[:4]+" "+visa16[4:8]+" "+visa16[8:12]+" "+visa16[12:]+", ещё раз 4111-1111-1111-1111 и "+visa16+".")
	add("cards of the payment systems", strings.Join([]string{visa13, visa16, visa19, master, master2, amex, mir, union16, union19, jcb}, "; "))
	add("cards that fail the Luhn check or have an unknown prefix", "4111111111111112 1234567812345670 9111111111111111 6011111111111117 5105105105105106")
	add("cards of a length their system does not have", luhn("41111111111111")+" "+luhn("55555555555544")+" "+luhn("3782822463100051")+" "+luhn("22000000000000"))
	add("a card inside a longer run of digits", "41111111111111111111 (20 цифр), 9"+visa16+", "+visa16+"9")
	add("a card with mixed and doubled separators", "4111 1111-1111 1111; 4111  1111 1111 1111; 4111--1111-1111-1111; 4111\t1111\t1111\t1111")
	add("a card after digits of other scripts and a superscript", "\u0663"+visa16+"; \u00b2"+master+"; "+mir+"\u0e53")
	add("a card after an IIN on the same line", iin+" "+visa16+"\n"+iin+", "+master)
	add("the cards of the self-test of the agent", "Карта 4111 1111 1111 1111 и 5555-5555-5555-4444; не карта: 1234 5678 9012 3456, 41111111111111112")
	grouped := func(card string) string { return card[:4] + " " + card[4:8] + " " + card[8:12] + " " + card[12:] }
	add("a card after an IIN in a row of a table", "1 Айгерим "+iin+" "+visa16+"\n2 Данияр "+second+" "+grouped(master)+"\n3 Ержан 7 "+grouped(mir))
	add("a card before its expiry date and its code", "Карта "+grouped(visa16)+" 12/27, "+grouped(master)+" 123, "+amex[:4]+" "+amex[4:10]+" "+amex[10:]+" 09-28")
	add("a table of four-digit numbers is no card", "Коды: "+strings.Repeat("4111 ", 4)+"2222 3333 4444; суммы "+strings.Repeat("4111 ", 8)+"; годы 2024 2025 2026 2027")
	add("a list of thirteen-digit barcodes is no card", "Штрихкоды: "+luhn("400638133393")+" "+visa13+" "+luhn("401234567890")+" "+luhn("400000000000"))

	// Phone numbers of Kazakhstan.
	add("phones in their usual forms", "+7 (701) 234-56-78, 8 727 250 10 20, 87051112233, +77471234567, 8-701-123-45-67, +7(778)1234567")
	add("the same phone written four ways", "+7 701 123 45 67; 8 (701) 123-45-67; 87011234567; +7\t701\t123\t45\t67")
	add("phones of Russia and short numbers", "+7 916 123-45-67, 8 495 123 45 67, +7 701 123 45 6, 8 800 555 35 35")
	add("a phone glued to other digits", "187011234567 +7 701 123 45 678 5+77011234567")
	add("a phone broken by a line end", "+7 701\n123 45 67; 8 (727)\t250-10-20")
	add("the phones of the self-test of the agent", "ИИН "+iin+" и снова "+iin+"; 8 (701) 123-45-67; +7 701 123 45 67; телефон России +7 916 123 45 67")

	// Identity cards and passports.
	add("documents named in Russian", "Удостоверение личности № 043512345, удостоверению личности 123456780, уд. личн. 111222333, уд.личн 444555666")
	add("documents named in Kazakh", "Жеке куәлік 012345678. ЖЕКЕ КУӘЛІГІ № 023456789; жеке\tкуәлікті 034567890; төлқұжат N12345678, ТӨЛҚҰЖАТЫ №N23456789")
	add("documents named in English", "Passport n12345678; IDENTITY CARD 123456789; ID card: 234567890; id  card 345678901")
	add("a passport with the number apart from its letter", "паспорт серии N 12345678, паспорта Н12345670, паспорт№N87654321")
	add("the same document twice", "паспорт N12345678 и ещё раз Passport n12345678; уд. личн. 111222333, удостоверение личности 111222333")
	add("a document number on the next line", "Удостоверение личности\n№ 043512345\nпаспорт:\nN12345678")
	add("an identity card as OCR reads it, the number under its name", "ҚАЗАҚСТАН РЕСПУБЛИКАСЫ\r\nЖЕКЕ КУӘЛІК\r\n\r\n№ 012345678\r\nЖСН "+iin+"\r\n\r\nРЕСПУБЛИКА КАЗАХСТАН\nУДОСТОВЕРЕНИЕ ЛИЧНОСТИ\nФАМИЛИЯ: ОБРАЗЦОВ\n023456789")
	add("a document number 31 to 40 characters from its name", "паспорт "+strings.Repeat("я", 30)+"12345678; паспорт "+strings.Repeat("ж", 35)+"23456789; паспорт "+strings.Repeat("ю", 39)+"34567890; id card"+strings.Repeat(" ", 40)+"123456789")
	add("a document number too far from its name", "паспорт "+strings.Repeat("я", 40)+"12345678; id card"+strings.Repeat(" ", 41)+"987654321; удостоверение личности\n"+strings.Repeat("-", 40)+"\n123456780")
	add("a document number after other numbers", "паспорт выдан 12.05.2019, номер N12345678; id card of 2 pages 123456789; удостоверение личности, стр. 1234567, № 043512345")
	add("a document number of a wrong length", "паспорт 1234567, паспорт 1234567890, паспорт N123456789, удостоверение личности 12345678901")
	add("a document number glued to what follows", "паспорт 12345678abc; паспорт 87654321_x; паспорт 11223344я; паспорт 55667788-1; паспорт 99887766.")
	add("a document number followed by a digit of another script or a superscript", "паспорт 12345678\u0663; паспорт 87654321\u00b2; паспорт 11223344\u0e53 и id card 123456789\u00bd")
	add("a number without a word that names a document", "просто число 987654321, N12345678, документ 123456789")
	add("words that only begin like a document", "паспортный стол, тел. 25010203; паспортист 123456789; passports 12345678")
	add("a document named with other spaces of Unicode", "удостоверение\u2009личности 123456780; жеке\u2003\u00a0куәлік 012345670; identity\u0085card 345678900; id\x0bcard 456789010; уд.\u3000личн. 567890120")
	add("a passport after a no-break space, with and without its letter", "паспорт\u00a0N12345678; паспорт N12345678; төлқұжат\u2009N12345678; passport:\u00a0n12345678")
	add("a document named with a space of no width", "удостоверение\u200bличности 123456781; id\u200bcard 234567891")
	add("a document named with a no-break space", "удостоверение\u00a0личности 123456789; жеке\u00a0куәлік 012345678; id\u00a0card 345678901; паспорт\u00a0N12345678")

	// Credentials.
	add("private keys in a text", "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n-----BEGIN RSA PRIVATE KEY-----\n-----BEGIN EC PRIVATE KEY-----\n-----BEGIN OPENSSH PRIVATE KEY-----")
	add("keys the detector of texts does not know", "-----BEGIN DSA PRIVATE KEY----- -----BEGIN ENCRYPTED PRIVATE KEY----- -----BEGIN PUBLIC KEY----- -----begin private key-----")
	add("passwords and keys assigned", "password: hunter2secret\nПароль = Секрет123\napi_key=abcdef123456\nAPI-KEY: zyx987654\napikey:qwertyui\nSECRET : s3cr3t!!")
	add("the same assignment twice", "password=abcdef123 password=abcdef123")
	add("assignments too short or not assignments", "secret:12345 password: abc пароль qwerty123 api key: abcdef123 password; abcdef123")
	add("an assignment glued to a word", "mypassword: abcdefgh _password: abcdefgh 9secret=abcdefgh мойпароль: abcdefgh x.password: abcdefgh (secret=abcdefgh)")
	add("an assignment across a line end", "password :\n   abcdefgh\nsecret=\n\nzzzzzzzz")
	add("an assignment with no-break spaces", "password:\u00a0abcdefgh; secret: abc\u00a0de; пароль\u00a0: qwerty123")
	add("an assignment with a space of Unicode around its sign", "пароль\u00a0: qwerty123; password\u00a0=\u00a0Secret12345; api_key:\u2009abcdef123456; secret\u3000:\u3000zzzzzzzz")
	add("a value of an assignment that ends at a space of Unicode", "secret: abc\u00a0de; password: abcde\u2009f; пароль: abcdef\u00a0ghijkl")
	add("an IIN and a password", "ИИН "+iin+", пароль: hunter2secret")

	// The dictionaries of markers, in Russian, Kazakh and English.
	add("academic records in Russian", "Список студентов группы, списком студентов; экзаменационная ведомость; ведомости успеваемости; зачётная книжка, зачетной книжки; журнал успеваемости; транскрипт")
	add("academic records in Kazakh and English", "Студенттер тізімі. Емтихан ведомосі, бағалау ведомосі, сынақ кітапшасы. Student roster; gradebook; Grade Book; grade report; Transcript of Records")
	add("words that are not academic records", "списки студентов, ведомость, книжка, grade, transcript, тізім")
	add("confidentiality in Russian", "СТРОГО КОНФИДЕНЦИАЛЬНО. Коммерческая тайна, коммерческой тайны. Для служебного пользования. Не для распространения.")
	add("confidentiality in Kazakh and English", "Құпия. ҚҰПИЯ! Қызметтік пайдалану үшін; таратуға жатпайды. Confidential, CONFIDENTIALITY, internal use only, Not For Distribution, do not distribute")
	add("personal data in three languages", "Персональные данные, персональных данных, персональными данными; дербес деректер, жеке деректерді қорғау; Personal Data, personally identifiable, personal information")
	add("medical data in three languages", "Медицинская карта, медицинской карты; врачебная тайна; диагноз, диагнозы; медициналық карта; дәрігерлік құпия; medical record, diagnosis, health records")
	add("markers broken by a tab or a line end", "personal\tdata; internal use\nonly; персональные\nданные; для служебного  пользования")
	add("markers with a no-break space", "персональные\u00a0x данные; персональные\u00a0данные; коммерческая\u00a0y тайна")
	add("a marker in capitals with a dotted capital I", "CONF\u0130DENTIAL; D\u0130AGNOSIS; \u0130NTERNAL USE ONLY")
	add("medical documents and insurance", "МЕДИЦИНСКАЯ СПРАВКА форма 075/у. Выписной эпикриз, история болезни. Амбулаторная карта. Лист временной нетрудоспособности, больничный лист. "+
		"Справка об инвалидности, вторая группа инвалидности. Полис обязательного социального\nмедицинского страхования. Медицинская страховка, страховой медицинский полис, медицинский полис. "+
		"Медициналық анықтама, ауру тарихы, мүгедектік тобы, медициналық сақтандыру полисі. Medical certificate, sick leave, health insurance, medical history.")
	add("words about medicine that are no medical document", "Взносы на обязательное социальное медицинское страхование. Техническая диагностика. Квота для лиц с инвалидностью. Страховой полис автомобиля. Анализ данных.")
	add("markers on the lines of a picture", "ДЛЯ СЛУЖЕБНОГО\nПОЛЬЗОВАНИЯ\nСписок\nстудентов\nперсональные\nданные\nмедицинская\nкарта\ngrade book, gradebook, grade\nbook")
	add("markers repeated", "диагноз диагнозы diagnosis диагноз; конфиденциально, конфиденциальный, конфиденциальность")

	// Whole documents.
	add("the text of the detectors test of the server",
		"Студент: ИИН "+second+", БИН работодателя "+bin+".\n"+
			"Карта 4111 1111 1111 1111, ещё раз 4111-1111-1111-1111; и 5555555555554444.\n"+
			"Не карта: 41111111111111111111 (20 цифр), счёт 1234567812345670.\n"+
			"Тел.: +7 (701) 234-56-78, 8 727 250 10 20; российский +7 916 123-45-67 не считается.\n"+
			"Удостоверение личности № 043512345, паспорт N12345678; просто число 987654321.\n"+
			"Жеке куәлік 012345678. Personal data of the student; дербес деректер; персональных данных.\n"+
			"СТРОГО КОНФИДЕНЦИАЛЬНО. Құпия. Internal use only.\n"+
			"Зачётная книжка, экзаменационная ведомость, емтихан ведомосі, gradebook.\n"+
			"Медицинская карта, диагноз; медициналық карта; medical record.")
	add("a statement with everything at once",
		"ДЛЯ СЛУЖЕБНОГО ПОЛЬЗОВАНИЯ\r\nСправка. ФИО: Образцов О. О., ИИН "+iin+", удостоверение личности №012345678.\r\n"+
			"Счёт: "+iban+", карта "+mir+", тел. 8 (701) 123-45-67.\r\nДиагноз: здоров. Обработка персональных данных разрешена.\r\n"+
			"password=Qwerty!2345\r\n-----BEGIN PRIVATE KEY-----")
	add("the requisites of the self-test of the agent", "БИН "+bin+", тел. +7 701 123 45 67. Обработка персональных данных. Диагноз: здоров.")

	long := []tallyLongVector{
		{Name: "an IIN that ends just inside the longest text searched", Unit: "яя ", Times: 666662, Tail: " " + iin + " "},
		{Name: "an IIN cut by the end of the longest text searched", Unit: "яя ", Times: 666664, Tail: " " + iin + " "},
		{Name: "a marker past the longest text searched", Unit: "ab ", Times: 666667, Tail: "конфиденциально " + iin},
	}
	// Texts of two million characters take the detectors seconds: they are searched only when the vectors are
	// written, not on every run of the tests.
	if !withLongTexts {
		long = nil
	}
	for i := range long {
		long[i].Counts = tallied(0, strings.Repeat(long[i].Unit, long[i].Times)+long[i].Tail)
	}

	sequences := []tallySequence{
		{Name: "the same values in two documents are counted once, markers every time", Texts: []string{"ИИН " + iin + ", конфиденциально", "снова ИИН " + iin + ", тел. +7 701 123 45 67 и 8 (701) 123-45-67; конфиденциально"}},
		{Name: "values of several documents add up", Texts: []string{"ИИН " + iin, "ИИН " + second, "", "карта " + visa16 + ", password=abcdef123", "карта 4111-1111-1111-1111, password=abcdef123"}},
		{Name: "key containers are counted with the documents", Texts: []string{"обычный текст", "-----BEGIN PRIVATE KEY-----"}, KeyContainers: 2},
		{Name: "a key container alone", Texts: []string{}, KeyContainers: 1},
		{Name: "nothing at all", Texts: []string{"", "   "}},
	}
	for i := range sequences {
		sequences[i].Counts = tallied(sequences[i].KeyContainers, sequences[i].Texts...)
	}

	validators := map[string][]validityVector{}
	check := func(kind string, valid func(string) bool, values ...string) {
		for _, value := range values {
			validators[kind] = append(validators[kind], validityVector{Value: value, Valid: valid(value)})
		}
	}
	check("iin", ValidIIN, iin, second, secondRow, "900515300019", month13, day32, day00, century7, uncontrollable+"0", "000000000000", bin, "90051530001", "9005153000180", "90051530001a", "", " "+iin, "\uff19\uff10\uff10\uff15\uff11\uff15\uff13\uff10\uff10\uff10\uff11\uff18")
	check("bin", ValidBIN, bin, bin5, bin6, binType7, binAttribute4, binMonth0, iin, "111111111111", bin[:11], bin+"0", "")
	check("iban", ValidIBAN, iban, ibanS, strings.ToLower(iban), "KZ00125KZT5004100100", "KZ99125KZT5004100100", iban[:19], iban+"0",
		"KZ"+iban[2:4]+" "+iban[4:8]+" "+iban[8:12]+" "+iban[12:16]+" "+iban[16:], " "+iban+"\n", "RU"+iban[2:], "\u212a"+iban[1:], strings.Replace(ibanS, "S", "\u017f", 1), "KZ86-125K-ZT50-0410-0100", "")
	check("card", ValidCard, visa13, visa16, visa19, master, master2, amex, mir, union16, union19, jcb, "4111111111111112", "1234567812345670", "9111111111111111",
		"6011111111111117", luhn("41111111111111"), luhn("55555555555544"), luhn("3782822463100051"), luhn("22000000000000"), "4111 1111 1111 1111", "411111111111", luhn("4111111111111111111"), "", "4", "4111a11111111111")

	containers := []keyContainerVector{}
	container := func(name string, head []byte) {
		containers = append(containers, keyContainerVector{Name: name, Head: base64.StdEncoding.EncodeToString(head), Kinds: KeyContainers(head)})
	}
	container("a PFX with definite lengths", []byte{0x30, 0x82, 0x0a, 0x10, 0x02, 0x01, 0x03, 0x30, 0x82, 0x09, 0xd6, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0xa0, 0x82, 0x09, 0xc7})
	container("a PFX with indefinite lengths", []byte{0x30, 0x80, 0x02, 0x01, 0x03, 0x30, 0x80, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0xa0, 0x80, 0x24, 0x80, 0x04, 0x82, 0x03, 0xe8})
	container("a short PFX", []byte{0x30, 0x7e, 0x02, 0x01, 0x03, 0x30, 0x48, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0xa0, 0x3b, 0x04, 0x39, 0x30, 0x37, 0x30, 0x35})
	container("a PFX with signed data", []byte{0x30, 0x82, 0x0a, 0x10, 0x02, 0x01, 0x03, 0x30, 0x82, 0x09, 0xd6, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02, 0xa0, 0x82, 0x09, 0xc7})
	container("a PFX with a length of four octets", []byte{0x30, 0x84, 0x00, 0x00, 0x0a, 0x10, 0x02, 0x01, 0x03, 0x30, 0x84, 0x00, 0x00, 0x09, 0xd6, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0xa0, 0x82})
	container("a length of five octets", []byte{0x30, 0x85, 0x00, 0x00, 0x00, 0x0a, 0x10, 0x02, 0x01, 0x03, 0x30, 0x82, 0x09, 0xd6, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0xa0})
	container("a PFX cut after its object identifier", []byte{0x30, 0x82, 0x0a, 0x10, 0x02, 0x01, 0x03, 0x30, 0x82, 0x09, 0xd6, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x00, 0x00, 0x00})
	container("a certificate, not a key", []byte{0x30, 0x82, 0x03, 0x4a, 0x30, 0x82, 0x02, 0x32, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x08, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x30, 0x0d, 0x06})
	container("a PKCS#7 signature", []byte{0x30, 0x82, 0x05, 0x00, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02, 0xa0, 0x82, 0x04, 0xf1, 0x30, 0x82, 0x04, 0xed, 0x02, 0x01, 0x01})
	container("version 3 of something else", []byte{0x30, 0x82, 0x0a, 0x10, 0x02, 0x01, 0x03, 0x30, 0x82, 0x09, 0xd6, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0xa0, 0x82, 0x09, 0xc7})
	container("a PDF", []byte("%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj"))
	container("a public key", []byte("-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PUBLIC KEY-----\n"))
	container("a truncated file", []byte{0x30, 0x82})
	container("nothing", []byte{})
	container("a Java key store", []byte{0xfe, 0xed, 0xfe, 0xed, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01})
	container("a Java key store of the newer kind", []byte{0xce, 0xce, 0xce, 0xce, 0x00, 0x00, 0x00, 0x02})
	container("an encrypted PEM key after its attributes", []byte("Bag Attributes\n-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIFHDBO\n-----END ENCRYPTED PRIVATE KEY-----\n"))
	container("PEM keys of every kind", []byte("-----BEGIN PRIVATE KEY-----\n-----BEGIN RSA PRIVATE KEY-----\n-----BEGIN EC PRIVATE KEY-----\n-----BEGIN DSA PRIVATE KEY-----\n-----BEGIN OPENSSH PRIVATE KEY-----\n"))
	container("a PEM key in small letters", []byte("-----begin private key-----"))
	container("a PuTTY key", []byte("PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: aes256-cbc\n"))
	container("a PuTTY key not at the start", []byte(" PuTTY-User-Key-File-3: ssh-ed25519\n"))
	container("a Java key store that holds a PEM key", append([]byte{0xfe, 0xed, 0xfe, 0xed, 0x00, 0x00, 0x00, 0x02}, []byte("-----BEGIN RSA PRIVATE KEY-----")...))
	container("a PEM key among bytes that are not text", append(append([]byte{0xff, 0xfe, 0x00, 0x80, 0xc3}, []byte("-----BEGIN EC PRIVATE KEY-----")...), 0xff, 0x00))

	return tallyVectors{MaxTallyRunes: MaxTallyRunes, Vectors: vectors, Long: long, Sequences: sequences, Validators: validators, KeyContainers: containers}
}

func writeVectors(t *testing.T, name string, vectors any) {
	t.Helper()
	folder := os.Getenv("DLP_WRITE_VECTORS")
	if folder == "" {
		return
	}
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", " ")
	if err := encoder.Encode(vectors); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, name), out.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("written %s", filepath.Join(folder, name))
}

func TestTallyVectors(t *testing.T) {
	writing := os.Getenv("DLP_WRITE_VECTORS") != ""
	vectors := buildTallyVectors(t, writing)
	if len(vectors.Vectors) < 40 {
		t.Fatalf("only %d texts", len(vectors.Vectors))
	}
	found, names := map[string]bool{}, map[string]bool{}
	for _, vector := range vectors.Vectors {
		if names[vector.Name] {
			t.Errorf("two vectors are named %q", vector.Name)
		}
		names[vector.Name] = true
		for id := range vector.Counts {
			found[id] = true
		}
	}
	for _, sequence := range vectors.Sequences {
		for id := range sequence.Counts {
			found[id] = true
		}
	}
	for _, item := range Catalog {
		if !found[item.ID] {
			t.Errorf("no vector finds the classifier %s", item.ID)
		}
	}
	// The texts shared with the other tests still give what those tests expect.
	for _, vector := range vectors.Vectors {
		switch vector.Name {
		case "the text of the detectors test of the server":
			want := map[string]int{"kz_iin": 1, "kz_bin": 1, "payment_card": 2, "kz_phone": 2, "kz_id_document": 3, "personal_data_marker": 3, "confidential_marker": 3, "student_records": 4, "medical_data": 4}
			if fmt.Sprint(vector.Counts) != fmt.Sprint(want) {
				t.Errorf("%s: %v", vector.Name, vector.Counts)
			}
		case "the phones of the self-test of the agent":
			if vector.Counts["kz_iin"] != 1 || vector.Counts["kz_phone"] != 1 {
				t.Errorf("%s: %v", vector.Name, vector.Counts)
			}
		case "the cards of the self-test of the agent":
			if vector.Counts["payment_card"] != 2 {
				t.Errorf("%s: %v", vector.Name, vector.Counts)
			}
		case "an IBAN written in groups", "a grouped IBAN with nonbreaking spaces and its compact duplicate":
			if vector.Counts["iban_kz"] != 1 {
				t.Errorf("%s: %v, want one IBAN", vector.Name, vector.Counts)
			}
		case "an IBAN in groups with a wrong check number", "an IBAN split between lines":
			if vector.Counts["iban_kz"] != 0 {
				t.Errorf("%s: %v, want no IBAN", vector.Name, vector.Counts)
			}
		// A card next to another number is found; groups that only look like cards are not.
		case "a card after an IIN on the same line", "a card before its expiry date and its code":
			want := map[string]int{"a card after an IIN on the same line": 2, "a card before its expiry date and its code": 3}[vector.Name]
			if vector.Counts["payment_card"] != want {
				t.Errorf("%s: %v, want %d cards", vector.Name, vector.Counts, want)
			}
		case "a card after an IIN in a row of a table":
			if vector.Counts["payment_card"] != 3 || vector.Counts["kz_iin"] != 2 {
				t.Errorf("%s: %v", vector.Name, vector.Counts)
			}
		case "a table of four-digit numbers is no card", "a list of thirteen-digit barcodes is no card":
			if vector.Counts["payment_card"] != 0 {
				t.Errorf("%s: %v", vector.Name, vector.Counts)
			}
		}
	}
	// The number of an identity document is found where the detector of the Windows agent found it: on the line
	// under the word that names it — that is how OCR reads a card — up to 40 characters after the word, and with
	// any space of Unicode between the words of its name.
	documents := map[string]int{
		"a document number on the next line":                                       2,
		"an identity card as OCR reads it, the number under its name":              2,
		"a document number 31 to 40 characters from its name":                      4,
		"a document number too far from its name":                                  0,
		"a document number after other numbers":                                    0,
		"a document number glued to what follows":                                  5,
		"a document number followed by a digit of another script or a superscript": 2,
		"a document named with a no-break space":                                   4,
		"a document named with other spaces of Unicode":                            5,
		"a passport after a no-break space, with and without its letter":           1,
		"a document named with a space of no width":                                0,
	}
	// An assignment of a password is found as the Windows agent found it: with any space of Unicode around its
	// sign, and with a value that ends at such a space.
	secrets := map[string]int{
		"an assignment with no-break spaces":                       2,
		"an assignment with a space of Unicode around its sign":    4,
		"a value of an assignment that ends at a space of Unicode": 1,
	}
	for classifier, pinned := range map[string]map[string]int{"kz_id_document": documents, "credentials": secrets} {
		for _, vector := range vectors.Vectors {
			if want, here := pinned[vector.Name]; here {
				if vector.Counts[classifier] != want {
					t.Errorf("%s: %s found %d times, want %d", vector.Name, classifier, vector.Counts[classifier], want)
				}
				delete(pinned, vector.Name)
			}
		}
		if len(pinned) != 0 {
			t.Errorf("vectors are missing: %v", pinned)
		}
	}
	if writing && (vectors.Long[0].Counts["kz_iin"] != 1 || len(vectors.Long[1].Counts) != 0 || len(vectors.Long[2].Counts) != 0) {
		t.Errorf("the longest text searched: %v", vectors.Long)
	}
	writeVectors(t, "tally-vectors.json", vectors)
}

// ---- reference documents and exports of exact data ----

type wordsVector struct {
	Text  string   `json:"text"`
	Words []string `json:"words"`
}

type shinglesVector struct {
	Text   string   `json:"text"`
	Hashes []string `json:"hashes"` // sixteen hexadecimal digits each, ascending
}

type normalizeVector struct {
	Kind       string `json:"kind"`
	Value      string `json:"value"`
	Normalized string `json:"normalized"`
}

type keyedVector struct {
	Kind       string `json:"kind"`
	Normalized string `json:"normalized"`
	Hash       string `json:"hash"`
}

type matchVector struct {
	Name   string         `json:"name"`
	Text   string         `json:"text"`
	Counts map[string]int `json:"counts"`
}

type setsVectors struct {
	Key        string            `json:"key"` // base64
	Words      []wordsVector     `json:"words"`
	Shingles   []shinglesVector  `json:"shingles"`
	Normalize  []normalizeVector `json:"normalize"`
	Keyed      []keyedVector     `json:"keyed"`
	Candidates []shinglesVector  `json:"candidates"`
	// Answer is what GET /api/v1/agents/content-sets gives an agent whose policies name these sets.
	Answer  M             `json:"answer"`
	Matches []matchVector `json:"matches"`
}

func hexHashes(hashes []uint64) []string {
	sort.Slice(hashes, func(i, j int) bool { return hashes[i] < hashes[j] })
	out := make([]string, len(hashes))
	for i, h := range hashes {
		out[i] = fmt.Sprintf("%016x", h)
	}
	return out
}

func buildSetsVectors(t *testing.T) setsVectors {
	t.Helper()
	key := sampleKey()
	vectors := setsVectors{Key: base64.StdEncoding.EncodeToString(key)}

	for _, text := range []string{
		"",
		"  ...  ",
		"Положение о защите персональных данных",
		"Ёлка, ёж и ЕЩЁ: всё-таки «подъём»!",
		"Білім алушылар мен қызметкерлердің ДЕРБЕС деректерін қорғау",
		"snake_case, kebab-case, dotted.name, e-mail@example.com, 3.14, 1 000",
		"ИИН900515300018г. №12/34-AB",
		"x\u00b2 + \u2167 глава + \u2460 пункт + \u00bd",
		"cafe\u0301s and nai\u0308ve",
		"\u0130stanbul I\u0307STANBUL \u01c5ungla \u1e9eSTRASSE \u039f\u0394\u039f\u03a3 \u03a3\u0391\u03a3",
		"\u0663\u0664\u0665 \u0e51\u0e52 \uff11\uff12\uff13 \u0661\u0662\u0663abc",
		"\U0001d400\U0001d401 \U0001f600 emoji\U0001f600split \u65e5\u672c\u8a9e \u30c6\u30ad\u30b9\u30c8",
		"tab\tnew\nline\r\nno\u00a0break\u2003wide",
		"\u0391\u0392\u0393 \u03ac\u03ad\u03ae \u00c0\u00c9\u00ce \u0160\u017d \u01c5 \u01c8",
	} {
		vectors.Words = append(vectors.Words, wordsVector{Text: text, Words: Words(text)})
	}

	second := "Устав университета утверждён решением учёного совета. University charter: the rights and duties of students, " +
		"teachers and staff are set by this charter and by the law of the Republic of Kazakhstan. " +
		"Университет жарғысы білім алушылардың, оқытушылар мен қызметкерлердің құқықтары мен міндеттерін белгілейді."
	for _, text := range []string{
		sampleReference,
		second,
		"пять слов это ещё мало",
		"ровно шесть слов дают один шингл",
		"Ровно   ШЕСТЬ, слов; дают — один... шингл!",
		"один два три четыре пять шесть семь восемь девять десять один два три четыре пять шесть семь восемь девять десять",
		"",
	} {
		vectors.Shingles = append(vectors.Shingles, shinglesVector{Text: text, Hashes: hexHashes(Shingles(text))})
	}

	for _, sample := range [][2]string{
		{"iin", "9005 1530 0018"}, {"iin", "900515300018"}, {"iin", "ИИН: 900515-300018."}, {"iin", "12345"}, {"iin", "9005153000180"}, {"iin", ""},
		{"iin", "\u0669\u0660\u0660\u0665\u0661\u0665\u0663\u0660\u0660\u0660\u0661\u0668"},
		{"phone", "+7 (701) 123-45-67"}, {"phone", "87011234567"}, {"phone", "701 123 45 67"}, {"phone", "123 45 67"}, {"phone", "+7 701 123 45 67 доб. 12"}, {"phone", ""},
		{"number", "KZ-2024/0042"}, {"number", "123"}, {"number", "1234"}, {"number", "12345678901234567890"}, {"number", "123456789012345678901"}, {"number", "№ 00-17"}, {"number", "без цифр"},
		{"email", " Ivanov.P@Kaztbu.Edu.KZ "}, {"email", "\u00a0ИВАНОВ@ПОЧТА.КЗ\t"}, {"email", "not an address"}, {"email", "@"}, {"email", ""}, {"email", "A@B \u0130"},
		{"text", "  Иванов   Пётр "}, {"text", "ИВАНОВ"}, {"text", "Иванов Пётр Сергеевич"}, {"text", "Иванов Пётр Сергеевич младший"}, {"text", "Ёлкина-Палкина"}, {"text", "О'Нил"},
		{"text", " - "}, {"text", ""}, {"text", "группа ИС-21"}, {"text", "\u0130ZM\u0130R"},
		{"date", "01.02.2024"}, {"", "значение"}, {"IIN", "900515300018"},
	} {
		vectors.Normalize = append(vectors.Normalize, normalizeVector{Kind: sample[0], Value: sample[1], Normalized: EDMNormalize(sample[0], sample[1])})
	}

	for _, sample := range [][2]string{
		{"iin", "900515300018"}, {"phone", "7011234567"}, {"number", "20240042"}, {"email", "ivanov.p@kaztbu.edu.kz"}, {"text", "иванов петр"}, {"text", "иванов"}, {"text", ""}, {"other", "значение"},
	} {
		vectors.Keyed = append(vectors.Keyed, keyedVector{Kind: sample[0], Normalized: sample[1], Hash: fmt.Sprintf("%016x", EDMHash(key, sample[0], sample[1]))})
	}

	for _, text := range []string{
		"",
		"Список: Иванов, ИИН 900515300018, тел. 8 701 123 45 67. Петрова — без номера.",
		"Почта Ivanov.P@Kaztbu.Edu.KZ; договор № KZ-2024/0042 от 01.02.2024, сумма 1 250 000 тг.",
		"+7 (701) 123-45-67",
		"12 345 6 7890123456789012345678901234567890",
		"a@b.cd x@y почта@пример.рф first.last+tag@sub.example.org.",
		"Ёлкина Алия Серікқызы, группа ИС-21, зачётка 20210042",
		"одно",
	} {
		candidates := EDMCandidates(key, text)
		hashes := make([]uint64, 0, len(candidates))
		for h := range candidates {
			hashes = append(hashes, h)
		}
		vectors.Candidates = append(vectors.Candidates, shinglesVector{Text: text, Hashes: hexHashes(hashes)})
	}

	row := func(values ...[2]string) []uint64 {
		out := []uint64{}
		for _, v := range values {
			if v[1] == "" {
				out = append(out, 0)
				continue
			}
			normalized := EDMNormalize(v[0], v[1])
			if normalized == "" {
				t.Fatalf("the value %q is not a %s", v[1], v[0])
			}
			out = append(out, EDMHash(key, v[0], normalized))
		}
		return out
	}
	students := append(append(
		row([2]string{"iin", "900515300018"}, [2]string{"text", "Иванов"}, [2]string{"phone", "+77011234567"}),
		row([2]string{"iin", "880101400025"}, [2]string{"text", "Петрова"}, [2]string{"phone", ""})...),
		row([2]string{"iin", "950201300123"}, [2]string{"text", "Ёлкина Алия"}, [2]string{"phone", "8 (705) 111-22-33"})...)
	staff := append(append(
		row([2]string{"email", "Ivanov.P@kaztbu.edu.kz"}, [2]string{"number", "KZ-2024/0042"}),
		row([2]string{"email", "dean@kaztbu.edu.kz"}, [2]string{"number", "2024/0043"})...),
		row([2]string{"email", ""}, [2]string{"number", "20240044"})...)
	sets := []ActiveContentSet{
		{ID: "0b5a7c1e-0000-4000-8000-000000000001", Kind: "fingerprint", Name: "Положение о ПДн", Hashes: Shingles(sampleReference)},
		{ID: "0b5a7c1e-0000-4000-8000-000000000002", Kind: "fingerprint", Name: "Устав", Hashes: Shingles(second)},
		{ID: "0b5a7c1e-0000-4000-8000-000000000003", Kind: "edm", Name: "Студенты", Hashes: students, Columns: 3, MinimumFields: 2},
		{ID: "0b5a7c1e-0000-4000-8000-000000000004", Kind: "edm", Name: "Сотрудники", Hashes: staff, Columns: 2, MinimumFields: 1},
		{ID: "0b5a7c1e-0000-4000-8000-000000000005", Kind: "edm", Name: "Сотрудники, оба поля", Hashes: staff, Columns: 2, MinimumFields: 5},
		{ID: "0b5a7c1e-0000-4000-8000-000000000006", Kind: "edm", Name: "Студенты, любое поле", Hashes: students, Columns: 3, MinimumFields: 0},
		{ID: "0b5a7c1e-0000-4000-8000-000000000007", Kind: "fingerprint", Name: "Пустой документ", Hashes: []uint64{}},
	}
	list := []M{}
	for _, set := range sets {
		list = append(list, M{"id": set.ID, "kind": set.Kind, "name": set.Name, "columns": set.Columns, "minimum_fields": set.MinimumFields, "hashes": PackHashes(set.Hashes)})
	}
	vectors.Answer = M{"version": "c2V0cy12ZWN0b3Jz", "sets": list, "edm_key": base64.StdEncoding.EncodeToString(key)}

	words := strings.Fields(sampleReference)
	match := func(name, text string) {
		counts := map[string]int{}
		for _, item := range MatchContentSets(text, key, sets) {
			counts[item["id"].(string)] = int(item["count"].(float64))
		}
		vectors.Matches = append(vectors.Matches, matchVector{Name: name, Text: text, Counts: counts})
	}
	match("a whole copy of a reference document inside a letter", "Сопроводительное письмо. "+sampleReference+" С уважением, отдел кадров.")
	match("half of a document in capitals with other punctuation", strings.ToUpper(strings.Join(words[:len(words)/2], " ; ")))
	match("the last third of a document", strings.Join(words[len(words)*2/3:], " "))
	match("two documents in one text", second+"\n\n"+sampleReference)
	match("a document with every ё written е and line ends for spaces", strings.ReplaceAll(strings.ReplaceAll(second, "ё", "е"), " ", "\n"))
	match("a few words of a document", "Положение о защите персональных данных обучающихся")
	match("a row of an export found by IIN and surname", "Список: Иванов, ИИН 900515300018, тел. 8 701 123 45 67. Петрова — без номера.")
	match("rows found by one value each", "Петрова; Ёлкина Алия; 880101400025")
	match("a row found by phone and name in another form", "ЕЛКИНА  АЛИЯ, +7 705 111 22 33")
	match("staff found by address and by number", "Пишите: IVANOV.P@KAZTBU.EDU.KZ. Договоры 2024/0043 и 20240044.")
	match("a number of an export inside a longer number", "120240042, 202400431")
	match("a document and rows together", sampleReference+" Приложение: Иванов 900515300018, dean@kaztbu.edu.kz, 2024-0043.")
	match("a text that holds nothing of the sets", "Расписание занятий на осенний семестр: понедельник, среда, пятница. Аудитория 204.")
	match("an empty text", "")
	match("a text of spaces only", " \n\t ")
	return vectors
}

func TestSetsVectors(t *testing.T) {
	vectors := buildSetsVectors(t)
	found := map[string]bool{}
	for _, match := range vectors.Matches {
		for id := range match.Counts {
			found[strings.SplitN(id, ":", 2)[0]] = true
		}
	}
	if !found["fingerprint"] || !found["edm"] {
		t.Fatalf("the vectors find %v", found)
	}
	if got := vectors.Matches[0].Counts[FingerprintPrefix+"0b5a7c1e-0000-4000-8000-000000000001"]; got != 100 {
		t.Fatalf("a whole copy gave %d %%", got)
	}
	if got := fmt.Sprintf("%d:%s:%s", len(vectors.Shingles[0].Hashes), vectors.Shingles[0].Hashes[0], vectors.Shingles[0].Hashes[len(vectors.Shingles[0].Hashes)-1]); got != crossShingles {
		t.Fatalf("cross-check of shingles changed: %s", got)
	}
	writeVectors(t, "sets-vectors.json", vectors)
}
