package core

import "testing"

// An ИИН is told by its shape, whatever its control digit: in a letter, in a file, in the text read on a picture. The
// same vectors as the rspamd module (deploy/mail/rspamd/dlp.lua, M.selftest) and the agent
// (agent/crates/dlp-core/src/content.rs). Every number is made up.
func TestAnIINByItsShape(t *testing.T) {
	for text, want := range map[string]int{
		"ИИН 900515300018 в тексте":                      1,
		"ИИН 900515300017 с неверной контрольной цифрой": 1,
		"060613555222": 1,
		"ИИН 060613 555221 через пробел":           1,
		"ИИН 0606-1355-5221 через дефисы":          1,
		"ИИН 060613555221 2 экз.":                  1,
		"БИН 180640021138":                         0,
		"Карта 4111 1111 1111 1111":                0,
		"Номер заказа 123456789012":                0,
		"Индексы 010000 050000":                    0,
		"Номер заказа 1234 5678 9012 3456":         0,
		"Тел. 8 727 250 10 20, +7 (701) 234-56-78": 0,
		"Срок: 2026-11-25 14:30":                   0,
		// Eleven digits: the ИИН of somebody born in 2000–2009 without the zero a spreadsheet dropped. The same ИИН
		// written both ways is one; a telephone number and any other number are none.
		"ИИН 60203550486":                                   1,
		"60203550486 и 060203550486":                        1,
		"6020 3550 486":                                     1,
		"Тел. 87011234567, 77011234567, 8 727 250 10 20":    0,
		"Номер заказа 12345678901":                          0,
		"060613555221 и снова 060613555221, и 060613555222": 2,
		// Digits inside a code — a UUID as it is, as a reader of pictures gives it, a hash — are no ИИН.
		"smoke-70520026-721d-48e5-a2a0-462cce379a4a.example.test": 0,
		"smoke-abbf4160-6cfb-4637-a6cc-d70118450183":              0,
		"зшоке-7ес421с1-аае5-4010-9441-414Ұ573е0934":              0,
		"commit a3f9c2d1b060613555222e4, a3f9c2d1b060613555221e4": 0,
		"snoke-6afld2e9-cétia-udlld-92bF-830604512680":            0,
		// A label beside the number is no code, and digits written together with a right control digit count anywhere.
		"ИИН060613555222г, ИС21-060613555223-v2":               2,
		"ИС-0606-1355-5222-v2":                                 1,
		"a3f9c2d1-060613555221.pdf, a3f9c2d1_060613555222.pdf": 2,
	} {
		if got := len(IINsByShape(text)); got != want {
			t.Errorf("%q: %d, want %d (%v)", text, got, want, IINsByShape(text))
		}
		// The detectors count the same: the shape is the rule of every channel, not of letters alone.
		if got := counted(text)["kz_iin"]; got != want {
			t.Errorf("the detectors on %q: %d, want %d", text, got, want)
		}
	}
	// What a reader of pictures gives: the number on a line of its own, in groups, after the words of the card.
	read := "РЕСПУБЛИКА КАЗАХСТАН\nУДОСТОВЕРЕНИЕ ЛИЧНОСТИ\nИИН\n0602 0355 0486\n"
	if got := counted(read)["kz_iin"]; got != 1 {
		t.Errorf("an ИИН in groups on a line of its own: %d", got)
	}
	// A БИН stays a БИН and is never taken for an ИИН.
	bin := withControl("10054000123")
	if got := counted("БИН " + bin); got["kz_bin"] != 1 || got["kz_iin"] != 0 {
		t.Errorf("a БИН: %v", got)
	}
}

// Medical data are told by the documents that carry them, in three languages and across the lines a picture is read
// in; the words of bookkeeping about medical insurance are no medical document.
func TestMedicalDataAndInsurance(t *testing.T) {
	for _, text := range []string{
		"МЕДИЦИНСКАЯ СПРАВКА форма 075/у",
		"Диагноз: острый бронхит",
		"Выписной эпикриз, история болезни № 1204",
		"Амбулаторная карта пациента",
		"Лист временной нетрудоспособности № 5561",
		"Больничный лист с 3 по 12 марта",
		"Справка об инвалидности, вторая группа инвалидности",
		"Заключение: медицинское\nзаключение о состоянии здоровья",
		"Полис обязательного социального\nмедицинского страхования (ОСМС)",
		"Полис добровольного медицинского страхования № 77",
		"Медицинская страховка сотрудника",
		"Страховой медицинский полис",
		"Медициналық анықтама",
		"Ауру тарихы",
		"Медициналық сақтандыру полисі",
		"Medical certificate of the student",
		"Health insurance card, sick leave from Monday",
	} {
		if counted(text)["medical_data"] == 0 {
			t.Errorf("no medical data found in %q", text)
		}
	}
	for _, text := range []string{
		"Взносы и отчисления на обязательное социальное медицинское страхование за октябрь",
		"Техническая диагностика оборудования",
		"Квота приёма для лиц с инвалидностью",
		"Анализ данных и результаты анализа",
		"Расписание занятий медицинского колледжа",
		"Страховой полис автомобиля",
	} {
		if n := counted(text)["medical_data"]; n != 0 {
			t.Errorf("%d medical findings in %q", n, text)
		}
	}
	// The other markers are found across a line break too, as a picture gives them.
	if got := counted("ДЛЯ СЛУЖЕБНОГО\nПОЛЬЗОВАНИЯ\nСписок\nстудентов группы\nперсональные\nданные"); got["confidential_marker"] != 1 || got["student_records"] != 1 || got["personal_data_marker"] != 1 {
		t.Errorf("markers across lines: %v", got)
	}
}
