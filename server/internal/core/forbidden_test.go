package core

import "testing"

func templateNamed(t *testing.T, key string) PolicyConfig {
	t.Helper()
	for _, item := range PolicyTemplates() {
		if item.Key == key {
			return item.Config
		}
	}
	t.Fatalf("no template %s", key)
	return PolicyConfig{}
}

// The rules of the forbidden content are valid policies, publishable as blocking, and find what they are for.
func TestForbiddenContentEverywhere(t *testing.T) {
	for _, item := range PolicyTemplates() {
		config := item.Config
		if err := config.Validate(); err != nil {
			t.Errorf("%s: %v", item.Key, err)
		}
	}
	cases := []struct {
		key, text string
		want      bool
	}{
		{"web_adult_block", "Смотри порно по ссылке", true},
		{"web_gambling_block", "Регистрируйся в казино, фриспины ждут", true},
		{"web_gambling_block", "Поздравляем, вы выиграли в лотерее!", true},
		{"web_ads_block", "Акция! Только сегодня скидки", true},
		{"web_ads_block", "Промокод на первый заказ", true},
		{"web_ads_block", "Оплата прошла, транзакция подтверждена. Редакция журнала.", false},
		{"web_ads_block", "Реакция на запрос и фракция совета", false},
		{"web_memo_block", "Служебная записка о командировке", true},
		{"web_memo_block", "Прошу рассмотреть служебную записку", true},
		{"web_memo_block", "Записка к экзамену", false},
		{"web_invoice_block", "Счёт-фактура № 125 от 20.11.2026", true},
		{"web_invoice_block", "Счета фактуры за октябрь", true},
		{"web_invoice_block", "Выписан ЭСФ для поставщика", true},
		{"web_invoice_block", "Эсфирь Иванова, отдел кадров", false},
	}
	for _, item := range cases {
		config := templateNamed(t, item.key)
		got := Evaluate(&config, "web.message", M{"text": item.text, "domain": "web.telegram.org", "recipients": []any{}}, false)["matched"] == true
		if got != item.want {
			t.Errorf("%s on %q: %v, want %v", item.key, item.text, got, item.want)
		}
	}
}

// Memos, invoices and bank accounts go only inside the university: a letter only to its addresses, a file only to its
// sites. The address of the university in the text of a letter spares nothing.
func TestOnlyInsideTheUniversity(t *testing.T) {
	memo := templateNamed(t, "web_memo_block")
	letter := func(recipients ...any) M {
		return M{"text": "Служебная записка. С уважением, ivanov@kaztbu.edu.kz", "domain": "mail.kaztbu.edu.kz", "recipients": recipients}
	}
	if Evaluate(&memo, "web.message", letter("someone@gmail.com"), false)["matched"] != true {
		t.Error("a memo to an outside address was spared by the address in its signature")
	}
	if Evaluate(&memo, "web.message", letter("dean@kaztbu.edu.kz", "hr@KAZTBU.edu.kz"), false)["matched"] == true {
		t.Error("a memo only to the university was refused")
	}
	if Evaluate(&memo, "web.message", letter("dean@kaztbu.edu.kz", "someone@gmail.com"), false)["matched"] != true {
		t.Error("a memo to the university and outside was spared")
	}
	if Evaluate(&memo, "web.message", letter("x@kaztbu.edu.kz.evil.com"), false)["matched"] != true {
		t.Error("a crafted domain was spared")
	}
	upload := func(domain string) M {
		return M{"filename": "записка.docx", "text": "Служебная записка", "domain": domain}
	}
	if Evaluate(&memo, "web.upload", upload("portal.kaztbu.edu.kz"), false)["matched"] == true {
		t.Error("a memo to a site of the university was refused")
	}
	for _, outside := range []string{"drive.google.com", "kaztbu.edu.kz.evil.com", "chatgpt.com"} {
		if Evaluate(&memo, "web.upload", upload(outside), false)["matched"] != true {
			t.Errorf("a memo to %s was spared", outside)
		}
	}
	// A message in a messenger has no recipients: the site of the messenger is never the university.
	if Evaluate(&memo, "web.message", M{"text": "Служебная записка", "domain": "mail.kaztbu.edu.kz", "recipients": []any{}}, false)["matched"] != true {
		t.Error("a letter without recipients was spared by its site")
	}
	iban := templateNamed(t, "web_iban_block")
	invoice := M{"text": "Счёт-фактура, IBAN KZ86125KZT5004100100", "domain": "mail.kaztbu.edu.kz", "recipients": []any{"buh@kaztbu.edu.kz"}, "classifications": []any{M{"id": "iban_kz", "count": float64(1)}}}
	if Evaluate(&iban, "web.message", invoice, false)["matched"] == true {
		t.Error("an invoice with its account to the university was refused")
	}
	invoice["recipients"] = []any{"partner@gmail.com"}
	if Evaluate(&iban, "web.message", invoice, false)["matched"] != true {
		t.Error("an account to an outside address was spared")
	}
	// Cards are refused everywhere, inside the university too.
	card := templateNamed(t, "web_card_block")
	if Evaluate(&card, "web.message", M{"text": "", "recipients": []any{"buh@kaztbu.edu.kz"}, "classifications": []any{M{"id": "payment_card", "count": float64(1)}}}, false)["matched"] != true {
		t.Error("a card to the university was spared")
	}
}
