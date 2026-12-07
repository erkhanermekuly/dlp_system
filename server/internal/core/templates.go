package core

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
)

// Ready-made policies. A new installation protects from the first minute: the server brings a small set of policies
// that an administrator would otherwise have to compose by hand, publish and confirm. They are ordinary policies
// afterwards: each can be edited, paused or archived, and a policy the administrator removed is not brought back.

// PolicyTemplate is one ready-made policy.
type PolicyTemplate struct {
	Key    string       `json:"key"`
	Why    string       `json:"why"` // what it protects against, in one line for the administrator
	Config PolicyConfig `json:"policy"`
	// Revision grows when the delivery changes the policy. An installation whose policy is still the one the
	// delivery made (never edited, in force) is brought to the new revision; an edited one is left alone.
	Revision int `json:"revision"`
	// Was lists the names the policy had in earlier revisions: how a policy made by the delivery is recognised.
	Was []string `json:"-"`
	// Optional: not part of the set an installation starts with. It is made only when the administrator asks for
	// it by its key, and as a draft: such a policy needs its scope before it may come into force.
	Optional bool `json:"optional"`
}

const (
	templatesKey         = "policy_templates"          // key of the template → id of the policy made from it (or covering it)
	templateRevisionsKey = "policy_template_revisions" // key of the template → revision the installation has
)

func template(key, name, why string, change func(*PolicyConfig)) PolicyTemplate {
	config := DefaultPolicy()
	config.Name, config.Description = name, why
	config.Channel, config.Condition, config.Mode, config.Severity = "file", "classifier", "block", "high"
	// Every removable medium, the allowed ones too: an opened medium is still not a way out for personal data.
	config.Location, config.InspectContent, config.CreateIncident, config.NotifyUser = "removable", true, true, true
	change(&config)
	return PolicyTemplate{Key: key, Why: why, Config: config, Revision: 1}
}

// onMedia makes a ready-made policy that takes files with a classifier off removable media. Revision 2: the rule
// applies to every removable medium (revision 1 spared the trusted ones).
func onMedia(key, name, classifier, why string) PolicyTemplate {
	item := template(key, name, why, func(p *PolicyConfig) { p.Value = classifier })
	item.Revision = 2
	return item
}

// ibanInBrowser: a bank account does not go to a site, except to the university — an invoice carries its account
// (decision of the owner of 24.11.2026). Revision 2: the exception of the university.
func ibanInBrowser() PolicyTemplate {
	item := browser("web_iban_block", "Банковские счета при отправке через браузер: блокировка", "iban_kz",
		"Файл, письмо или текст с банковским счётом KZ IBAN не уходит на сайт, в мессенджер или ИИ-сервис; допускается только на адреса и сайты университета (счета-фактуры).")
	item.Config.Exceptions = []string{University}
	item.Revision = 2
	return item
}

// onScreen makes a ready-made policy that takes away a screenshot with a classifier on it (decision of the owner of
// 24.11.2026: personal data, cards and bank accounts must not be screenshotted).
func onScreen(key, name, classifier, why string) PolicyTemplate {
	return template(key, name, why, func(p *PolicyConfig) { p.Channel, p.Location, p.Value = "screen", "any", classifier })
}

func onClipboard(key, name, classifier, why string) PolicyTemplate {
	return template(key, name, why, func(p *PolicyConfig) { p.Channel, p.Location, p.Value = "clipboard", "any", classifier })
}

func onDownload(key, name, classifier, why string) PolicyTemplate {
	return template(key, name, why, func(p *PolicyConfig) { p.Channel, p.Location, p.Value = "download", "any", classifier })
}

// browser makes a ready-made policy that refuses files with a classifier on their way to a site.
func browser(key, name, classifier, why string) PolicyTemplate {
	return template(key, name, why, func(p *PolicyConfig) { p.Channel, p.Location, p.Value = "web", "any", classifier })
}

// aiServices makes an optional ready-made policy for the AI services only — their sites in a browser and their
// desktop applications: stricter than the rules for every site, so it is offered as a draft the administrator
// reads, adjusts and publishes.
func aiServices(key, name, why string, change func(*PolicyConfig)) PolicyTemplate {
	item := template(key, name, why, func(p *PolicyConfig) {
		p.Channel, p.Location, p.Sites = "web", "any", []string{CategoryPrefix + "ai"}
		change(p)
	})
	item.Optional = true
	return item
}

// forMail makes an optional ready-made policy for the letters the mail server asks about (EM-01 … EM-03): it acts only
// once a mail server is connected (Почтовые сервисы → Проверка писем), so it is offered as a draft.
func forMail(key, name, why string, change func(*PolicyConfig)) PolicyTemplate {
	item := template(key, name, why, func(p *PolicyConfig) {
		p.Channel, p.Location, p.NotifyUser = "email", "any", false
		change(p)
	})
	item.Optional = true
	return item
}

// University is the domain of the university: memos and invoices may go only to it (exception «@kaztbu.edu.kz»:
// letters only to its addresses, files only to its sites). Another university replaces it in these templates.
const University = "@kaztbu.edu.kz"

// Forbidden content and documents of the university (decision of the owner of 24.11.2026): pornography, gambling and
// lotteries, advertising and promotions are refused everywhere; memos and invoices go only inside the university.
// Words are matched as a person writes them in Russian, Kazakh and English; the expressions keep to whole words where
// a short word is part of others («акция» in «транзакция»). They work in RE2 (server) and in the regex of the agent.
type forbiddenContent struct {
	key, name, why, condition, value, severity string
	inside                                     bool // allowed to the university: «@kaztbu.edu.kz»
}

var forbiddenContents = []forbiddenContent{
	{"adult", "Порнографические материалы", "Порнографические и эротические материалы: тексты, файлы, ссылки на такие сайты.", "keyword",
		"порно,porn,эротик,erotic,nsfw,onlyfans,нюдсы,nudes,интим-фото,интим фото,секс-видео,sex video,xvideos,pornhub,xhamster,brazzers", "high", false},
	{"gambling", "Казино, ставки и лотереи", "Казино, букмекеры, ставки, игровые автоматы, лотереи и розыгрыши «вы выиграли».", "keyword",
		"казино,casino,ставки на спорт,спорттық бәс,букмекер,bookmaker,betting,1xbet,olimpbet,fonbet,джекпот,jackpot,фриспин,free spins,лотере,lottery,розыгрыш призов,вы выиграли,you have won,ұтыс ойын,құмар ойын,игровой автомат,игровые автоматы", "high", false},
	{"ads", "Реклама и акции", "Реклама, промокоды, распродажи и акции. Слова можно изменить: условие — регулярное выражение по целым словам.", "regex",
		`(?:^|[^\p{L}\p{N}])(?:реклам\p{L}*|промокод\p{L}*|промо-код\p{L}*|распродаж\p{L}*|акци(?:я|и|ю|ей|ях|ям|ями)|жарнам\p{L}*|advertis\p{L}*|promo\s?code\p{L}*)(?:[^\p{L}\p{N}]|$)`, "medium", false},
	{"memo", "Служебные записки: только внутри университета", "Служебная записка уходит только на адреса и сайты университета (kaztbu.edu.kz); наружу, в ИИ-сервисы, мессенджеры и на носители — нет.", "regex",
		`служебн\p{L}*\s+записк\p{L}*|қызметтік\s+(?:жазба|хат)\p{L}*|internal\s+memo\p{L}*|memorandum`, "medium", true},
	{"invoice", "Счета-фактуры: только внутри университета", "Счёт-фактура (ЭСФ) уходит только на адреса и сайты университета (kaztbu.edu.kz); наружу, в ИИ-сервисы, мессенджеры и на носители — нет.", "regex",
		`сч[её]т\p{L}*[\s-]*фактур\p{L}*|шот[\s-]*фактур\p{L}*|(?:^|[^\p{L}\p{N}])эсф(?:[^\p{L}\p{N}]|$)|invoice`, "medium", true},
}

// forbiddenTemplates makes the rules of the forbidden content for removable media and for sending through the
// browser (web mail, messengers, AI services and their desktop applications, cloud drives); mail adds its own drafts.
func forbiddenTemplates(mailToo bool) []PolicyTemplate {
	var out []PolicyTemplate
	for _, item := range forbiddenContents {
		item := item
		set := func(p *PolicyConfig) { p.Condition, p.Value, p.Severity = item.condition, item.value, item.severity }
		if !mailToo {
			out = append(out,
				template("removable_"+item.key+"_block", item.name+" на съёмном носителе: блокировка", item.why+" Файл с ними на съёмном носителе убирается в карантин.", set),
				template("web_"+item.key+"_block", item.name+" при отправке через браузер: блокировка", item.why+" Не уходят на сайты, в веб-почту, мессенджеры и ИИ-сервисы.",
					func(p *PolicyConfig) {
						set(p)
						p.Channel, p.Location = "web", "any"
						if item.inside {
							p.Exceptions = []string{University}
						}
					}))
			continue
		}
		out = append(out, forMail("mail_"+item.key+"_block", item.name+" в письмах: блокировка", item.why, func(p *PolicyConfig) {
			set(p)
			if item.inside {
				p.Exceptions = []string{University}
			}
		}))
	}
	return out
}

// PolicyTemplates lists the ready-made policies. The classifiers are the ones the Windows agent recognises itself.
func PolicyTemplates() []PolicyTemplate {
	closed := template("usb_untrusted_alert", "Съёмные носители без разрешения: блокировка",
		"Съёмный носитель, не разрешённый на этом компьютере, сразу извлекается. Доступ открывает специалист ИБ: для этого носителя, на этом компьютере, на срок — обычно по запросу, который человек отправляет с компьютера.",
		func(p *PolicyConfig) {
			p.Channel, p.Condition, p.Value, p.Mode, p.Location, p.Severity = "usb", "untrusted", "", "block", "any", "medium"
			p.InspectContent, p.CreateIncident, p.NotifyUser = false, false, true
		})
	closed.Revision, closed.Was = 2, []string{"Недоверенный USB-носитель: предупреждение"}
	// Desktop messengers (MS-03). Where the rule applies the programs stop working, and the requirement speaks of the
	// computers of some departments: the administrator names them in the draft and publishes it.
	ban := template("app_messengers_block", "Запрет настольных мессенджеров",
		"Настольные Telegram, WhatsApp, Viber и Signal закрываются при запуске, каждый запуск попадает в инцидент. Политика добавляется черновиком: укажите подразделения или группы, где мессенджеры запрещены, и опубликуйте — без области она действует на всех компьютерах.",
		func(p *PolicyConfig) {
			p.Channel, p.Condition, p.Value, p.Location, p.InspectContent = "app", "application", "telegram,whatsapp,viber,signal", "any", false
		})
	ban.Optional = true
	// Browsers the DLP extension does not manage (WB-06): files and text reach sites only through Chrome and Edge,
	// where the extension checks them. Tor Browser runs as firefox.exe, Yandex Browser as browser.exe.
	browsers := template("app_unmanaged_browsers_block", "Запрет браузеров без расширения DLP",
		"Firefox, Opera, Яндекс Браузер, Brave, Vivaldi, Tor Browser и другие браузеры, которыми расширение DLP не управляет, закрываются при запуске: на сайты файлы и текст уходят только через Chrome и Edge, где их проверяет расширение. Политика добавляется черновиком: укажите подразделения, где это нужно, и опубликуйте.",
		func(p *PolicyConfig) {
			p.Channel, p.Condition, p.Location, p.InspectContent = "app", "application", "any", false
			p.Value = "firefox.exe,opera.exe,browser.exe,brave.exe,vivaldi.exe,waterfox.exe,librewolf.exe,palemoon.exe,seamonkey.exe,chromium.exe,iexplore.exe,maxthon.exe"
		})
	browsers.Optional = true
	// Desktop applications of AI services. Their launches are registered from the first day: who uses which
	// assistant on which computer. What is pasted into them is judged by the rules for the sites of the services.
	aiLaunches := template("app_ai_audit", "ИИ-приложения на компьютере: учёт запусков",
		"Каждый запуск настольного ИИ-приложения — ChatGPT, Codex, Claude, Microsoft Copilot, Perplexity, DeepSeek — попадает в журнал событий: кто, на каком компьютере, какое приложение. Сами приложения продолжают работать; текст, файлы и снимки экрана, которые в них вставляют, проверяются политиками канала «Веб и облака». Агент 0.9.3 и новее.",
		func(p *PolicyConfig) {
			p.Channel, p.Condition, p.Value, p.Mode, p.Location, p.Severity = "app", "application", strings.Join(AIApplications, ","), "audit", "any", "low"
			p.InspectContent, p.CreateIncident, p.NotifyUser = false, false, false
		})
	aiBan := template("app_ai_block", "Запрет настольных ИИ-приложений",
		"Настольные ChatGPT, Codex, Claude, Microsoft Copilot, Perplexity и DeepSeek закрываются при запуске: с ИИ-сервисами работают в браузере, где расширение DLP проверяет и набранный текст, и вставку, и файлы. Вместе с приложениями закрываются одноимённые программы командной строки (claude.exe, codex.exe). Политика добавляется черновиком: укажите подразделения или группы и опубликуйте.",
		func(p *PolicyConfig) {
			// The same programs as the rule that registers them, named in another order: a rule that closes is not
			// the rule that watches, and must not be taken for one the installation already has.
			banned := slices.Clone(AIApplications)
			slices.Reverse(banned)
			p.Channel, p.Condition, p.Value, p.Location, p.InspectContent = "app", "application", strings.Join(banned, ","), "any", false
		})
	aiBan.Optional = true
	// Screenshot programs that send the picture straight to their servers (Lightshot to prnt.sc, Gyazo, Joxi…) and
	// those that store it past the screenshot folder: the agent cannot read what never reaches the clipboard or that
	// folder, so they are closed at their start; the tools of Windows stay, under the rules of screenshots.
	shooters := template("app_screenshot_tools_block", "Сторонние программы снимков экрана: запрет",
		"Lightshot, Gyazo, ShareX, Greenshot, Snagit, Joxi, Monosnap, Flameshot, PicPick, Screenpresso закрываются при запуске: многие из них сразу отправляют снимок в интернет, мимо проверки. Снимки делают инструменты Windows (PrintScreen, Win+Shift+S, «Ножницы»), и снимок с персональными данными, картой или счётом агент убирает. Агент 0.9.6 и новее.",
		func(p *PolicyConfig) {
			p.Channel, p.Condition, p.Location, p.InspectContent = "app", "application", "any", false
			p.Value = "lightshot.exe,gyazo.exe,gyazowin.exe,sharex.exe,greenshot.exe,snagit32.exe,snagiteditor.exe,joxi.exe,monosnap.exe,flameshot.exe,picpick.exe,screenpresso.exe"
		})
	list := []PolicyTemplate{
		onMedia("removable_iin_block", "ИИН на съёмном носителе: блокировка", "kz_iin",
			"Файл с ИИН, записанный на съёмный носитель, убирается с носителя в карантин на компьютере — и на носителе, к которому открыт доступ."),
		onMedia("removable_iban_block", "Банковские счета на съёмном носителе: блокировка", "iban_kz",
			"Файл с банковским счётом KZ IBAN, записанный на съёмный носитель, убирается в карантин."),
		onMedia("removable_card_block", "Номера платёжных карт на съёмном носителе: блокировка", "payment_card",
			"Файл с номером платёжной карты, записанный на съёмный носитель, убирается в карантин."),
		onMedia("removable_credentials_block", "Пароли и ключи на съёмном носителе: блокировка", "credentials",
			"Файл с паролями, ключами API или приватными ключами, записанный на съёмный носитель, убирается в карантин."),
		onMedia("removable_eds_key_block", "Ключи ЭЦП на съёмном носителе: блокировка", EDSKeyClassifier,
			"Ключ ЭЦП (.p12, .pfx НУЦ РК), хранилище ключей или закрытый ключ, записанный на съёмный носитель, убирается в карантин. Файл узнаётся по содержимому, переименование не помогает."),
		onMedia("removable_id_document_block", "Удостоверения личности и паспорта на съёмном носителе: блокировка", "kz_id_document",
			"Удостоверение личности или паспорт — документ, фото или скан — на съёмном носителе убирается в карантин. Текст на фото и сканах агент 0.7.1 и новее распознаёт сам."),
		onMedia("removable_confidential_block", "Документы с грифом на съёмном носителе: блокировка", "confidential_marker",
			"Файл с грифом конфиденциальности («Конфиденциально», «Для служебного пользования», «Құпия»), записанный на съёмный носитель, убирается в карантин."),
		// Medical data and medical insurance (decision of the owner of 25.11.2026): refused on every channel.
		onMedia("removable_medical_block", "Медицинские сведения на съёмном носителе: блокировка", "medical_data",
			"Медицинская справка, карта или заключение, диагноз, история болезни, лист нетрудоспособности, справка об инвалидности, полис медицинского страхования — документ, фото или скан — на съёмном носителе убирается в карантин."),
		template("removable_encrypted_block", "Зашифрованные архивы и документы на съёмном носителе: блокировка",
			"Архив ZIP, RAR, 7z или документ Word, Excel, PDF с паролем нельзя проверить: на съёмном носителе он убирается в карантин. Агент 0.8.0 и новее.",
			func(p *PolicyConfig) { p.Condition, p.Value = "uninspected", "encrypted" }),
		// Every photo and scan is looked at (decision of the owner of 25.11.2026): a file with a picture nobody could
		// read does not pass as inspected.
		template("removable_unread_picture_block", "Фото и сканы, которые не удалось проверить, на съёмном носителе: блокировка",
			"Агент читает текст на каждом фото и скане. Файл, в котором картинку или страницу скана прочитать не удалось — формат не открывается (HEIC, JPEG 2000, DjVu), страниц больше, чем проверяется за отведённое время, или нет распознавания текста, — на съёмном носителе убирается в карантин. Фото без текста проверены и не задерживаются. Агент 0.9.9 и новее.",
			func(p *PolicyConfig) { p.Condition, p.Value = "uninspected", "unread_picture,ocr_unavailable" }),
		template("removable_student_records_alert", "Учебные ведомости на съёмном носителе: предупреждение",
			"Ведомости и списки студентов на съёмном носителе: инцидент для проверки, без блокировки.",
			func(p *PolicyConfig) {
				p.Value, p.Mode, p.Severity, p.NotifyUser = "student_records", "alert", "medium", false
			}),
		template("removable_write_audit", "Запись на съёмный носитель: учёт",
			"Каждый файл, записанный на съёмный носитель, попадает в журнал событий: кто, что, на какой носитель.",
			func(p *PolicyConfig) {
				p.Condition, p.Value, p.Mode, p.Severity = "any", "", "audit", "low"
				p.InspectContent, p.CreateIncident, p.NotifyUser = false, false, false
			}),
		browser("web_iin_block", "ИИН при отправке через браузер: блокировка", "kz_iin",
			"Файл с ИИН не уходит на сайт: веб-мессенджер, почту, облачный диск. Его останавливает расширение браузера."),
		ibanInBrowser(),
		browser("web_card_block", "Номера платёжных карт при отправке через браузер: блокировка", "payment_card",
			"Файл с номером платёжной карты не уходит на сайт."),
		browser("web_credentials_block", "Пароли и ключи при отправке через браузер: блокировка", "credentials",
			"Файл с паролями, ключами API или приватными ключами не уходит на сайт."),
		browser("web_eds_key_block", "Ключи ЭЦП при отправке через браузер: блокировка", EDSKeyClassifier,
			"Ключ ЭЦП (.p12, .pfx НУЦ РК), хранилище ключей или закрытый ключ не уходит на сайт, как бы файл ни назывался."),
		browser("web_id_document_block", "Удостоверения личности и паспорта при отправке через браузер: блокировка", "kz_id_document",
			"Удостоверение личности или паспорт — документ, фото или скан — не уходит на сайт: веб-мессенджер, почту, облачный диск. Текст на фото и сканах агент 0.7.1 и новее распознаёт сам."),
		browser("web_confidential_block", "Документы с грифом при отправке через браузер: блокировка", "confidential_marker",
			"Файл с грифом конфиденциальности не уходит на сайт."),
		browser("web_medical_block", "Медицинские сведения при отправке через браузер: блокировка", "medical_data",
			"Медицинская справка, карта или заключение, диагноз, история болезни, лист нетрудоспособности, справка об инвалидности, полис медицинского страхования — документ, фото или скан — не уходит на сайт: веб-почту, мессенджер, облачный диск, ИИ-сервис. То же для текста письма и сообщения."),
		template("web_encrypted_block", "Зашифрованные архивы и документы при отправке через браузер: блокировка",
			"Архив или документ с паролем нельзя проверить, поэтому он не уходит на сайт: веб-мессенджер, почту, облачный диск. Агент 0.8.0 и новее.",
			func(p *PolicyConfig) {
				p.Channel, p.Location, p.Condition, p.Value = "web", "any", "uninspected", "encrypted"
			}),
		template("web_unread_picture_block", "Фото и сканы, которые не удалось проверить, при отправке через браузер: блокировка",
			"Агент читает текст на каждом фото и скане. Файл, в котором картинку или страницу скана прочитать не удалось — формат не открывается (HEIC, JPEG 2000, DjVu), страниц больше, чем проверяется за отведённое время, или нет распознавания текста, — не уходит на сайт: веб-почту, мессенджер, облачный диск, ИИ-сервис. Фото без текста проверены и не задерживаются. Агент 0.9.9 и новее.",
			func(p *PolicyConfig) {
				p.Channel, p.Location, p.Condition, p.Value = "web", "any", "uninspected", "unread_picture,ocr_unavailable"
			}),
		template("web_upload_audit", "Отправка файлов через браузер: учёт",
			"Каждый файл, отправленный на сайт через браузер, попадает в журнал событий: кто, какой файл, на какой сайт.",
			func(p *PolicyConfig) {
				p.Channel, p.Condition, p.Value, p.Mode, p.Location, p.Severity = "web", "any", "", "audit", "any", "low"
				p.InspectContent, p.CreateIncident, p.NotifyUser = false, false, false
			}),
		onDownload("download_iin_block", "ИИН в скачанных файлах: блокировка", "kz_iin",
			"Агент перемещает скачанный файл с ИИН РК в карантин и показывает пользователю предупреждение."),
		onDownload("download_iban_block", "Банковские счета в скачанных файлах: блокировка", "iban_kz",
			"Агент перемещает скачанный файл с банковским счётом KZ IBAN в карантин и показывает пользователю предупреждение."),
		onDownload("download_card_block", "Номера платёжных карт в скачанных файлах: блокировка", "payment_card",
			"Агент перемещает скачанный файл с номером платёжной карты в карантин и показывает пользователю предупреждение."),
		onDownload("download_id_document_block", "Удостоверения личности и паспорта в скачанных файлах: блокировка", "kz_id_document",
			"Агент перемещает скачанное удостоверение личности или паспорт в карантин и показывает пользователю предупреждение."),
		onDownload("download_confidential_block", "Документы с грифом в скачанных файлах: блокировка", "confidential_marker",
			"Агент перемещает скачанный файл с грифом конфиденциальности в карантин и показывает пользователю предупреждение."),
		onScreen("screen_iin_block", "ИИН на снимках экрана: запрет", "kz_iin",
			"Снимок экрана, на котором виден ИИН (PrintScreen, Win+Shift+S, «Ножницы», любая программа), агент убирает из буфера обмена и из папки «Снимки экрана»: вставить или отправить его нельзя. Агент 0.9.6 и новее."),
		onScreen("screen_id_document_block", "Удостоверения личности и паспорта на снимках экрана: запрет", "kz_id_document",
			"Снимок экрана с удостоверением личности или паспортом убирается из буфера обмена и из папки «Снимки экрана». Агент 0.9.6 и новее."),
		onScreen("screen_card_block", "Номера платёжных карт на снимках экрана: запрет", "payment_card",
			"Снимок экрана с номером платёжной карты убирается из буфера обмена и из папки «Снимки экрана». Агент 0.9.6 и новее."),
		onScreen("screen_iban_block", "Банковские счета на снимках экрана: запрет", "iban_kz",
			"Снимок экрана с банковским счётом KZ IBAN убирается из буфера обмена и из папки «Снимки экрана». Агент 0.9.6 и новее."),
		onScreen("screen_credentials_block", "Пароли и ключи на снимках экрана: запрет", "credentials",
			"Снимок экрана с паролем, ключом API или приватным ключом убирается из буфера обмена и из папки «Снимки экрана». Агент 0.9.6 и новее."),
		onScreen("screen_medical_block", "Медицинские сведения на снимках экрана: запрет", "medical_data",
			"Снимок экрана, на котором видны медицинские сведения — справка, диагноз, лист нетрудоспособности, полис медицинского страхования, — убирается из буфера обмена и из папки «Снимки экрана». Агент 0.9.9 и новее."),
		onClipboard("clipboard_iin_block", "ИИН в буфере обмена: блокировка", "kz_iin",
			"Агент удаляет из буфера обмена текст с ИИН РК из любого приложения. Требуется агент Windows 0.9.12 или новее."),
		onClipboard("clipboard_id_document_block", "Удостоверения личности и паспорта в буфере обмена: блокировка", "kz_id_document",
			"Текст с номером удостоверения личности или паспорта РК удаляется из буфера обмена. Требуется агент Windows 0.9.12 или новее."),
		onClipboard("clipboard_phone_block", "Телефоны РК в буфере обмена: блокировка", "kz_phone",
			"Текст с номером телефона РК удаляется из буфера обмена. Требуется агент Windows 0.9.12 или новее."),
		onClipboard("clipboard_iban_block", "Банковские счета в буфере обмена: блокировка", "iban_kz",
			"Текст с банковским счётом KZ IBAN удаляется из буфера обмена. Требуется агент Windows 0.9.12 или новее."),
		onClipboard("clipboard_card_block", "Номера платёжных карт в буфере обмена: блокировка", "payment_card",
			"Текст с номером платёжной карты удаляется из буфера обмена. Требуется агент Windows 0.9.12 или новее."),
		shooters,
		closed,
		aiLaunches,
		ban,
		browsers,
		aiBan,
		forMail("mail_iin_block", "ИИН в письмах: блокировка",
			"Письмо, в тексте или во вложении которого ИИН, почтовый сервер не отправляет: отправитель получает отказ с объяснением. Действует, когда подключён почтовый сервер (Почтовые сервисы → Проверка писем).",
			func(p *PolicyConfig) { p.Value = "kz_iin" }),
		forMail("mail_id_document_block", "Удостоверения личности и паспорта в письмах: блокировка",
			"Письмо с удостоверением личности или паспортом — в тексте, документе, на фото или скане — не отправляется.",
			func(p *PolicyConfig) { p.Value = "kz_id_document" }),
		forMail("mail_iban_block", "Банковские счета в письмах: блокировка", "Письмо с банковским счётом KZ IBAN не отправляется.",
			func(p *PolicyConfig) { p.Value = "iban_kz" }),
		forMail("mail_card_block", "Номера платёжных карт в письмах: блокировка", "Письмо с номером платёжной карты не отправляется.",
			func(p *PolicyConfig) { p.Value = "payment_card" }),
		forMail("mail_credentials_block", "Пароли и ключи в письмах: блокировка", "Письмо с паролями, ключами API или приватными ключами не отправляется.",
			func(p *PolicyConfig) { p.Value = "credentials" }),
		forMail("mail_eds_key_block", "Ключи ЭЦП в письмах: блокировка",
			"Письмо, к которому приложен ключ ЭЦП (.p12, .pfx НУЦ РК), хранилище ключей или закрытый ключ, не отправляется: файл узнаётся по содержимому.",
			func(p *PolicyConfig) { p.Value = EDSKeyClassifier }),
		forMail("mail_confidential_block", "Документы с грифом в письмах: блокировка", "Письмо с грифом конфиденциальности в тексте или во вложении не отправляется.",
			func(p *PolicyConfig) { p.Value = "confidential_marker" }),
		forMail("mail_medical_block", "Медицинские сведения в письмах: блокировка",
			"Письмо с медицинскими сведениями — справкой, диагнозом, листом нетрудоспособности, полисом медицинского страхования — в тексте, документе, на фото или скане не отправляется.",
			func(p *PolicyConfig) { p.Value = "medical_data" }),
		forMail("mail_student_records_hold", "Учебные ведомости во внешних письмах: задержка до решения ИБ",
			"Письмо с ведомостями или списками студентов за пределы университета задерживается: специалист ИБ видит его в «Почта → Задержанные письма» и выпускает или отклоняет. Письма внутри университета (исключение «@kaztbu.edu.kz») уходят сразу — замените домен на свой.",
			func(p *PolicyConfig) {
				p.Value, p.Mode, p.Severity, p.Exceptions = "student_records", "approval", "medium", []string{"@kaztbu.edu.kz"}
			}),
		forMail("mail_unread_picture_hold", "Фото и сканы, которые не удалось проверить: задержка до решения ИБ",
			"Вложение, в котором картинку или страницу скана не удалось прочитать, нельзя считать проверенным: письмо задерживается до решения специалиста ИБ.",
			func(p *PolicyConfig) {
				p.Condition, p.Value, p.Mode, p.Severity = "uninspected", "unread_picture,ocr_unavailable", "approval", "medium"
			}),
		forMail("mail_encrypted_hold", "Зашифрованные вложения: задержка до решения ИБ",
			"Архив или документ с паролем во вложении нельзя проверить: письмо задерживается до решения специалиста ИБ.",
			func(p *PolicyConfig) {
				p.Condition, p.Value, p.Mode, p.Severity = "uninspected", "encrypted", "approval", "medium"
			}),
		aiServices("ai_personal_data_block", "Персональные данные в ИИ-сервисах: блокировка",
			"Текст, файл или снимок экрана, где упомянуты персональные данные («персональные данные», «дербес деректер», personal data), не уходит в ИИ-сервис — ни на сайт, ни в настольное приложение. ИИН, удостоверения, счета и карты останавливают политики для всех сайтов.",
			func(p *PolicyConfig) { p.Value = "personal_data_marker" }),
		aiServices("ai_student_records_block", "Учебные ведомости в ИИ-сервисах: блокировка",
			"Ведомости, списки студентов, зачётные книжки и транскрипты не уходят в ИИ-сервис — ни на сайт, ни в настольное приложение.",
			func(p *PolicyConfig) { p.Value = "student_records" }),
		aiServices("ai_phones_block", "Номера телефонов в ИИ-сервисах: блокировка",
			"Текст или файл с тремя и более номерами телефонов Казахстана (список людей, а не один контакт) не уходит в ИИ-сервис.",
			func(p *PolicyConfig) { p.Value, p.MinimumMatches, p.Severity = "kz_phone", 3, "medium" }),
		aiServices("ai_invoices_block", "Счета и платёжные документы в ИИ-сервисах: блокировка",
			"Счета на оплату, счета-фактуры, накладные, акты и платёжные поручения не уходят в ИИ-сервис. Слова можно изменить под документы университета.",
			func(p *PolicyConfig) {
				p.Condition = "keyword"
				p.Value = "счёт на оплату,счет на оплату,счёт-фактура,счет-фактура,эсф,платёжное поручение,платежное поручение,акт выполненных работ,накладная на отпуск,акт сверки,төлем шоты,шот-фактура,invoice"
			}),
		aiServices("ai_university_block", "Сведения об университете в ИИ-сервисах: блокировка",
			"Внутренние документы и сведения университета не уходят в ИИ-сервис: текст, файл или снимок экрана, где названы университет или его внутренние документы. Перед публикацией замените слова на свои: название университета, домен, виды внутренних документов.",
			func(p *PolicyConfig) {
				p.Condition = "keyword"
				p.Value = "казутб,kazutb,kaztbu,университет технологии и бизнеса,приказ ректора,служебная записка,учёный совет,ученый совет,штатное расписание,для служебного пользования"
			}),
	}
	// The forbidden content: in force after the rules of the browser, drafts for mail after the other drafts for mail.
	return insertAfter(insertAfter(list, "web_upload_audit", forbiddenTemplates(false)), "mail_encrypted_hold", forbiddenTemplates(true))
}

func insertAfter(list []PolicyTemplate, key string, more []PolicyTemplate) []PolicyTemplate {
	for i := range list {
		if list[i].Key == key {
			return append(append(append([]PolicyTemplate{}, list[:i+1]...), more...), list[i+1:]...)
		}
	}
	return append(list, more...)
}

// TemplateState says what became of a ready-made policy on this installation.
type TemplateState struct {
	PolicyTemplate
	PolicyID string `json:"policy_id"` // "" when it was never applied
	State    string `json:"state"`     // absent | active | draft | paused | archived | removed
}

func storedMap[T any](t *Tx, key string) (map[string]T, error) {
	out := map[string]T{}
	raw, found, err := GetSetting(t, key)
	if err != nil || !found {
		return out, err
	}
	return out, json.Unmarshal(raw, &out)
}

// PolicyTemplateStates lists the ready-made policies with their state here.
func PolicyTemplateStates(t *Tx) ([]TemplateState, error) {
	applied, err := storedMap[string](t, templatesKey)
	if err != nil {
		return nil, err
	}
	out := []TemplateState{}
	for _, item := range PolicyTemplates() {
		state := TemplateState{PolicyTemplate: item, PolicyID: applied[item.Key], State: "absent"}
		if state.PolicyID != "" {
			policy, err := Get[Policy](t, "SELECT * FROM policies WHERE id=?", state.PolicyID)
			if err != nil {
				return nil, err
			}
			state.State = "removed"
			if policy != nil {
				state.State = policy.Status
			}
		}
		out = append(out, state)
	}
	return out, nil
}

// publishTemplate stores the configuration as the current version of the policy, confirms it where a blocking or
// critical rule needs that, and publishes it.
func publishTemplate(t *Tx, policy *Policy, config *PolicyConfig, actor, key, action string) error {
	if err := Insert(t, "policy_versions", &PolicyVersion{ID: UID(), PolicyID: policy.ID, Version: policy.Version, Config: policy.Config, Author: actor, CreatedAt: Now()}); err != nil {
		return err
	}
	if err := SignedAudit(t, actor, action, policy.ID, M{"template": key, "version": policy.Version}); err != nil {
		return err
	}
	if config.Mode == "block" || config.Severity == "critical" {
		review := PolicyReview{ID: UID(), PolicyID: policy.ID, Version: policy.Version, Reviewer: actor, Comment: "Готовая политика поставки: условие и область действия заданы разработчиком", ReviewedAt: Now()}
		if err := Insert(t, "policy_reviews", &review); err != nil {
			return err
		}
		if err := SignedAudit(t, actor, "policy.reviewed", policy.ID, M{"version": policy.Version, "comment": review.Comment}); err != nil {
			return err
		}
	}
	if err := Publish(t, policy, actor); err != nil {
		return err
	}
	return SignedAudit(t, actor, "policy.active", policy.ID, M{"template": key, "version": policy.Version})
}

// draftTemplate stores an optional ready-made policy as a draft: the administrator gives it a scope, confirms and
// publishes it like a policy of their own.
func draftTemplate(t *Tx, policy *Policy, actor, key string) error {
	if err := Insert(t, "policy_versions", &PolicyVersion{ID: UID(), PolicyID: policy.ID, Version: policy.Version, Config: policy.Config, Author: actor, CreatedAt: Now()}); err != nil {
		return err
	}
	return SignedAudit(t, actor, "policy.created", policy.ID, M{"template": key, "version": policy.Version})
}

// ApplyPolicyTemplates creates, confirms and publishes the ready-made policies that were never applied here (all of
// the set an installation starts with, or the given keys), and brings the ones the delivery made, and nobody edited,
// to their current revision. An optional policy is made only when its key is given, and as a draft. A template whose
// rule an active policy already carries is counted as covered by it. It returns the names of the policies it published.
func ApplyPolicyTemplates(t *Tx, actor string, keys []string) ([]string, error) {
	applied, err := storedMap[string](t, templatesKey)
	if err != nil {
		return nil, err
	}
	revisions, err := storedMap[int](t, templateRevisionsKey)
	if err != nil {
		return nil, err
	}
	active, err := ActivePolicies(t, true)
	if err != nil {
		return nil, err
	}
	published := []string{}
	changed := false
	for _, item := range PolicyTemplates() {
		if len(keys) > 0 && !slices.Contains(keys, item.Key) || len(keys) == 0 && item.Optional {
			continue
		}
		config := item.Config
		if err := config.Validate(); err != nil {
			return nil, errors.New("ready-made policy " + item.Key + " is not valid")
		}
		if reason, err := BlockPublishError(t, &config); err != nil {
			return nil, err
		} else if reason != "" {
			return nil, errors.New("ready-made policy " + item.Key + " cannot be published: " + reason)
		}
		if id := applied[item.Key]; id != "" {
			// Applied before. A newer revision replaces the policy only while it is still the delivery's own.
			if revisions[item.Key] >= item.Revision {
				continue
			}
			revisions[item.Key], changed = item.Revision, true
			policy, err := Get[Policy](t, "SELECT * FROM policies WHERE id=?"+t.ForUpdate(), id)
			if err != nil {
				return nil, err
			}
			untouched := policy != nil && policy.Version == 1 && policy.Status == "active" && (policy.Name == config.Name || slices.Contains(item.Was, policy.Name))
			if !untouched || item.Revision == 1 {
				continue
			}
			policy.Version, policy.Name, policy.Config, policy.UpdatedAt = 2, config.Name, ToJSON(config), Now()
			if err := Update(t, "policies", policy); err != nil {
				return nil, err
			}
			if err := publishTemplate(t, policy, &config, actor, item.Key, "policy.template_updated"); err != nil {
				return nil, err
			}
			published = append(published, config.Name)
			continue
		}
		covered := ""
		for i := range active {
			candidate := &active[i].Config
			if config.BlocksClipboard() && !candidate.BlocksClipboard() {
				continue
			}
			if config.SameRule(candidate) {
				covered = active[i].ID
			}
		}
		changed = true
		if covered != "" {
			applied[item.Key] = covered
			continue
		}
		policy := Policy{ID: UID(), Name: config.Name, Status: "active", Version: 1, Config: ToJSON(config), UpdatedAt: Now()}
		if item.Optional {
			policy.Status = "draft"
		}
		if err := Insert(t, "policies", &policy); err != nil {
			return nil, err
		}
		applied[item.Key], revisions[item.Key] = policy.ID, item.Revision
		if item.Optional {
			if err := draftTemplate(t, &policy, actor, item.Key); err != nil {
				return nil, err
			}
			continue
		}
		if err := publishTemplate(t, &policy, &config, actor, item.Key, "policy.created"); err != nil {
			return nil, err
		}
		published = append(published, config.Name)
	}
	if !changed {
		return published, nil
	}
	if err := PutSetting(t, templatesKey, applied); err != nil {
		return nil, err
	}
	if err := PutSetting(t, templateRevisionsKey, revisions); err != nil {
		return nil, err
	}
	return published, SignedAudit(t, actor, "policy.templates_applied", "", M{"published": published})
}
