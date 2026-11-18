package core

import (
	"regexp"
	"sort"
	"strings"
)

// Sites of a rule of the channel «Веб и облака» (ТЗ, WB-04): a rule may be limited to listed sites — domains and the
// categories below — and the sites a rule spares are its exceptions. A category is kept on the server only: the agent
// gets the rule with its categories expanded into domains («site_domains»), so the lists live in one place.

// SiteCategory is a list of the sites of one kind.
type SiteCategory struct {
	Key     string   `json:"key"`
	Name    string   `json:"name"`
	Domains []string `json:"domains"`
}

// SiteCategories are the categories the TZ names, with the sites used in Kazakhstan and the world.
var SiteCategories = []SiteCategory{
	{"cloud", "Облачные хранилища", []string{"drive.google.com", "docs.google.com", "onedrive.live.com", "1drv.ms", "sharepoint.com",
		"dropbox.com", "box.com", "icloud.com", "disk.yandex.ru", "disk.yandex.kz", "cloud.mail.ru", "mega.nz", "pcloud.com", "terabox.com"}},
	{"webmail", "Веб-почта", []string{"mail.google.com", "outlook.live.com", "outlook.office.com", "outlook.office365.com", "mail.yandex.ru",
		"mail.yandex.kz", "e.mail.ru", "mail.ru", "mail.yahoo.com", "proton.me", "mail.proton.me", "tuta.com", "gmx.com", "zoho.com"}},
	{"ai", "ИИ-сервисы", []string{"chatgpt.com", "chat.openai.com", "openai.com", "gemini.google.com", "aistudio.google.com", "claude.ai",
		"copilot.microsoft.com", "perplexity.ai", "chat.deepseek.com", "deepseek.com", "chat.mistral.ai", "poe.com", "huggingface.co",
		"giga.chat", "alice.yandex.ru", "chat.qwen.ai", "grok.com", "character.ai"}},
	{"filesharing", "Файлообменники", []string{"wetransfer.com", "we.tl", "sendspace.com", "mediafire.com", "4shared.com", "filemail.com",
		"transfer.sh", "file.io", "gofile.io", "anonfiles.com", "files.fm", "fex.net", "dropmefiles.com", "rapidgator.net", "uploaded.net"}},
	{"messengers", "Веб-мессенджеры", []string{"web.whatsapp.com", "web.telegram.org", "teams.microsoft.com", "teams.live.com", "app.slack.com",
		"discord.com", "vk.com", "web.max.ru", "messenger.com"}},
}

var domainShape = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

// CategoryPrefix marks a category among the sites of a rule: «category:cloud».
const CategoryPrefix = "category:"

// CheckSites cleans the sites of a rule: domains in lower case, known categories; "" or the problem.
func CheckSites(sites []string) ([]string, string) {
	out := []string{}
	seen := map[string]bool{}
	for _, site := range sites {
		site = strings.ToLower(strings.TrimSpace(site))
		site = strings.TrimPrefix(strings.TrimPrefix(site, "https://"), "http://")
		site = strings.TrimSuffix(strings.SplitN(site, "/", 2)[0], ".")
		if site == "" || seen[site] {
			continue
		}
		if key, isCategory := strings.CutPrefix(site, CategoryPrefix); isCategory {
			if categoryOf(key) == nil {
				return nil, "Неизвестная категория сайтов: " + key
			}
		} else if !domainShape.MatchString(site) {
			return nil, "Сайт указывается доменом, например drive.google.com: " + site
		}
		seen[site] = true
		out = append(out, site)
	}
	if len(out) > 200 {
		return nil, "Не больше 200 сайтов в одной политике"
	}
	return out, ""
}

func categoryOf(key string) *SiteCategory {
	for i := range SiteCategories {
		if SiteCategories[i].Key == key {
			return &SiteCategories[i]
		}
	}
	return nil
}

// SiteDomains expands the sites of a rule into domains.
func SiteDomains(sites []string) []string {
	set := map[string]bool{}
	for _, site := range sites {
		if key, isCategory := strings.CutPrefix(site, CategoryPrefix); isCategory {
			if category := categoryOf(key); category != nil {
				for _, domain := range category.Domains {
					set[domain] = true
				}
			}
		} else if site != "" {
			set[site] = true
		}
	}
	out := make([]string, 0, len(set))
	for domain := range set {
		out = append(out, domain)
	}
	sort.Strings(out)
	return out
}

// OnSite tells whether a domain is one of the domains or a subdomain of one.
func OnSite(domain string, domains []string) bool {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if domain == "" {
		return false
	}
	for _, listed := range domains {
		if domain == listed || strings.HasSuffix(domain, "."+listed) {
			return true
		}
	}
	return false
}
