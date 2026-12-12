package cve

import (
	"fmt"
	"strings"
)

// catalogTitles — короткие названия CVE для заголовков находок: «CVE-ID: суть (продукт версия)».
// Тест TestCatalogTitles требует запись для каждого CVE каталога длиной не более maxTitleRunes.
var catalogTitles = map[string]string{
	// nginx
	"CVE-2021-23017": "ошибка резолвера: повреждение памяти через DNS-ответ",
	"CVE-2022-41741": "mp4-модуль: повреждение памяти",
	"CVE-2022-41742": "mp4-модуль: чтение памяти за пределами буфера",
	"CVE-2019-9511":  "HTTP/2 Data Dribble DoS",
	"CVE-2019-9513":  "HTTP/2 Resource Loop DoS",
	"CVE-2019-9516":  "HTTP/2 0-Length Headers Leak DoS",
	"CVE-2018-16843": "HTTP/2: исчерпание памяти (DoS)",
	"CVE-2018-16844": "HTTP/2: исчерпание CPU (DoS)",
	"CVE-2017-7529":  "range-фильтр: переполнение и утечка памяти/кэша",
	"CVE-2024-7347":  "mp4-модуль: чтение за пределами буфера (DoS)",
	"CVE-2024-24989": "HTTP/3 (QUIC): разыменование NULL (DoS)",
	"CVE-2025-23419": "обход mTLS при возобновлении TLS-сессии",
	// Apache HTTP Server
	"CVE-2021-41773": "path traversal и RCE (mod_cgi)",
	"CVE-2021-42013": "path traversal и RCE: неполное исправление CVE-2021-41773",
	"CVE-2021-44790": "mod_lua: переполнение буфера в разборе multipart",
	"CVE-2022-22720": "HTTP request smuggling при ошибке чтения тела",
	"CVE-2022-31813": "mod_proxy: потеря X-Forwarded-* (обход ограничений по IP)",
	"CVE-2023-25690": "HTTP request smuggling через mod_proxy и mod_rewrite",
	"CVE-2024-38474": "mod_rewrite: выполнение скриптов через закодированный путь",
	"CVE-2024-38475": "mod_rewrite: отображение URL в файлы вне разрешённых каталогов",
	"CVE-2024-38476": "утечка данных/запуск скриптов через заголовки бэкенда",
	"CVE-2024-27316": "HTTP/2 CONTINUATION flood: исчерпание памяти",
	"CVE-2024-40898": "SSRF в mod_rewrite на Windows (утечка NTLM-хэшей)",
	"CVE-2025-23048": "mod_ssl: обход клиентских сертификатов при TLS 1.3 resumption",
	"CVE-2017-3167":  "обход аутентификации через ap_get_basic_auth_pw()",
	"CVE-2017-9798":  "Optionsbleed: утечка памяти в заголовке Allow",
	"CVE-2019-0211":  "локальное повышение привилегий до root",
	// OpenSSH
	"CVE-2024-6387":  "regreSSHion: RCE от root через гонку в обработчике сигналов",
	"CVE-2023-48795": "Terrapin: усечение SSH-рукопожатия (MITM)",
	"CVE-2023-51385": "внедрение команд через ProxyCommand (%u/%h)",
	"CVE-2023-38408": "ssh-agent PKCS#11: удалённое выполнение кода",
	"CVE-2021-41617": "повышение привилегий через AuthorizedKeysCommand",
	"CVE-2020-15778": "scp: внедрение команд через имя файла",
	"CVE-2018-15473": "перечисление пользователей sshd",
	"CVE-2025-26466": "исчерпание памяти ping-пакетами до обмена ключами (DoS)",
	// PHP
	"CVE-2024-4577":  "PHP-CGI: внедрение аргументов через Best-Fit (RCE)",
	"CVE-2019-11043": "PHP-FPM + nginx: переполнение буфера (RCE)",
	"CVE-2012-1823":  "php-cgi: параметры командной строки из строки запроса (RCE)",
	"CVE-2023-3824":  "переполнение буфера при чтении Phar-архива",
	"CVE-2022-31629": "подмена cookie __Host-/__Secure- с поддомена",
	"CVE-2022-31625": "pgsql: некорректное освобождение памяти (RCE)",
	// Tomcat
	"CVE-2020-1938":  "Ghostcat: чтение файлов и RCE через AJP",
	"CVE-2017-12615": "загрузка JSP через HTTP PUT (Windows)",
	"CVE-2017-12617": "загрузка JSP через HTTP PUT (readonly=false)",
	"CVE-2025-24813": "частичный PUT: RCE и раскрытие файлов",
	// MySQL / MariaDB
	"CVE-2023-21980": "Client programs: компрометация данных и доступности",
	"CVE-2024-21096": "mysqldump: несанкционированное изменение данных",
	"CVE-2024-21047": "InnoDB: отказ в обслуживании",
	"CVE-2021-27928": "wsrep: выполнение команд ОС пользователем SUPER",
	"CVE-2022-32084": "падение сервера на специальных запросах (DoS)",
	// PostgreSQL
	"CVE-2024-7348":  "pg_dump: выполнение SQL от суперпользователя (гонка)",
	"CVE-2023-39417": "SQL-инъекция в скриптах расширений (@extschema@)",
	"CVE-2023-2454":  "CREATE SCHEMA: выполнение кода от суперпользователя",
	"CVE-2024-10979": "PL/Perl: выполнение кода через переменные окружения",
	"CVE-2025-1094":  "libpq: SQL-инъекция из-за экранирования кавычек",
	// Redis
	"CVE-2022-24735": "Lua: выполнение кода от имени другого пользователя",
	"CVE-2023-41056": "повреждение памяти при изменении размера буфера",
	"CVE-2025-49844": "RediShell: use-after-free в Lua (RCE)",
	// Python и фреймворки
	"CVE-2023-24329": "urllib.parse: обход blocklist URL с пробелами",
	"CVE-2021-3177":  "ctypes: переполнение буфера (RCE)",
	"CVE-2023-25577": "multipart без ограничения частей (DoS)",
	"CVE-2024-34069": "отладчик: выполнение кода через вредоносный сайт",
	"CVE-2022-34265": "SQL-инъекция в Trunc()/Extract()",
	"CVE-2021-35042": "SQL-инъекция в QuerySet.order_by()",
	"CVE-2023-36053": "ReDoS в EmailValidator/URLValidator",
	"CVE-2023-30861": "кэширование ответа с cookie сессии прокси-кэшем",
	"CVE-2020-7695":  "внедрение HTTP-заголовков (CRLF)",
	"CVE-2022-24999": "qs: загрязнение прототипа (DoS)",
	"CVE-2024-29041": "открытое перенаправление в res.redirect()",
	// IIS
	"CVE-2017-7269": "WebDAV: переполнение буфера (RCE)",
	"CVE-2015-1635": "HTTP.sys: переполнение в разборе Range (MS15-034)",
	// jQuery
	"CVE-2019-11358": "загрязнение прототипа через jQuery.extend",
	"CVE-2020-11022": "XSS при вставке недоверенного HTML в DOM",
	"CVE-2020-11023": "XSS через <option> в недоверенном HTML",
	// Bootstrap
	"CVE-2019-8331": "XSS через data-template у tooltip/popover",
	// Lodash
	"CVE-2018-16487": "загрязнение прототипа через merge/defaultsDeep",
	"CVE-2019-10744": "загрязнение прототипа через defaultsDeep",
	"CVE-2020-8203":  "загрязнение прототипа через zipObjectDeep",
	"CVE-2021-23337": "внедрение команд через template",
	// Jenkins
	"CVE-2024-23897": "CLI: чтение произвольных файлов через «@файл» (возможна RCE)",
	// WordPress
	"CVE-2022-21661": "SQL-инъекция в WP_Query",
	"CVE-2023-2745":  "обход каталога через параметр wp_lang",
}

// maxTitleRunes — предел длины краткого названия в заголовке находки.
const maxTitleRunes = 85

// shortTitle — первое предложение описания, обрезанное до n символов по границе слова (для онлайн-записей NVD/OSV).
func shortTitle(s string, n int) string {
	s = strings.TrimSpace(strings.TrimSuffix(strings.Join(strings.Fields(s), " "), "…"))
	if i := strings.Index(s, ". "); i > 0 {
		s = s[:i]
	}
	s = strings.TrimSuffix(s, ".")
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	cut := string(r[:n])
	if i := strings.LastIndex(cut, " "); i > len(cut)/2 {
		cut = cut[:i]
	}
	return strings.TrimRight(cut, " ,;:-—(") + "…"
}

// findingTitle — «CVE-2023-44487: HTTP/2 Rapid Reset DoS (nginx 1.18.0)»; без описания — прежний формат.
func findingTitle(e Entry, name, ver string) string {
	t := strings.TrimSpace(e.Title)
	if t == "" {
		t = shortTitle(e.Summary, maxTitleRunes)
	}
	if t == "" {
		return fmt.Sprintf("%s: %s %s входит в затронутый диапазон версий", e.CVE, name, ver)
	}
	return fmt.Sprintf("%s: %s (%s %s)", e.CVE, t, name, ver)
}
