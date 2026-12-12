package checks

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"
	"time"

	"rusal-web-audit/internal/model"
)

// detection — определённые по наблюдаемым признакам служба и версия.
type detection struct {
	service string
	version string // "unknown", если версия не видна
	product string // имя ПО, если видно (для находок)
	noAuth  bool   // Redis ответил +PONG на PING без аутентификации
}

var (
	reSSH      = regexp.MustCompile(`^SSH-(\d+\.\d+)-([^\s]+)`)
	reFTPCode  = regexp.MustCompile(`^220[- ]`)
	reSMTPLine = regexp.MustCompile(`^(220|554)[- ]`)
	reVersion  = regexp.MustCompile(`(?i)\b(vsftpd|proftpd|pure-ftpd|filezilla server|postfix|exim|sendmail|openssh|dropbear|dovecot|cyrus|courier|nginx|apache|microsoft-iis)[/ _-]?v?(\d+(?:\.\d+)+[a-z0-9.]*)`)
	// Microsoft FTP Service / Microsoft ESMTP MAIL Service, Version: 10.0.14393.0
	reMSVersion = regexp.MustCompile(`(?i)\b(microsoft ftp service|microsoft esmtp)[^\d\n]*?version:?\s*(\d+(?:\.\d+)+)`)
	reTelnetNeg = regexp.MustCompile(`ÿ[û-þ]`)
)

// parseBanner определяет службу по пассивному баннеру. Номер порта НЕ используется для выводов о версии.
func parseBanner(b []byte) detection {
	d := detection{service: "unknown", version: VersionUnknown}
	// Бинарные протоколы.
	if len(b) >= 2 && b[0] == 0xff && b[1] >= 0xfb && b[1] <= 0xfe {
		d.service = "telnet"
		return d
	}
	if len(b) > 5 && b[4] == 0x0a { // MySQL handshake: len(3) seq(1) protocol=10 version<NUL>
		if i := bytes.IndexByte(b[5:], 0); i > 0 {
			v := string(b[5 : 5+i])
			if isPrintableASCII(v) {
				d.service, d.product = "mysql", "MySQL"
				if strings.Contains(strings.ToLower(v), "mariadb") {
					d.service, d.product = "mariadb", "MariaDB"
				}
				if strings.ContainsAny(v, "0123456789") {
					d.version = v
				}
				return d
			}
		}
	}
	text := strings.TrimSpace(string(b))
	first := firstLine(b)
	low := strings.ToLower(first)

	if m := reSSH.FindStringSubmatch(first); m != nil {
		d.service = "ssh"
		soft := m[2]
		d.product = soft
		if strings.ContainsAny(soft, "0123456789") {
			d.version = strings.Replace(soft, "_", " ", 1)
		}
		return d
	}
	if reFTPCode.MatchString(first) && !strings.Contains(low, "smtp") &&
		(strings.Contains(low, "ftp") || strings.Contains(low, "filezilla") || strings.Contains(low, "proftpd") || strings.Contains(low, "pure-ftpd")) {
		d.service = "ftp"
		d.version, d.product = versionFromText(first)
		return d
	}
	if reSMTPLine.MatchString(first) && (strings.Contains(low, "smtp") || strings.Contains(low, "postfix") || strings.Contains(low, "exim") || strings.Contains(low, "sendmail")) {
		d.service = "smtp"
		d.version, d.product = versionFromText(first)
		return d
	}
	if reFTPCode.MatchString(first) {
		// 220 без явного признака FTP/SMTP: служба неоднозначна — не угадываем.
		d.service = "unknown"
		return d
	}
	if strings.HasPrefix(first, "+OK") {
		d.service = "pop3"
		d.version, d.product = versionFromText(first)
		return d
	}
	if strings.HasPrefix(first, "* OK") || strings.HasPrefix(first, "* PREAUTH") {
		d.service = "imap"
		d.version, d.product = versionFromText(first)
		return d
	}
	if strings.HasPrefix(text, "-NOAUTH") || strings.HasPrefix(text, "-ERR") || strings.HasPrefix(text, "-DENIED") {
		d.service = "redis"
		return d
	}
	if bytes.HasPrefix(b, []byte("HTTP/")) {
		s, v, _ := parseHTTP(b)
		d.service, d.version = s, v
		return d
	}
	return d
}

func isPrintableASCII(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// versionFromText ищет «продукт + версия» в тексте баннера; иначе unknown.
func versionFromText(s string) (version, product string) {
	if m := reVersion.FindStringSubmatch(s); m != nil {
		return m[1] + " " + m[2], m[1]
	}
	if m := reMSVersion.FindStringSubmatch(s); m != nil {
		return m[1] + " " + m[2], m[1]
	}
	return VersionUnknown, ""
}

// serviceFindings создаёт находки только для обоснованных случаев (Т2).
func serviceFindings(target model.Target, port int, d detection, evidence string) []model.Finding {
	var out []model.Finding
	now := time.Now().UTC()
	comp := d.service
	if d.product != "" {
		comp = d.product
	}
	add := func(f model.Finding) {
		f.TargetURL = target.NormalizedURL
		f.Module = tcpBannerName
		f.ObservedAt = now
		f.Component = fmt.Sprintf("%s (порт %d/tcp)", comp, port)
		f.Port = port
		f.ID = model.MakeFindingID("TCP", f)
		out = append(out, f)
	}
	switch d.service {
	case "telnet":
		add(model.Finding{
			Title:       "Доступен незашифрованный протокол Telnet",
			Description: "Служба отвечает Telnet-согласованием опций (IAC). Telnet передаёт логин, пароль и данные открытым текстом.",
			Status:      model.StatusConfirmed, Severity: model.SeverityMedium,
			SeverityRationale: "Незашифрованный протокол удалённого управления: учётные данные могут быть перехвачены в сети. CVSS не присваивается (нет CVE).",
			Evidence:          evidence + "; в ответе обнаружены байты согласования Telnet (IAC)",
			Recommendation:    "Отключить Telnet и использовать SSH; если служба нужна — ограничить доступ сетевыми правилами.",
		})
	case "ftp":
		add(model.Finding{
			Title:       "Обнаружен FTP-сервис; поддержка принудительного TLS (FTPS) пассивным баннером не подтверждена",
			Description: "Служба представилась FTP-баннером. Пассивный баннер не показывает, требует ли сервер защищённый канал (Explicit FTPS, команда AUTH TLS); такая проверка не выполнялась, так как требует отправки команд в службу. Если принудительный TLS не включён, учётные данные и файлы передаются открытым текстом.",
			Status:      model.StatusPotential, Severity: model.SeverityMedium,
			SeverityRationale: "Потенциально незашифрованная передача учётных данных и данных; факт отсутствия FTPS не подтверждён, требуется ручная проверка (AUTH TLS). CVSS не присваивается (нет CVE).",
			Evidence:          evidence + "; проверка AUTH TLS не выполнялась",
			Recommendation:    "Проверить поддержку и обязательность FTPS (AUTH TLS, PROT P); если принудительный TLS не включён — включить его или перейти на SFTP, либо ограничить доступ доверенными сетями; отключить анонимный доступ.",
		})
	}
	if d.service == "redis" && d.noAuth {
		add(model.Finding{
			Title:       "Redis доступен без аутентификации",
			Description: "Сервер Redis ответил +PONG на команду PING без аутентификации. Открытый Redis позволяет читать и изменять данные, а при небезопасной конфигурации — выполнять команды на сервере. Другие команды, кроме PING, не отправлялись.",
			Status:      model.StatusConfirmed, Severity: model.SeverityHigh,
			SeverityRationale: "Подтверждено ответом +PONG на PING без пароля: доступ к данным без аутентификации. CVSS не присваивается (нет CVE).",
			Evidence:          evidence,
			Recommendation:    "Включить аутентификацию (requirepass / ACL), привязать Redis к localhost или внутренней сети (bind), ограничить доступ firewall; при необходимости включить protected-mode yes.",
		})
	}
	// Раскрытие точной версии не-HTTP сетевой службы в TCP-баннере.
	if d.version != VersionUnknown && d.version != "" && d.service != "http" && d.service != "https" && !strings.HasPrefix(evidence, "HTTP") {
		add(model.Finding{
			Title:       "Раскрытие версии сетевой службы в TCP-баннере",
			Description: fmt.Sprintf("Баннер службы %s содержит точную версию ПО (%s), что упрощает поиск известных уязвимостей. Наличие версии не означает наличие CVE — сопоставление выполняется отдельно.", d.service, d.version),
			Status:      model.StatusConfirmed, Severity: model.SeverityInfo,
			SeverityRationale: "Информационная утечка о версии; прямого воздействия нет. CVSS не присваивается (нет CVE).",
			Evidence:          evidence,
			Recommendation:    "Скрыть или обезличить версию в баннере (например, для SSH — DebianBanner no; для FTP/SMTP — изменить приветствие), при этом своевременно обновлять ПО.",
		})
	}
	return out
}
