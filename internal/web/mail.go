package web

import (
	"crypto/tls"
	"fmt"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"os"
	"strings"
	"time"
)

// Mailer sends the account emails through any SMTP provider. Settings come from
// the environment:
//
//	SMTP_HOST, SMTP_PORT (587 by default, 465 for implicit TLS),
//	SMTP_USER, SMTP_PASS, MAIL_FROM.
type Mailer struct {
	host, port, user, pass string
	from                   *mail.Address
	tls                    *tls.Config
	send                   func(to, subject, body string) error // replaced in tests
}

// NewMailer returns nil when email is not set up. The app then runs in pilot
// mode: no verification, and the operator helps people who forget a password.
func NewMailer() (*Mailer, error) {
	host := os.Getenv("SMTP_HOST")
	if host == "" {
		return nil, nil
	}
	from, err := mail.ParseAddress(os.Getenv("MAIL_FROM"))
	if err != nil {
		return nil, fmt.Errorf("MAIL_FROM must be an email address: %w", err)
	}
	m := &Mailer{host: host, port: os.Getenv("SMTP_PORT"), user: os.Getenv("SMTP_USER"), pass: os.Getenv("SMTP_PASS"),
		from: from, tls: &tls.Config{ServerName: host}}
	if m.port == "" {
		m.port = "587"
	}
	m.send = m.smtp
	return m, nil
}

// smtp delivers one plain-text message. It refuses to send without encryption,
// because these messages carry links that open an account.
func (m *Mailer) smtp(to, subject, body string) error {
	d := &net.Dialer{Timeout: 15 * time.Second}
	addr := net.JoinHostPort(m.host, m.port)
	var conn net.Conn
	var err error
	if m.port == "465" {
		conn, err = tls.DialWithDialer(d, "tcp", addr, m.tls)
	} else {
		conn, err = d.Dial("tcp", addr)
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(45 * time.Second))
	c, err := smtp.NewClient(conn, m.host)
	if err != nil {
		return err
	}
	if m.port != "465" {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return fmt.Errorf("the mail server %s does not offer encryption", m.host)
		}
		if err := c.StartTLS(m.tls); err != nil {
			return err
		}
	}
	if m.user != "" {
		if err := c.Auth(smtp.PlainAuth("", m.user, m.pass, m.host)); err != nil {
			return err
		}
	}
	if err := c.Mail(m.from.Address); err != nil {
		return err
	}
	if err := c.Rcpt(to); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%s@%s>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s",
		m.from.String(), to, mime.QEncoding.Encode("utf-8", subject), time.Now().Format(time.RFC1123Z), id(),
		m.from.Address[strings.LastIndexByte(m.from.Address, '@')+1:], strings.ReplaceAll(body, "\n", "\r\n"))
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// cleanEmail returns a bare, lower-case address, or "" if the text is not one.
// Going through the parser also keeps line breaks out of mail headers.
func cleanEmail(s string) string {
	a, err := mail.ParseAddress(strings.TrimSpace(s))
	if err != nil || a.Name != "" || len(a.Address) > 254 || strings.ContainsAny(a.Address, "\r\n <>") {
		return ""
	}
	return strings.ToLower(a.Address)
}
