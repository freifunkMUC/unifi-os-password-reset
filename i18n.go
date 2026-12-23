package main

import (
	"fmt"
	"strconv"
	"time"
)

// Messages in German (default) and English. Keys are used by templates and mails.
var messages = map[string]map[string]string{
	"de": {
		"title":           "Passwort zurücksetzen",
		"intro":           "Gib deinen Benutzernamen ein. Wenn das Konto existiert und eine E-Mail-Adresse hat, schicken wir dir einen Link zum Zurücksetzen.",
		"username":        "Benutzername",
		"send":            "Link anfordern",
		"sent":            "Wenn das Konto existiert und eine E-Mail-Adresse hat, ist eine Mail mit einem Link unterwegs. Der Link gilt %s und nur einmal.",
		"toomany":         "Zu viele Anfragen. Bitte warte etwas und versuche es später erneut.",
		"badrequest":      "Ungültige Anfrage. Bitte lade die Seite neu und versuche es erneut.",
		"reset_title":     "Neues Passwort setzen",
		"reset_for":       "Neues Passwort für %s",
		"password":        "Neues Passwort",
		"password2":       "Passwort wiederholen",
		"setpw":           "Passwort setzen",
		"policy":          "Mindestens 12 Zeichen, mindestens 6 verschiedene, ohne Benutzernamen oder Teil der E-Mail-Adresse.",
		"err_short":       "Das Passwort muss mindestens 12 Zeichen lang sein.",
		"err_long":        "Das Passwort ist zu lang.",
		"err_mismatch":    "Die beiden Passwörter sind verschieden.",
		"err_username":    "Das Passwort darf weder den Benutzernamen noch den Namensteil der E-Mail-Adresse enthalten.",
		"err_weak":        "Das Passwort braucht mindestens 6 verschiedene Zeichen.",
		"err_failed":      "Das Passwort konnte nicht gesetzt werden (vom Server abgelehnt oder nicht erreichbar). Bitte wähle ein anderes oder versuche es später erneut.",
		"invalid_token":   "Der Link ist ungültig oder abgelaufen. Bitte fordere einen neuen an.",
		"newlink":         "Neuen Link anfordern",
		"done":            "Dein Passwort wurde geändert. Du bekommst eine Bestätigung per Mail.",
		"about":           "Über diese Software",
		"about_license":   "Lizenz",
		"about_license_t": "Diese Software steht unter der MIT-Lizenz.",
		"about_third":     "Verwendete Fremdsoftware",
		"about_trademark": "Nicht mit Ubiquiti Inc. verbunden; UniFi ist eine Marke von Ubiquiti Inc.",
		"about_debian":    "Das Basisimage enthält Debian-Pakete (base-files, netbase, media-types, tzdata, tzdata-legacy, ca-certificates; das Mozilla-CA-Bundle steht unter MPL-2.0) unter deren jeweiligen Lizenzen; die Lizenztexte liegen im Image unter /usr/share/doc/<Paket>/copyright.",
		"about_source":    "Quellcode",
		"mail_reset_subj": "Passwort zurücksetzen",
		"mail_reset":      "Hallo %s,\n\nfür dein Konto wurde ein neues Passwort angefordert. Der Link gilt %s und kann nur einmal benutzt werden:\n\n%s\n\nWenn du das nicht warst, ignoriere diese Mail; dein Passwort bleibt unverändert.\n",
		"mail_done_subj":  "Dein Passwort wurde geändert",
		"mail_done":       "Hallo %s,\n\ndein Passwort wurde soeben über die Passwort-Zurücksetzen-Seite geändert.\n\nWenn du das nicht warst, melde dich bitte sofort bei den Administratoren.\n",
	},
	"en": {
		"title":           "Reset password",
		"intro":           "Enter your username. If the account exists and has an e-mail address, we send you a link to reset it.",
		"username":        "Username",
		"send":            "Request link",
		"sent":            "If the account exists and has an e-mail address, a mail with a link is on its way. The link is valid for %s and works once.",
		"toomany":         "Too many requests. Please wait a while and try again later.",
		"badrequest":      "Invalid request. Please reload the page and try again.",
		"reset_title":     "Set a new password",
		"reset_for":       "New password for %s",
		"password":        "New password",
		"password2":       "Repeat password",
		"setpw":           "Set password",
		"policy":          "At least 12 characters, at least 6 distinct, without the username or the e-mail name.",
		"err_short":       "The password must be at least 12 characters long.",
		"err_long":        "The password is too long.",
		"err_mismatch":    "The two passwords differ.",
		"err_username":    "The password must not contain the username or the name part of the e-mail address.",
		"err_weak":        "The password needs at least 6 distinct characters.",
		"err_failed":      "The password could not be set (rejected by the server or unreachable). Please choose another one or try again later.",
		"invalid_token":   "The link is invalid or has expired. Please request a new one.",
		"newlink":         "Request a new link",
		"done":            "Your password has been changed. You will get a confirmation by mail.",
		"about":           "About this software",
		"about_license":   "License",
		"about_license_t": "This software is licensed under the MIT License.",
		"about_third":     "Third-party software",
		"about_trademark": "Not affiliated with Ubiquiti Inc.; UniFi is a trademark of Ubiquiti Inc.",
		"about_debian":    "The base image contains Debian packages (base-files, netbase, media-types, tzdata, tzdata-legacy, ca-certificates; the Mozilla CA bundle is MPL-2.0) under their own licenses; the texts are in the image under /usr/share/doc/<package>/copyright.",
		"about_source":    "Source code",
		"mail_reset_subj": "Reset your password",
		"mail_reset":      "Hello %s,\n\na new password was requested for your account. The link is valid for %s and can be used once:\n\n%s\n\nIf this was not you, ignore this mail; your password stays unchanged.\n",
		"mail_done_subj":  "Your password was changed",
		"mail_done":       "Hello %s,\n\nyour password was just changed through the password reset page.\n\nIf this was not you, contact the administrators immediately.\n",
	},
}

func humanDuration(lang string, d time.Duration) string {
	m := int(d.Minutes() + 0.5)
	if m < 1 {
		m = 1
	}
	if lang == "de" {
		if m == 1 {
			return "1 Minute"
		}
		return strconv.Itoa(m) + " Minuten"
	}
	if m == 1 {
		return "1 minute"
	}
	return strconv.Itoa(m) + " minutes"
}

func sprintf(f string, a ...any) string { return fmt.Sprintf(f, a...) }
